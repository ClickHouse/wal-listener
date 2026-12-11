//! Control-server TLS: the mTLS `ServerConfig` builder, the PEM loaders, the
//! client-CN pinning verifier, and hot reload of the mounted cert material.
//!
//! **Security: mTLS + client-CN pinning, fail-closed.** [`control_tls_from_env`]
//! reads `WAL_LISTENER_CONTROL_TLS_CERT` / `_TLS_KEY` / `_CLIENT_CA`; the accepted
//! `TcpStream` is wrapped in a `tokio_rustls::TlsAcceptor`: we present the control
//! server cert and require + verify the client against the client CA. On top of the
//! `WebPkiClientVerifier` CA-chain + clientAuth checks, [`CnPinningVerifier`] pins
//! the client cert's Subject CN to `WAL_LISTENER_CONTROL_CLIENT_CN` (MANDATORY when
//! mTLS is on) — so trust is scoped to the control plane's specific identity, not to
//! anything the client CA signs. rustls has no native client-name check (it only
//! checks server names, SAN-only, in the other direction), hence the custom verifier.
//!
//! With none of the TLS vars set the process refuses to start, unless
//! `WAL_LISTENER_CONTROL_INSECURE=1` explicitly opts into plain HTTP (local/tests).
//!
//! **Hot reload.** The control plane rotates the cert/key and the client CA by
//! rewriting the K8s Secret; kubelet updates the mounted files in place and the pod
//! keeps running. [`Reloading`] re-stats the files at most every
//! [`RELOAD_CHECK_INTERVAL`] from the handshake path and re-reads them when their
//! mtime, size or inode changed. A reload that fails (half-written pair, mismatched
//! key, bad PEM) keeps the last good material and logs a warning; it is retried on
//! the next check.

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};
use rustls::pki_types::pem::{self, PemObject};
use rustls::server::danger::ClientCertVerifier;
use rustls::sign::CertifiedKey;
use x509_cert::Certificate as X509Certificate;
use x509_cert::der::Decode;
use x509_cert::der::asn1::ObjectIdentifier;

/// How often a handshake may re-stat the mounted TLS files. kubelet's own Secret
/// sync period is ~1 min, so this adds at most a few seconds to a rotation.
const RELOAD_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// The env var that opts into serving the control API in the clear.
const INSECURE_ENV: &str = "WAL_LISTENER_CONTROL_INSECURE";

/// Build the mTLS server config: present `cert`/`key`, require + verify the
/// client against the CA chain in `client_ca` (clientAuth, no hostname check),
/// AND pin the client cert's Subject CN to `expected_cn` (client-identity
/// pinning — see [`CnPinningVerifier`]). All three files are hot-reloaded; the
/// initial load must succeed.
fn build_server_config(
    cert_path: &str,
    key_path: &str,
    client_ca_path: &str,
    expected_cn: &str,
    check_interval: Duration,
) -> Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let verifier_provider = provider.clone();
    let client_ca = Reloading::new(
        "control client-ca",
        vec![PathBuf::from(client_ca_path)],
        check_interval,
        move |paths: &[PathBuf]| build_client_verifier(&paths[0], verifier_provider.clone()),
    )?;
    let verifier = Arc::new(CnPinningVerifier {
        inner: client_ca,
        expected_cn: expected_cn.to_string(),
    });

    let key_provider = provider.clone();
    let certified = Reloading::new(
        "control server cert",
        vec![PathBuf::from(cert_path), PathBuf::from(key_path)],
        check_interval,
        move |paths: &[PathBuf]| load_certified_key(&paths[0], &paths[1], &key_provider),
    )?;

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| anyhow::anyhow!("tls protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(ReloadingCertResolver(certified)));
    // No session resumption: a resumed session skips client-cert verification, so a
    // client of a CA that was rotated out would keep its access. The control API sees
    // a handful of connections, so a full handshake each time costs nothing.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// The CA-chain + clientAuth verifier for the client CA at `path`.
fn build_client_verifier(
    path: &std::path::Path,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>> {
    let mut roots = rustls::RootCertStore::empty();
    load_pem_roots(path, &mut roots).with_context(|| format!("{}", path.display()))?;
    rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| anyhow::anyhow!("build client-cert verifier: {e}"))
}

/// The server cert chain + key, checked to belong together.
fn load_certified_key(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<CertifiedKey> {
    let certs = load_cert_chain(cert_path)
        .with_context(|| format!("control cert {}", cert_path.display()))?;
    let key = load_private_key(key_path)
        .with_context(|| format!("control key {}", key_path.display()))?;
    CertifiedKey::from_der(certs, key, provider)
        .map_err(|e| anyhow::anyhow!("control server cert/key: {e}"))
}

/// What identifies one version of a file: kubelet swaps a Secret volume by
/// re-pointing a symlink, so the inode changes even when mtime and size collide.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    mtime: Option<SystemTime>,
    len: u64,
    ino: u64,
}

fn stamp(path: &std::path::Path) -> Option<FileStamp> {
    // `metadata` follows symlinks, so this sees the file kubelet points at.
    let md = std::fs::metadata(path).ok()?;
    Some(FileStamp {
        mtime: md.modified().ok(),
        len: md.len(),
        ino: md.ino(),
    })
}

/// Builds a [`Reloading`] value from its files.
type Loader<T> = Box<dyn Fn(&[PathBuf]) -> Result<T> + Send + Sync>;

/// A value built from files on disk and rebuilt when they change. `get` is called
/// from the TLS handshake (sync), so the check is a throttled `stat`, not a watcher.
struct Reloading<T> {
    what: &'static str,
    paths: Vec<PathBuf>,
    interval: Duration,
    load: Loader<T>,
    state: RwLock<ReloadState<T>>,
}

struct ReloadState<T> {
    current: Arc<T>,
    stamps: Vec<Option<FileStamp>>,
    checked_at: Instant,
}

impl<T> Reloading<T> {
    /// Load once; a failure here is a startup error, never a fallback.
    fn new(
        what: &'static str,
        paths: Vec<PathBuf>,
        interval: Duration,
        load: impl Fn(&[PathBuf]) -> Result<T> + Send + Sync + 'static,
    ) -> Result<Self> {
        let stamps = paths.iter().map(|p| stamp(p)).collect();
        let current = Arc::new(load(&paths)?);
        Ok(Self {
            what,
            paths,
            interval,
            load: Box::new(load),
            state: RwLock::new(ReloadState {
                current,
                stamps,
                checked_at: Instant::now(),
            }),
        })
    }

    /// The current value, first reloading it when a check is due and a file changed.
    /// A failed reload keeps serving the last good value.
    fn get(&self) -> Arc<T> {
        {
            let s = self.state.read().unwrap_or_else(|e| e.into_inner());
            if s.checked_at.elapsed() < self.interval {
                return s.current.clone();
            }
        }
        let mut s = self.state.write().unwrap_or_else(|e| e.into_inner());
        // Another handshake may have run the check while we waited for the lock.
        if s.checked_at.elapsed() < self.interval {
            return s.current.clone();
        }
        s.checked_at = Instant::now();
        let stamps: Vec<_> = self.paths.iter().map(|p| stamp(p)).collect();
        if stamps != s.stamps {
            match (self.load)(&self.paths) {
                Ok(v) => {
                    s.current = Arc::new(v);
                    s.stamps = stamps;
                    tracing::info!(target = "sync_replica_api", "reloaded {}", self.what);
                }
                // Stamps stay stale, so the next check retries: kubelet may still be
                // mid-swap, or the operator fixes the Secret.
                Err(e) => tracing::warn!(
                    target = "sync_replica_api",
                    "reload {} failed, keeping the previous one: {e:#}",
                    self.what
                ),
            }
        }
        s.current.clone()
    }
}

impl<T> std::fmt::Debug for Reloading<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reloading")
            .field("what", &self.what)
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

/// Serves whatever server cert + key are on disk now.
#[derive(Debug)]
struct ReloadingCertResolver(Reloading<CertifiedKey>);

impl rustls::server::ResolvesServerCert for ReloadingCertResolver {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.get())
    }
}

/// OID 2.5.4.3 (`id-at-commonName`).
const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

/// A `ClientCertVerifier` that wraps rustls's `WebPkiClientVerifier` (CA-chain +
/// `clientAuth` EKU + validity), rebuilt when the client CA file changes, and
/// additionally pins the client cert's Subject Common Name to `expected_cn`.
///
/// Identity-based, NOT fingerprint-based: the control plane may rotate its client
/// cert freely as long as the new cert keeps the same CN and still chains to the
/// configured client CA. rustls has no built-in client-name check (it only checks
/// server names, SAN-only, in the other direction), so this is the standard
/// custom-verifier extension point. It rejects any other identity the client CA
/// might sign.
#[derive(Debug)]
struct CnPinningVerifier {
    inner: Reloading<Arc<dyn ClientCertVerifier>>,
    expected_cn: String,
}

impl CnPinningVerifier {
    /// True iff the DER cert's Subject carries a CN equal to `expected_cn`.
    /// Compares the attribute's raw content octets, so it is agnostic to the
    /// directory-string encoding (UTF8String / PrintableString / IA5String).
    fn cn_matches(&self, der: &[u8]) -> bool {
        let Ok(cert) = X509Certificate::from_der(der) else {
            return false;
        };
        cert.tbs_certificate
            .subject
            .0
            .iter()
            .flat_map(|rdn| rdn.0.iter())
            .filter(|atv| atv.oid == OID_COMMON_NAME)
            .any(|atv| atv.value.value() == self.expected_cn.as_bytes())
    }
}

impl ClientCertVerifier for CnPinningVerifier {
    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        // 1) CA-chain + clientAuth EKU + validity (webpki does the heavy lifting).
        let verified = self
            .inner
            .get()
            .verify_client_cert(end_entity, intermediates, now)?;
        // 2) Pin the identity: the presented cert must carry the expected CN.
        if self.cn_matches(end_entity.as_ref()) {
            Ok(verified)
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    /// No CA hints: they would borrow from a verifier a reload can replace, and stale
    /// hints after a CA rotation could make a client withhold its cert. Clients
    /// present their one configured cert either way.
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.get().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.get().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.get().supported_verify_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn requires_raw_public_keys(&self) -> bool {
        false
    }
}

/// PEM loaders for the control mTLS server. This server is generic HTTPS serving
/// (hyper + tokio-rustls + `WebPkiClientVerifier`), so it owns these trivial
/// PEM wrappers directly rather than borrowing wal-rus's PG-client
/// TLS loaders — no cross-crate coupling for ~30 LOC. (The genuinely non-trivial
/// TLS reuse — `build_client_config` + the libpq sslmode verifiers — stays in
/// `walrus` and is used by the sync replication path in `crate::listener::replication::conn`.)
fn load_cert_chain(
    path: &std::path::Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let certs = rustls::pki_types::CertificateDer::pem_reader_iter(std::fs::File::open(path)?)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("parse PEM: {e}"))?;
    if certs.is_empty() {
        bail!("no certificates found in {}", path.display());
    }
    Ok(certs)
}

fn load_private_key(path: &std::path::Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    rustls::pki_types::PrivateKeyDer::from_pem_reader(std::fs::File::open(path)?).map_err(|e| {
        match e {
            pem::Error::NoItemsFound => anyhow::anyhow!(
                "no private key found in {} (encrypted keys unsupported)",
                path.display()
            ),
            e => anyhow::anyhow!("parse private key PEM: {e}"),
        }
    })
}

fn load_pem_roots(path: &std::path::Path, roots: &mut rustls::RootCertStore) -> Result<()> {
    let mut added = 0usize;
    for cert in rustls::pki_types::CertificateDer::pem_reader_iter(std::fs::File::open(path)?) {
        roots
            .add(cert.map_err(|e| anyhow::anyhow!("parse PEM: {e}"))?)
            .map_err(|e| anyhow::anyhow!("add root cert: {e}"))?;
        added += 1;
    }
    if added == 0 {
        bail!("no certificates found in {}", path.display());
    }
    Ok(())
}

/// Resolve the control-API TLS config from the environment; see [`control_tls_from`].
pub(crate) fn control_tls_from_env() -> Result<Option<Arc<rustls::ServerConfig>>> {
    control_tls_from(|var| std::env::var(var).ok(), RELOAD_CHECK_INTERVAL)
}

/// Resolve the control-API TLS config, fail-closed. All three control-TLS path
/// vars set → mTLS (`Some`). None set → an error, unless
/// `WAL_LISTENER_CONTROL_INSECURE=1`, which serves plain HTTP (`None`) with a
/// warning. A partial set is a misconfiguration we refuse rather than silently
/// serve in the clear. When mTLS is on, `WAL_LISTENER_CONTROL_CLIENT_CN` (the
/// expected client-cert Subject CN) is MANDATORY — we refuse to serve without
/// client-identity pinning rather than trust any cert the client CA happens to sign.
/// The caller treats any error as fatal at startup.
fn control_tls_from(
    get: impl Fn(&str) -> Option<String>,
    check_interval: Duration,
) -> Result<Option<Arc<rustls::ServerConfig>>> {
    let present = |var| get(var).filter(|s: &String| !s.is_empty());
    let cert = present("WAL_LISTENER_CONTROL_TLS_CERT");
    let key = present("WAL_LISTENER_CONTROL_TLS_KEY");
    let ca = present("WAL_LISTENER_CONTROL_CLIENT_CA");
    let cn = present("WAL_LISTENER_CONTROL_CLIENT_CN");
    match (cert, key, ca) {
        (None, None, None) => {
            if present(INSECURE_ENV).as_deref() == Some("1") {
                tracing::warn!(
                    target = "sync_replica_api",
                    "{INSECURE_ENV}=1: serving the control API over plain, unauthenticated HTTP"
                );
                return Ok(None);
            }
            bail!(
                "the control API requires mTLS: set WAL_LISTENER_CONTROL_TLS_CERT / _TLS_KEY / \
                 _CLIENT_CA / _CLIENT_CN, or {INSECURE_ENV}=1 to serve plain HTTP (local/tests only)"
            )
        }
        (Some(c), Some(k), Some(a)) => {
            let cn = cn.ok_or_else(|| {
                anyhow::anyhow!(
                    "control-API mTLS requires WAL_LISTENER_CONTROL_CLIENT_CN (the expected \
                     client-cert Subject CN) — refusing to serve without client-identity pinning"
                )
            })?;
            Ok(Some(Arc::new(build_server_config(
                &c,
                &k,
                &a,
                &cn,
                check_interval,
            )?)))
        }
        _ => bail!(
            "control-API mTLS needs all of WAL_LISTENER_CONTROL_TLS_CERT / _TLS_KEY / _CLIENT_CA"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ApiState, serve};
    use super::*;
    use crate::listener::SharedState;
    use std::io::Write as _;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // ---------------------------------------------------------------------
    // Test fixtures (NOT tests): temp-file + cert/key generation and a
    // permissive client-side cert verifier used to drive the handshake. The
    // whole module is `#[cfg(test)]`, so none of this is compiled into the
    // shipped binary.
    // ---------------------------------------------------------------------

    fn write_tmp(body: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(body.as_bytes()).unwrap();
        f.flush().unwrap();
        f
    }

    /// Replace `path` the way kubelet does: write a new file, then rename over.
    fn replace(path: &Path, body: &str) {
        let tmp = path.with_extension("swap");
        std::fs::write(&tmp, body).unwrap();
        std::fs::rename(&tmp, path).unwrap();
    }

    /// Self-signed CA (a valid trust anchor for the client-cert verifier).
    fn gen_ca() -> (rcgen::Certificate, rcgen::KeyPair) {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        (cert, key)
    }

    /// Leaf signed by `ca`, carrying the given EKU (e.g. clientAuth) and `cn` as
    /// its Subject Common Name (what [`CnPinningVerifier`] pins on).
    fn gen_leaf(
        ca: &rcgen::Certificate,
        ca_key: &rcgen::KeyPair,
        cn: &str,
        eku: rcgen::ExtendedKeyUsagePurpose,
    ) -> (rcgen::Certificate, rcgen::KeyPair) {
        let mut p = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.extended_key_usages = vec![eku];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, ca, ca_key).unwrap();
        (cert, key)
    }

    /// A clientAuth leaf for `cn` under `ca`.
    fn client_leaf(
        ca: &(rcgen::Certificate, rcgen::KeyPair),
        cn: &str,
    ) -> (rcgen::Certificate, rcgen::KeyPair) {
        gen_leaf(&ca.0, &ca.1, cn, rcgen::ExtendedKeyUsagePurpose::ClientAuth)
    }

    /// Client-side verifier that accepts any server cert. The tests drive the
    /// SERVER's client-cert gate (mTLS + CN pin) — the opposite direction — so
    /// server trust is out of scope; trusting everything just lets the handshake
    /// reach the client-auth phase. `dangerous`, test-only.
    #[derive(Debug)]
    struct AnyServerCert;

    impl rustls::client::danger::ServerCertVerifier for AnyServerCert {
        fn verify_server_cert(
            &self,
            _end: &rustls::pki_types::CertificateDer<'_>,
            _inter: &[rustls::pki_types::CertificateDer<'_>],
            _name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &rustls::pki_types::CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &rustls::pki_types::CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            use rustls::SignatureScheme::*;
            vec![
                RSA_PKCS1_SHA256,
                RSA_PKCS1_SHA384,
                RSA_PKCS1_SHA512,
                ECDSA_NISTP256_SHA256,
                ECDSA_NISTP384_SHA384,
                ECDSA_NISTP521_SHA512,
                RSA_PSS_SHA256,
                RSA_PSS_SHA384,
                RSA_PSS_SHA512,
                ED25519,
            ]
        }
    }

    /// A client config presenting `identity` (or no cert), trusting any server.
    fn client_config(
        identity: Option<&(rcgen::Certificate, rcgen::KeyPair)>,
    ) -> Arc<rustls::ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServerCert));
        Arc::new(match identity {
            Some((cert, key)) => {
                let crt = write_tmp(&cert.pem());
                let key = write_tmp(&key.serialize_pem());
                builder
                    .with_client_auth_cert(
                        load_cert_chain(crt.path()).unwrap(),
                        load_private_key(key.path()).unwrap(),
                    )
                    .unwrap()
            }
            None => builder.with_no_client_auth(),
        })
    }

    /// `GET /v1/status` over mTLS. Returns whether it was served a 200, and the
    /// server cert the handshake presented. TLS 1.2 rejects a bad client at the
    /// handshake; TLS 1.3 completes the client flight and the server's alert
    /// surfaces on the first read — either way a rejected client never sees a 200.
    async fn fetch_status(
        addr: std::net::SocketAddr,
        cfg: Arc<rustls::ClientConfig>,
    ) -> (bool, Option<Vec<u8>>) {
        let connector = tokio_rustls::TlsConnector::from(cfg);
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let Ok(mut tls) = connector.connect(name, tcp).await else {
            return (false, None);
        };
        let server_cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec());
        let _ = tls
            .write_all(b"GET /v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await;
        let mut resp = Vec::new();
        let ok = tls.read_to_end(&mut resp).await.is_ok()
            && String::from_utf8_lossy(&resp).contains("200 OK");
        (ok, server_cert)
    }

    /// Serve the control API on an ephemeral port with `cfg`.
    async fn spawn_server(cfg: rustls::ServerConfig) -> std::net::SocketAddr {
        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(0x4FE2000, Ordering::Release); // 0/4FE2000
        let state = Arc::new(ApiState {
            shared_state,
            uploader: None,
            prev_instance_stamp_frontier: 0,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, state, Some(Arc::new(cfg))));
        addr
    }

    fn path_str(p: &Path) -> &str {
        p.to_str().unwrap()
    }

    // ---------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------

    #[test]
    fn build_server_config_accepts_ca_and_matching_identity() {
        let (ca, _ca_key) = gen_ca();
        // A self-signed server identity (the client side isn't exercised here).
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ca_f = write_tmp(&ca.pem());
        let crt_f = write_tmp(&server.cert.pem());
        let key_f = write_tmp(&server.key_pair.serialize_pem());

        build_server_config(
            path_str(crt_f.path()),
            path_str(key_f.path()),
            path_str(ca_f.path()),
            "cp-client",
            RELOAD_CHECK_INTERVAL,
        )
        .expect("config builds from a valid CA + identity");
    }

    #[test]
    fn build_server_config_rejects_a_key_that_does_not_match_the_cert() {
        let (ca, _ca_key) = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let other = rcgen::KeyPair::generate().unwrap();
        let ca_f = write_tmp(&ca.pem());
        let crt_f = write_tmp(&server.cert.pem());
        let key_f = write_tmp(&other.serialize_pem());

        let err = build_server_config(
            path_str(crt_f.path()),
            path_str(key_f.path()),
            path_str(ca_f.path()),
            "cp-client",
            RELOAD_CHECK_INTERVAL,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("cert/key"), "{err:#}");
    }

    #[test]
    fn private_key_rejects_encrypted_pem() {
        let enc = write_tmp(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAEC\n-----END ENCRYPTED PRIVATE KEY-----\n",
        );
        let err = load_private_key(enc.path()).unwrap_err();
        assert!(
            err.to_string().contains("encrypted keys unsupported"),
            "{err}"
        );
    }

    /// Fail-closed: with no control TLS configured the listener refuses to start
    /// unless plain HTTP is explicitly requested.
    #[test]
    fn plaintext_is_refused_without_the_insecure_opt_in() {
        fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |var: &str| map.get(var).cloned()
        }

        let err = control_tls_from(env(&[]), RELOAD_CHECK_INTERVAL).unwrap_err();
        assert!(err.to_string().contains("requires mTLS"), "{err}");

        for not_one in ["0", "true", ""] {
            assert!(
                control_tls_from(env(&[(INSECURE_ENV, not_one)]), RELOAD_CHECK_INTERVAL).is_err(),
                "{INSECURE_ENV}={not_one:?} must not enable plain HTTP"
            );
        }

        let plain = control_tls_from(env(&[(INSECURE_ENV, "1")]), RELOAD_CHECK_INTERVAL)
            .expect("the explicit opt-in serves plain HTTP");
        assert!(plain.is_none());

        // A partial set is still refused, opt-in or not.
        let partial = control_tls_from(
            env(&[
                (INSECURE_ENV, "1"),
                ("WAL_LISTENER_CONTROL_TLS_CERT", "/x.crt"),
            ]),
            RELOAD_CHECK_INTERVAL,
        )
        .unwrap_err();
        assert!(partial.to_string().contains("needs all of"), "{partial}");
    }

    #[test]
    fn mtls_without_a_pinned_cn_is_refused() {
        let err = control_tls_from(
            |var: &str| match var {
                "WAL_LISTENER_CONTROL_TLS_CERT" => Some("/x.crt".into()),
                "WAL_LISTENER_CONTROL_TLS_KEY" => Some("/x.key".into()),
                "WAL_LISTENER_CONTROL_CLIENT_CA" => Some("/ca.crt".into()),
                _ => None,
            },
            RELOAD_CHECK_INTERVAL,
        )
        .unwrap_err();
        assert!(err.to_string().contains("CLIENT_CN"), "{err}");
    }

    /// Full mTLS handshake: a client presenting a CA-signed clientAuth cert with
    /// the pinned CN is served `/v1/status`; a same-CA cert with the wrong CN, a
    /// cert with the right CN from a different CA, and a client presenting no
    /// cert are all rejected. Uses the crate's own tokio-rustls client primitives
    /// (reqwest lacks client-cert support here).
    #[tokio::test]
    async fn mtls_requires_a_valid_client_cert() {
        let ca = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();

        let ca_f = write_tmp(&ca.0.pem());
        let srv_crt = write_tmp(&server.cert.pem());
        let srv_key = write_tmp(&server.key_pair.serialize_pem());
        let cfg = build_server_config(
            path_str(srv_crt.path()),
            path_str(srv_key.path()),
            path_str(ca_f.path()),
            "cp-client", // pinned client identity
            RELOAD_CHECK_INTERVAL,
        )
        .unwrap();
        let addr = spawn_server(cfg).await;

        // (1) With a valid client cert → 200 + the durable frontier.
        let good = client_leaf(&ca, "cp-client");
        let connector = tokio_rustls::TlsConnector::from(client_config(Some(&good)));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let resp = String::from_utf8_lossy(&resp);
        assert!(resp.contains("200 OK"), "expected 200, got:\n{resp}");
        assert!(
            resp.contains("0/4FE2000"),
            "expected frontier, got:\n{resp}"
        );

        // (2) A cert that chains to the same CA but carries the WRONG CN → the
        // CN pin rejects it even though webpki chain validation would pass.
        let wrong_cn = client_leaf(&ca, "attacker");
        assert!(
            !fetch_status(addr, client_config(Some(&wrong_cn))).await.0,
            "server must reject a client whose CN is not the pinned identity"
        );

        // (3) The pinned CN, but issued by a CA the server does not trust → the
        // chain check rejects it; the CN alone is not an identity.
        let rogue_ca = gen_ca();
        let rogue = client_leaf(&rogue_ca, "cp-client");
        assert!(
            !fetch_status(addr, client_config(Some(&rogue))).await.0,
            "server must reject a client cert from another CA even with the pinned CN"
        );

        // (4) No client cert → the server rejects at the handshake.
        assert!(
            !fetch_status(addr, client_config(None)).await.0,
            "server must reject a client with no cert"
        );
    }

    /// Rotation without a restart: swapping the server cert/key and the client CA
    /// on disk is picked up by the next handshake, and a broken swap keeps the
    /// last good material.
    #[tokio::test]
    async fn rotated_files_are_picked_up_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (crt_p, key_p, ca_p) = (
            dir.path().join("control.crt"),
            dir.path().join("control.key"),
            dir.path().join("client-ca.crt"),
        );
        let old_ca = gen_ca();
        let old_srv = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&crt_p, old_srv.cert.pem()).unwrap();
        std::fs::write(&key_p, old_srv.key_pair.serialize_pem()).unwrap();
        std::fs::write(&ca_p, old_ca.0.pem()).unwrap();

        let cfg = build_server_config(
            path_str(&crt_p),
            path_str(&key_p),
            path_str(&ca_p),
            "cp-client",
            Duration::ZERO, // check on every handshake
        )
        .unwrap();
        let addr = spawn_server(cfg).await;

        let old_client = client_config(Some(&client_leaf(&old_ca, "cp-client")));
        let (ok, presented) = fetch_status(addr, old_client.clone()).await;
        assert!(ok, "the initial material serves");
        assert_eq!(presented.as_deref(), Some(old_srv.cert.der().as_ref()));

        // The control plane rotates everything.
        let new_ca = gen_ca();
        let new_srv = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        replace(&crt_p, &new_srv.cert.pem());
        replace(&key_p, &new_srv.key_pair.serialize_pem());
        replace(&ca_p, &new_ca.0.pem());

        let new_client = client_config(Some(&client_leaf(&new_ca, "cp-client")));
        let (ok, presented) = fetch_status(addr, new_client.clone()).await;
        assert!(ok, "a client of the rotated CA is accepted");
        assert_eq!(
            presented.as_deref(),
            Some(new_srv.cert.der().as_ref()),
            "the rotated server cert is presented"
        );
        assert!(
            !fetch_status(addr, old_client).await.0,
            "a client of the replaced CA is no longer trusted"
        );

        // A broken rotation (garbage CA, key of another cert) keeps the last good set.
        replace(&ca_p, "not a certificate\n");
        replace(&key_p, &rcgen::KeyPair::generate().unwrap().serialize_pem());
        let (ok, presented) = fetch_status(addr, new_client).await;
        assert!(ok, "a failed reload keeps serving the previous material");
        assert_eq!(presented.as_deref(), Some(new_srv.cert.der().as_ref()));
    }

    #[test]
    fn reloading_is_throttled() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v");
        std::fs::write(&p, "1").unwrap();
        let r = Reloading::new(
            "test value",
            vec![p.clone()],
            Duration::from_secs(3600),
            |paths: &[PathBuf]| Ok(std::fs::read_to_string(&paths[0])?),
        )
        .unwrap();
        replace(&p, "22");
        assert_eq!(*r.get(), "1", "no re-stat before the interval elapses");
    }
}
