//! Control-server TLS: the mTLS `ServerConfig` builder and the PEM loaders.
//!
//! **Security: mTLS, fail-closed.** [`control_tls_from_env`] reads
//! `WAL_LISTENER_CONTROL_TLS_CERT` / `_TLS_KEY` / `_CLIENT_CA`; the accepted
//! `TcpStream` is wrapped in a `tokio_rustls::TlsAcceptor`: we present the control
//! server cert and require + verify the client against the client CA
//! (`WebPkiClientVerifier`: CA chain, validity, clientAuth EKU).
//!
//! **Identity = a DNS SAN.** The client CA is the resource client CA, which also signs
//! other client certs (replication, customer), so chaining to it is not enough. After
//! the handshake and before any HTTP, [`ControlTls::peer_allowed`] requires the client
//! cert to carry a DNS SAN matching `WAL_LISTENER_CONTROL_CLIENT_NAME` (checked by
//! webpki, the same SAN matching rustls applies to server names). The Subject CN is
//! never consulted: `WAL_LISTENER_CONTROL_CLIENT_CN` is deprecated and ignored (logged
//! once) so an operator still rendering it keeps starting.
//!
//! **Rotation = restart.** The files are read once at startup. The control plane
//! rotates them by rewriting the K8s Secret and rolling the pod.
//!
//! With none of the TLS vars set the process refuses to start, unless
//! `WAL_LISTENER_CONTROL_INSECURE=1` explicitly opts into plain HTTP (local/tests).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::{self, PemObject};

/// The env var that opts into serving the control API in the clear.
const INSECURE_ENV: &str = "WAL_LISTENER_CONTROL_INSECURE";

/// The deprecated client-CN pin, ignored when set.
const DEPRECATED_CN_ENV: &str = "WAL_LISTENER_CONTROL_CLIENT_CN";

/// The DNS name the control plane's client cert must carry as a SAN.
const CLIENT_NAME_ENV: &str = "WAL_LISTENER_CONTROL_CLIENT_NAME";

/// The control API's mTLS: the rustls config (CA chain + clientAuth EKU + mandatory
/// client cert) and the DNS SAN the client cert must also carry.
#[derive(Debug)]
pub(crate) struct ControlTls {
    pub(crate) config: Arc<rustls::ServerConfig>,
    client_name: ServerName<'static>,
}

impl ControlTls {
    /// Whether the completed handshake's client cert carries the pinned DNS SAN. No
    /// peer cert (impossible with mandatory client auth and resumption off) fails.
    pub(crate) fn peer_allowed(&self, conn: &rustls::ServerConnection) -> bool {
        let Some(der) = conn.peer_certificates().and_then(|c| c.first()) else {
            return false;
        };
        webpki::EndEntityCert::try_from(der)
            .and_then(|cert| cert.verify_is_valid_for_subject_name(&self.client_name))
            .is_ok()
    }
}

/// Parse the pinned client name; it must be a DNS name (IP SANs are not identities).
fn client_name(var: &str, raw: &str) -> Result<ServerName<'static>> {
    match ServerName::try_from(raw.to_string()) {
        Ok(name @ ServerName::DnsName(_)) => Ok(name),
        _ => bail!("{var}={raw:?} is not a valid DNS name"),
    }
}

/// Build the mTLS server config: present `cert`/`key`, and require + verify the
/// client against the CA chain in `client_ca` (clientAuth). The client's name is
/// checked after the handshake ([`ControlTls::peer_allowed`]).
fn build_server_config(
    cert_path: &str,
    key_path: &str,
    client_ca_path: &str,
) -> Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut roots = rustls::RootCertStore::empty();
    load_pem_roots(Path::new(client_ca_path), &mut roots)
        .with_context(|| format!("control client-ca {client_ca_path}"))?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| anyhow::anyhow!("build client-cert verifier: {e}"))?;

    let certs = load_cert_chain(Path::new(cert_path))
        .with_context(|| format!("control cert {cert_path}"))?;
    let key =
        load_private_key(Path::new(key_path)).with_context(|| format!("control key {key_path}"))?;

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| anyhow::anyhow!("tls protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("control server cert/key: {e}"))?;
    // No session resumption: every connection presents and verifies a client cert, so
    // there is always a peer cert for the SAN pin. The control API sees a handful of
    // connections, so a full handshake costs nothing.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// PEM loaders for the control mTLS server. This server is generic HTTPS serving
/// (hyper + tokio-rustls + `WebPkiClientVerifier`), so it owns these trivial
/// PEM wrappers directly rather than borrowing wal-rus's PG-client
/// TLS loaders — no cross-crate coupling for ~30 LOC. (The genuinely non-trivial
/// TLS reuse — `build_client_config` + the libpq sslmode verifiers — stays in
/// `walrus` and is used by the sync replication path in `crate::listener::replication::conn`.)
fn load_cert_chain(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let certs = rustls::pki_types::CertificateDer::pem_reader_iter(std::fs::File::open(path)?)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("parse PEM: {e}"))?;
    if certs.is_empty() {
        bail!("no certificates found in {}", path.display());
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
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

fn load_pem_roots(path: &Path, roots: &mut rustls::RootCertStore) -> Result<()> {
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
pub(crate) fn control_tls_from_env() -> Result<Option<Arc<ControlTls>>> {
    control_tls_from(|var| std::env::var(var).ok())
}

/// Resolve the control-API TLS config, fail-closed. All three control-TLS path
/// vars set → mTLS (`Some`), which also requires a valid `WAL_LISTENER_CONTROL_CLIENT_NAME`. None set → an error, unless
/// `WAL_LISTENER_CONTROL_INSECURE=1`, which serves plain HTTP (`None`) with a
/// warning. A partial set is a misconfiguration we refuse rather than silently
/// serve in the clear. The caller treats any error as fatal at startup.
fn control_tls_from(get: impl Fn(&str) -> Option<String>) -> Result<Option<Arc<ControlTls>>> {
    let present = |var| get(var).filter(|s: &String| !s.is_empty());
    if present(DEPRECATED_CN_ENV).is_some() {
        tracing::info!(
            target = "sync_replica_api",
            "{DEPRECATED_CN_ENV} is deprecated and ignored: the client cert's DNS SAN ({CLIENT_NAME_ENV}) is the identity check"
        );
    }
    let cert = present("WAL_LISTENER_CONTROL_TLS_CERT");
    let key = present("WAL_LISTENER_CONTROL_TLS_KEY");
    let ca = present("WAL_LISTENER_CONTROL_CLIENT_CA");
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
                 _CLIENT_CA, or {INSECURE_ENV}=1 to serve plain HTTP (local/tests only)"
            )
        }
        (Some(c), Some(k), Some(a)) => {
            let name = present(CLIENT_NAME_ENV).ok_or_else(|| {
                anyhow::anyhow!(
                    "control-API mTLS requires {CLIENT_NAME_ENV} (the DNS SAN the control \
                     plane's client cert must carry)"
                )
            })?;
            Ok(Some(Arc::new(ControlTls {
                client_name: client_name(CLIENT_NAME_ENV, &name)?,
                config: Arc::new(build_server_config(&c, &k, &a)?),
            })))
        }
        _ => bail!(
            "control-API mTLS needs all of WAL_LISTENER_CONTROL_TLS_CERT / _TLS_KEY / _CLIENT_CA"
        ),
    }
}

/// The admin API's mTLS vars: the port, the cert/key it presents, the CA that signs
/// the operator's client cert, and the DNS SAN that cert must carry.
const ADMIN_TLS_ENV: [&str; 5] = [
    "WAL_LISTENER_ADMIN_TLS_PORT",
    "WAL_LISTENER_ADMIN_TLS_CERT",
    "WAL_LISTENER_ADMIN_TLS_KEY",
    "WAL_LISTENER_ADMIN_CLIENT_CA",
    "WAL_LISTENER_ADMIN_CLIENT_NAME",
];

/// Resolve the admin API's mTLS port and config; see [`admin_tls_from`].
pub(crate) fn admin_tls_from_env() -> Result<Option<(u16, Arc<ControlTls>)>> {
    admin_tls_from(|var| std::env::var(var).ok())
}

/// The admin API's mTLS: the same checks as the control API (CA chain, clientAuth,
/// DNS SAN pin) against its own CA, which the cluster issues. None of
/// [`ADMIN_TLS_ENV`] set → `None` (no mTLS port); a partial set is an error.
fn admin_tls_from(get: impl Fn(&str) -> Option<String>) -> Result<Option<(u16, Arc<ControlTls>)>> {
    let [port, cert, key, ca, name] =
        ADMIN_TLS_ENV.map(|var| get(var).filter(|s: &String| !s.is_empty()));
    match (port, cert, key, ca, name) {
        (None, None, None, None, None) => Ok(None),
        (Some(p), Some(c), Some(k), Some(a), Some(n)) => {
            let port = p
                .parse::<u16>()
                .with_context(|| format!("{}={p:?}", ADMIN_TLS_ENV[0]))?;
            let tls = ControlTls {
                client_name: client_name(ADMIN_TLS_ENV[4], &n)?,
                config: Arc::new(build_server_config(&c, &k, &a)?),
            };
            Ok(Some((port, Arc::new(tls))))
        }
        _ => bail!("admin-API mTLS needs all of {}", ADMIN_TLS_ENV.join(" / ")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ApiState, serve};
    use super::*;
    use crate::listener::SharedState;
    use std::io::Write as _;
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

    /// Self-signed CA (a valid trust anchor for the client-cert verifier).
    fn gen_ca() -> (rcgen::Certificate, rcgen::KeyPair) {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        (cert, key)
    }

    /// The pinned control-plane client name the tests serve with.
    const CP_NAME: &str = "abc123.control.wal-listener.ubicloud.internal";

    /// Leaf signed by `ca`, carrying the given EKU (e.g. clientAuth), `cn` as its
    /// Subject Common Name, and exactly `sans` as DNS SANs (none → a CN-only cert).
    fn gen_leaf(
        ca: &(rcgen::Certificate, rcgen::KeyPair),
        cn: &str,
        sans: &[&str],
        eku: rcgen::ExtendedKeyUsagePurpose,
    ) -> (rcgen::Certificate, rcgen::KeyPair) {
        let mut p =
            rcgen::CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.extended_key_usages = vec![eku];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &ca.0, &ca.1).unwrap();
        (cert, key)
    }

    /// A clientAuth leaf under `ca` with the given CN and DNS SANs.
    fn client_leaf(
        ca: &(rcgen::Certificate, rcgen::KeyPair),
        cn: &str,
        sans: &[&str],
    ) -> (rcgen::Certificate, rcgen::KeyPair) {
        gen_leaf(ca, cn, sans, rcgen::ExtendedKeyUsagePurpose::ClientAuth)
    }

    /// Client-side verifier that accepts any server cert. The tests drive the
    /// SERVER's client-cert gate (mTLS) — the opposite direction — so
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
        fetch(addr, cfg, "/v1/status").await
    }

    /// `GET path` over mTLS; see [`fetch_status`].
    async fn fetch(
        addr: std::net::SocketAddr,
        cfg: Arc<rustls::ClientConfig>,
        path: &str,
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
        let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let _ = tls.write_all(req.as_bytes()).await;
        let mut resp = Vec::new();
        let ok = tls.read_to_end(&mut resp).await.is_ok()
            && String::from_utf8_lossy(&resp).contains("200 OK");
        (ok, server_cert)
    }

    /// Serve the control API on an ephemeral port with `cfg`, pinned to [`CP_NAME`].
    async fn spawn_server(cfg: rustls::ServerConfig) -> std::net::SocketAddr {
        let tls = ControlTls {
            config: Arc::new(cfg),
            client_name: client_name(CLIENT_NAME_ENV, CP_NAME).unwrap(),
        };
        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(0x4FE2000, Ordering::Release); // 0/4FE2000
        let state = Arc::new(ApiState {
            shared_state,
            uploader: None,
            prev_instance_stamp_frontier: 0,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, state, Some(Arc::new(tls))));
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

        let err = control_tls_from(env(&[])).unwrap_err();
        assert!(err.to_string().contains("requires mTLS"), "{err}");

        for not_one in ["0", "true", ""] {
            assert!(
                control_tls_from(env(&[(INSECURE_ENV, not_one)])).is_err(),
                "{INSECURE_ENV}={not_one:?} must not enable plain HTTP"
            );
        }

        let plain = control_tls_from(env(&[(INSECURE_ENV, "1")]))
            .expect("the explicit opt-in serves plain HTTP");
        assert!(plain.is_none());

        // A partial set is still refused, opt-in or not.
        let partial = control_tls_from(env(&[
            (INSECURE_ENV, "1"),
            ("WAL_LISTENER_CONTROL_TLS_CERT", "/x.crt"),
        ]))
        .unwrap_err();
        assert!(partial.to_string().contains("needs all of"), "{partial}");
    }

    /// The env for a full mTLS set over freshly generated files; `extra` adds/overrides.
    fn mtls_env(
        extra: &[(&'static str, &'static str)],
    ) -> (
        Vec<tempfile::NamedTempFile>,
        impl Fn(&str) -> Option<String> + use<>,
    ) {
        let ca = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let files = vec![
            write_tmp(&server.cert.pem()),
            write_tmp(&server.key_pair.serialize_pem()),
            write_tmp(&ca.0.pem()),
        ];
        let mut map: std::collections::HashMap<String, String> = [
            "WAL_LISTENER_CONTROL_TLS_CERT",
            "WAL_LISTENER_CONTROL_TLS_KEY",
            "WAL_LISTENER_CONTROL_CLIENT_CA",
        ]
        .iter()
        .zip(&files)
        .map(|(k, f)| (k.to_string(), path_str(f.path()).to_string()))
        .collect();
        for (k, v) in extra {
            map.insert(k.to_string(), v.to_string());
        }
        (files, move |var: &str| map.get(var).cloned())
    }

    /// mTLS without the pinned client name (or with one that is not a DNS name) is
    /// a startup error.
    #[test]
    fn mtls_requires_a_valid_client_name() {
        let (_files, env) = mtls_env(&[]);
        let err = control_tls_from(env).expect_err("no client name");
        assert!(err.to_string().contains(CLIENT_NAME_ENV), "{err}");

        for bad in ["not a name", "10.0.0.5"] {
            let (_files, env) = mtls_env(&[(CLIENT_NAME_ENV, bad)]);
            assert!(control_tls_from(env).is_err(), "{bad:?} must be refused");
        }

        let (_files, env) = mtls_env(&[(CLIENT_NAME_ENV, CP_NAME)]);
        assert!(control_tls_from(env).unwrap().is_some());
    }

    /// The deprecated CN env neither breaks startup nor changes the outcome.
    #[test]
    fn a_leftover_client_cn_is_ignored() {
        let plain = control_tls_from(|var: &str| match var {
            "WAL_LISTENER_CONTROL_CLIENT_CN" => Some("cp-client".into()),
            "WAL_LISTENER_CONTROL_INSECURE" => Some("1".into()),
            _ => None,
        })
        .expect("a leftover CN does not break startup");
        assert!(plain.is_none());

        let (_files, env) =
            mtls_env(&[(CLIENT_NAME_ENV, CP_NAME), (DEPRECATED_CN_ENV, "cp-client")]);
        assert!(
            control_tls_from(env).unwrap().is_some(),
            "mTLS with a leftover CN"
        );
    }

    /// Full mTLS handshake: a clientAuth cert from the client CA carrying the pinned
    /// DNS SAN is served `/v1/status`. Refused: the same CA with a wrong SAN or a
    /// CN-only cert (the CN equal to the pinned name), another CA with the right SAN,
    /// the right CA + SAN without the clientAuth EKU, and no client cert. Uses the
    /// crate's own tokio-rustls client primitives (reqwest lacks client-cert support).
    #[tokio::test]
    async fn mtls_pins_the_client_by_dns_san() {
        let ca = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();

        let ca_f = write_tmp(&ca.0.pem());
        let srv_crt = write_tmp(&server.cert.pem());
        let srv_key = write_tmp(&server.key_pair.serialize_pem());
        let cfg = build_server_config(
            path_str(srv_crt.path()),
            path_str(srv_key.path()),
            path_str(ca_f.path()),
        )
        .unwrap();
        let addr = spawn_server(cfg).await;

        // (1) Right CA + right SAN → 200 + the durable frontier.
        let good = client_leaf(&ca, "cp", &[CP_NAME]);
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

        let refused = [
            // Same CA (it also signs replication/customer certs), wrong SAN.
            ("a wrong SAN", client_leaf(&ca, "repl", &["repl.example"])),
            // CN equal to the pinned name but no SAN: the CN is never consulted.
            ("a CN-only cert", client_leaf(&ca, CP_NAME, &[])),
            // Right SAN, another CA: the chain check.
            ("another CA", client_leaf(&gen_ca(), "cp", &[CP_NAME])),
            // Right CA + SAN but serverAuth only: the EKU check.
            (
                "no clientAuth EKU",
                gen_leaf(
                    &ca,
                    "cp",
                    &[CP_NAME],
                    rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                ),
            ),
        ];
        for (why, identity) in &refused {
            assert!(
                !fetch_status(addr, client_config(Some(identity))).await.0,
                "server must refuse a client cert with {why}"
            );
        }

        // No client cert → refused.
        assert!(
            !fetch_status(addr, client_config(None)).await.0,
            "server must refuse a client with no cert"
        );
    }

    /// The SAN pin itself: no peer cert (what a resumed session would have) fails, as
    /// do a wrong SAN and a CN-only cert.
    #[test]
    fn peer_allowed_needs_a_peer_cert_with_the_pinned_san() {
        let ca = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ca_f = write_tmp(&ca.0.pem());
        let srv_crt = write_tmp(&server.cert.pem());
        let srv_key = write_tmp(&server.key_pair.serialize_pem());
        let cfg = build_server_config(
            path_str(srv_crt.path()),
            path_str(srv_key.path()),
            path_str(ca_f.path()),
        )
        .unwrap();
        assert_eq!(cfg.send_tls13_tickets, 0, "no resumption tickets");
        let tls = ControlTls {
            config: Arc::new(cfg),
            client_name: client_name(CLIENT_NAME_ENV, CP_NAME).unwrap(),
        };
        let fresh = rustls::ServerConnection::new(tls.config.clone()).unwrap();
        assert!(fresh.peer_certificates().is_none());
        assert!(!tls.peer_allowed(&fresh), "no peer cert must be refused");
    }

    /// The admin mTLS vars are all-or-nothing: none → no mTLS port, a partial set or a
    /// bad port / client name → an error, the full set → the port and config.
    #[test]
    fn admin_tls_needs_every_var_or_none() {
        assert!(admin_tls_from(|_| None).unwrap().is_none());

        let ca = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let files = [
            write_tmp(&server.cert.pem()),
            write_tmp(&server.key_pair.serialize_pem()),
            write_tmp(&ca.0.pem()),
        ];
        let env = |overrides: &[(&str, &str)]| {
            let mut map: std::collections::HashMap<String, String> = ADMIN_TLS_ENV[1..4]
                .iter()
                .zip(&files)
                .map(|(k, f)| (k.to_string(), path_str(f.path()).to_string()))
                .collect();
            map.insert(ADMIN_TLS_ENV[0].into(), "8446".into());
            map.insert(ADMIN_TLS_ENV[4].into(), CP_NAME.into());
            for (k, v) in overrides {
                map.insert(k.to_string(), v.to_string());
            }
            move |var: &str| map.get(var).cloned().filter(|v| !v.is_empty())
        };

        let (port, _) = admin_tls_from(env(&[])).unwrap().expect("full set");
        assert_eq!(port, 8446);
        for (var, bad) in [
            (ADMIN_TLS_ENV[0], ""),
            (ADMIN_TLS_ENV[0], "not-a-port"),
            (ADMIN_TLS_ENV[2], ""),
            (ADMIN_TLS_ENV[4], ""),
            (ADMIN_TLS_ENV[4], "10.0.0.5"),
        ] {
            assert!(
                admin_tls_from(env(&[(var, bad)])).is_err(),
                "{var}={bad:?} must be refused"
            );
        }
    }

    /// The admin API over mTLS serves a client cert from its CA carrying the pinned DNS
    /// SAN, and refuses a wrong SAN, another CA, and no client cert.
    #[tokio::test]
    async fn admin_mtls_pins_the_client_by_dns_san() {
        let ca = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ca_f = write_tmp(&ca.0.pem());
        let srv_crt = write_tmp(&server.cert.pem());
        let srv_key = write_tmp(&server.key_pair.serialize_pem());
        let tls = ControlTls {
            config: Arc::new(
                build_server_config(
                    path_str(srv_crt.path()),
                    path_str(srv_key.path()),
                    path_str(ca_f.path()),
                )
                .unwrap(),
            ),
            client_name: client_name(ADMIN_TLS_ENV[4], CP_NAME).unwrap(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::listener::admin::serve(
            listener,
            Arc::new(SharedState::default()),
            Some(Arc::new(tls)),
        ));

        let good = client_leaf(&ca, "operator", &[CP_NAME]);
        assert!(
            fetch(addr, client_config(Some(&good)), "/validate-shutdown")
                .await
                .0
        );
        let refused = [
            (
                "a wrong SAN",
                Some(client_leaf(&ca, "x", &["other.example"])),
            ),
            ("another CA", Some(client_leaf(&gen_ca(), "x", &[CP_NAME]))),
            ("no client cert", None),
        ];
        for (why, identity) in &refused {
            assert!(
                !fetch(addr, client_config(identity.as_ref()), "/validate-shutdown")
                    .await
                    .0,
                "admin API must refuse {why}"
            );
        }
    }
}
