//! Control-server TLS: the mTLS `ServerConfig` builder and the PEM loaders.
//!
//! **Security: mTLS, fail-closed.** [`control_tls_from_env`] reads
//! `WAL_LISTENER_CONTROL_TLS_CERT` / `_TLS_KEY` / `_CLIENT_CA`; the accepted
//! `TcpStream` is wrapped in a `tokio_rustls::TlsAcceptor`: we present the control
//! server cert and require + verify the client against the client CA
//! (`WebPkiClientVerifier`: CA chain, validity, clientAuth EKU).
//!
//! **Identity = the CA.** The client CA is a dedicated per-listener control CA that
//! only the control plane holds, so a cert chaining to it *is* the control plane;
//! there is no extra Subject-CN pin. `WAL_LISTENER_CONTROL_CLIENT_CN` is deprecated
//! and ignored (logged once) so an operator still rendering it keeps starting.
//!
//! **Rotation = restart.** The files are read once at startup. The control plane
//! rotates them by rewriting the K8s Secret and rolling the pod.
//!
//! With none of the TLS vars set the process refuses to start, unless
//! `WAL_LISTENER_CONTROL_INSECURE=1` explicitly opts into plain HTTP (local/tests).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::pki_types::pem::{self, PemObject};

/// The env var that opts into serving the control API in the clear.
const INSECURE_ENV: &str = "WAL_LISTENER_CONTROL_INSECURE";

/// The deprecated client-CN pin, ignored when set.
const DEPRECATED_CN_ENV: &str = "WAL_LISTENER_CONTROL_CLIENT_CN";

/// Build the mTLS server config: present `cert`/`key`, and require + verify the
/// client against the CA chain in `client_ca` (clientAuth, no name check).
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
    // No session resumption: every connection presents and verifies a client cert.
    // The control API sees a handful of connections, so a full handshake costs nothing.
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
pub(crate) fn control_tls_from_env() -> Result<Option<Arc<rustls::ServerConfig>>> {
    control_tls_from(|var| std::env::var(var).ok())
}

/// Resolve the control-API TLS config, fail-closed. All three control-TLS path
/// vars set → mTLS (`Some`). None set → an error, unless
/// `WAL_LISTENER_CONTROL_INSECURE=1`, which serves plain HTTP (`None`) with a
/// warning. A partial set is a misconfiguration we refuse rather than silently
/// serve in the clear. The caller treats any error as fatal at startup.
fn control_tls_from(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<Arc<rustls::ServerConfig>>> {
    let present = |var| get(var).filter(|s: &String| !s.is_empty());
    if present(DEPRECATED_CN_ENV).is_some() {
        tracing::info!(
            target = "sync_replica_api",
            "{DEPRECATED_CN_ENV} is deprecated and ignored: the dedicated client CA is the identity check"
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
        (Some(c), Some(k), Some(a)) => Ok(Some(Arc::new(build_server_config(&c, &k, &a)?))),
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

    /// Leaf signed by `ca`, carrying the given EKU (e.g. clientAuth) and `cn` as
    /// its Subject Common Name.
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

        let ca = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ca_f = write_tmp(&ca.0.pem());
        let crt_f = write_tmp(&server.cert.pem());
        let key_f = write_tmp(&server.key_pair.serialize_pem());
        let paths = [
            (
                "WAL_LISTENER_CONTROL_TLS_CERT",
                path_str(crt_f.path()).to_string(),
            ),
            (
                "WAL_LISTENER_CONTROL_TLS_KEY",
                path_str(key_f.path()).to_string(),
            ),
            (
                "WAL_LISTENER_CONTROL_CLIENT_CA",
                path_str(ca_f.path()).to_string(),
            ),
            ("WAL_LISTENER_CONTROL_CLIENT_CN", "cp-client".to_string()),
        ];
        let tls = control_tls_from(|var: &str| {
            paths
                .iter()
                .find(|(k, _)| *k == var)
                .map(|(_, v)| v.clone())
        })
        .unwrap();
        assert!(tls.is_some(), "mTLS with a leftover CN");
    }

    /// Full mTLS handshake: any clientAuth cert issued by the dedicated control CA
    /// is served `/v1/status`, whatever its CN. A cert from another CA (even with
    /// the same CN), a cert from the right CA without the clientAuth EKU, and a
    /// client presenting no cert are all rejected. Uses the crate's own
    /// tokio-rustls client primitives (reqwest lacks client-cert support here).
    #[tokio::test]
    async fn mtls_requires_a_client_cert_from_the_control_ca() {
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

        // (1) A cert from the control CA → 200 + the durable frontier.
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

        // (2) Same CA, any other CN → accepted: the CA is the identity.
        let other_cn = client_leaf(&ca, "anything-else");
        assert!(
            fetch_status(addr, client_config(Some(&other_cn))).await.0,
            "the CN is not checked"
        );

        // (3) Another CA, same CN → rejected by the chain check.
        let rogue_ca = gen_ca();
        let rogue = client_leaf(&rogue_ca, "cp-client");
        assert!(
            !fetch_status(addr, client_config(Some(&rogue))).await.0,
            "server must reject a client cert from another CA"
        );

        // (4) The control CA, but a serverAuth-only cert → rejected by the EKU check.
        let server_only = gen_leaf(
            &ca.0,
            &ca.1,
            "cp-client",
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        );
        assert!(
            !fetch_status(addr, client_config(Some(&server_only)))
                .await
                .0,
            "server must reject a cert without the clientAuth EKU"
        );

        // (5) No client cert → rejected.
        assert!(
            !fetch_status(addr, client_config(None)).await.0,
            "server must reject a client with no cert"
        );
    }
}
