//! Control-server TLS: the mTLS `ServerConfig` builder, the PEM loaders, and the
//! client-CN pinning verifier.
//!
//! **Security: mTLS + client-CN pinning.** When the control-TLS env is set
//! ([`control_tls_from_env`] from `WAL_LISTENER_CONTROL_TLS_CERT` / `_TLS_KEY`
//! / `_CLIENT_CA`) the accepted `TcpStream` is wrapped in a
//! `tokio_rustls::TlsAcceptor`: we present `control-server.crt` and require +
//! verify the client against `client-ca.crt`. On top of the `WebPkiClientVerifier`
//! CA-chain + clientAuth checks, [`CnPinningVerifier`] pins the client cert's
//! Subject CN to `WAL_LISTENER_CONTROL_CLIENT_CN` (MANDATORY when mTLS is on)
//! — so trust is scoped to the control plane's specific identity, not to anything
//! the client CA signs. rustls has no native client-name check (it only checks
//! server names, SAN-only, in the other direction), hence the custom verifier.
//! With the TLS env unset the caller falls back to plain HTTP (local/tests).

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::pki_types::pem::{self, PemObject};
use x509_cert::Certificate as X509Certificate;
use x509_cert::der::Decode;
use x509_cert::der::asn1::ObjectIdentifier;

/// Build the mTLS server config: present `cert`/`key`, require + verify the
/// client against the CA chain in `client_ca` (clientAuth, no hostname check),
/// AND pin the client cert's Subject CN to `expected_cn` (client-identity
/// pinning — see [`CnPinningVerifier`]).
fn build_server_config(
    cert_path: &str,
    key_path: &str,
    client_ca_path: &str,
    expected_cn: &str,
) -> Result<rustls::ServerConfig> {
    let mut roots = rustls::RootCertStore::empty();
    load_pem_roots(client_ca_path, &mut roots)
        .with_context(|| format!("control client-ca {client_ca_path}"))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let webpki = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| anyhow::anyhow!("build client-cert verifier: {e}"))?;
    let verifier = Arc::new(CnPinningVerifier {
        inner: webpki,
        expected_cn: expected_cn.to_string(),
    });

    let certs = load_cert_chain(cert_path).with_context(|| format!("control cert {cert_path}"))?;
    let key = load_private_key(key_path).with_context(|| format!("control key {key_path}"))?;

    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| anyhow::anyhow!("tls protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("control server cert/key: {e}"))
}

/// OID 2.5.4.3 (`id-at-commonName`).
const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

/// A `ClientCertVerifier` that wraps rustls's `WebPkiClientVerifier` (CA-chain +
/// `clientAuth` EKU + validity) and additionally pins the client cert's Subject
/// Common Name to `expected_cn`.
///
/// Identity-based, NOT fingerprint-based: the control plane may rotate its client
/// cert freely as long as the new cert keeps the same CN and still chains to the
/// configured client CA. rustls has no built-in client-name check (it only checks
/// server names, SAN-only, in the other direction), so this is the standard
/// custom-verifier extension point. It rejects any other identity the client CA
/// might sign.
#[derive(Debug)]
struct CnPinningVerifier {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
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

impl rustls::server::danger::ClientCertVerifier for CnPinningVerifier {
    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        // 1) CA-chain + clientAuth EKU + validity (webpki does the heavy lifting).
        let verified = self
            .inner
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

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

/// PEM loaders for the control mTLS server. This server is generic HTTPS serving
/// (hyper + tokio-rustls + `WebPkiClientVerifier`), so it owns these trivial
/// PEM wrappers directly rather than borrowing wal-rus's PG-client
/// TLS loaders — no cross-crate coupling for ~30 LOC. (The genuinely non-trivial
/// TLS reuse — `build_client_config` + the libpq sslmode verifiers — stays in
/// `walrus` and is used by the sync replication path in `crate::listener::replication::conn`.)
fn load_cert_chain(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let certs = rustls::pki_types::CertificateDer::pem_reader_iter(std::fs::File::open(path)?)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("parse PEM: {e}"))?;
    if certs.is_empty() {
        bail!("no certificates found in {path}");
    }
    Ok(certs)
}

fn load_private_key(path: &str) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    rustls::pki_types::PrivateKeyDer::from_pem_reader(std::fs::File::open(path)?).map_err(|e| {
        match e {
            pem::Error::NoItemsFound => {
                anyhow::anyhow!("no private key found in {path} (encrypted keys unsupported)")
            }
            e => anyhow::anyhow!("parse private key PEM: {e}"),
        }
    })
}

fn load_pem_roots(path: &str, roots: &mut rustls::RootCertStore) -> Result<()> {
    let mut added = 0usize;
    for cert in rustls::pki_types::CertificateDer::pem_reader_iter(std::fs::File::open(path)?) {
        roots
            .add(cert.map_err(|e| anyhow::anyhow!("parse PEM: {e}"))?)
            .map_err(|e| anyhow::anyhow!("add root cert: {e}"))?;
        added += 1;
    }
    if added == 0 {
        bail!("no certificates found in {path}");
    }
    Ok(())
}

/// Resolve the control-API TLS config from the environment. All-or-nothing on
/// the three control-TLS path vars: none set → plain HTTP; all three set → mTLS;
/// a partial set is a misconfiguration we refuse rather than silently serve in
/// the clear. When mTLS is on, `WAL_LISTENER_CONTROL_CLIENT_CN` (the expected
/// client-cert Subject CN) is MANDATORY — we refuse to serve without client-
/// identity pinning rather than trust any cert the client CA happens to sign.
pub(crate) fn control_tls_from_env() -> Result<Option<Arc<rustls::ServerConfig>>> {
    let present = |var| std::env::var(var).ok().filter(|s: &String| !s.is_empty());
    let cert = present("WAL_LISTENER_CONTROL_TLS_CERT");
    let key = present("WAL_LISTENER_CONTROL_TLS_KEY");
    let ca = present("WAL_LISTENER_CONTROL_CLIENT_CA");
    let cn = present("WAL_LISTENER_CONTROL_CLIENT_CN");
    match (cert, key, ca) {
        (None, None, None) => Ok(None),
        (Some(c), Some(k), Some(a)) => {
            let cn = cn.ok_or_else(|| {
                anyhow::anyhow!(
                    "control-API mTLS requires WAL_LISTENER_CONTROL_CLIENT_CN (the expected \
                     client-cert Subject CN) — refusing to serve without client-identity pinning"
                )
            })?;
            Ok(Some(Arc::new(build_server_config(&c, &k, &a, &cn)?)))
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

    // ---------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------

    #[test]
    fn build_server_config_accepts_ca_and_matching_identity() {
        let (ca, ca_key) = gen_ca();
        // A self-signed server identity (the client side isn't exercised here).
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ca_f = write_tmp(&ca.pem());
        let _ = &ca_key; // ca cert alone is the trust anchor
        let crt_f = write_tmp(&server.cert.pem());
        let key_f = write_tmp(&server.key_pair.serialize_pem());

        build_server_config(
            crt_f.path().to_str().unwrap(),
            key_f.path().to_str().unwrap(),
            ca_f.path().to_str().unwrap(),
            "cp-client",
        )
        .expect("config builds from a valid CA + identity");
    }

    #[test]
    fn private_key_rejects_encrypted_pem() {
        let enc = write_tmp(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAEC\n-----END ENCRYPTED PRIVATE KEY-----\n",
        );
        let err = load_private_key(enc.path().to_str().unwrap()).unwrap_err();
        assert!(
            err.to_string().contains("encrypted keys unsupported"),
            "{err}"
        );
    }

    /// Full mTLS handshake: a client presenting a CA-signed clientAuth cert with
    /// the pinned CN is served `/v1/status`; a same-CA cert with the wrong CN and
    /// a client presenting no cert are both rejected. Uses the crate's own
    /// tokio-rustls client primitives (reqwest lacks client-cert support here).
    #[tokio::test]
    async fn mtls_requires_a_valid_client_cert() {
        let (ca, ca_key) = gen_ca();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let (client, client_key) = gen_leaf(
            &ca,
            &ca_key,
            "cp-client",
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        );

        let ca_f = write_tmp(&ca.pem());
        let srv_crt = write_tmp(&server.cert.pem());
        let srv_key = write_tmp(&server.key_pair.serialize_pem());
        let cfg = build_server_config(
            srv_crt.path().to_str().unwrap(),
            srv_key.path().to_str().unwrap(),
            ca_f.path().to_str().unwrap(),
            "cp-client", // pinned client identity
        )
        .unwrap();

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

        // Client trusts any server cert (the CP verifies CA-chain only, not
        // hostname); what we exercise here is the *server's* client-cert gate.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

        // (1) With a valid client cert → 200 + the durable frontier.
        let cli_crt = write_tmp(&client.pem());
        let cli_key = write_tmp(&client_key.serialize_pem());
        let chain = load_cert_chain(cli_crt.path().to_str().unwrap()).unwrap();
        let key = load_private_key(cli_key.path().to_str().unwrap()).unwrap();
        let with_cert = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServerCert))
            .with_client_auth_cert(chain, key)
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(with_cert));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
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
        let (wrong, wrong_key) = gen_leaf(
            &ca,
            &ca_key,
            "attacker",
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        );
        let wrong_crt = write_tmp(&wrong.pem());
        let wrong_key_f = write_tmp(&wrong_key.serialize_pem());
        let chain = load_cert_chain(wrong_crt.path().to_str().unwrap()).unwrap();
        let key = load_private_key(wrong_key_f.path().to_str().unwrap()).unwrap();
        let wrong_cn = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServerCert))
            .with_client_auth_cert(chain, key)
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(wrong_cn));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let served_200 = match connector.connect(server_name.clone(), tcp).await {
            Err(_) => false,
            Ok(mut tls) => {
                let _ = tls
                    .write_all(b"GET /v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    .await;
                let mut resp = Vec::new();
                tls.read_to_end(&mut resp).await.is_ok()
                    && String::from_utf8_lossy(&resp).contains("200 OK")
            }
        };
        assert!(
            !served_200,
            "server must reject a client whose CN is not the pinned identity"
        );

        // (3) No client cert → the server rejects at the handshake.
        let no_cert = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServerCert))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(no_cert));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        // TLS 1.2 rejects at the handshake; TLS 1.3 completes the client flight
        // and the server's missing-cert alert surfaces on the first read. Either
        // way the no-cert client must never receive a 200.
        let served_200 = match connector.connect(server_name, tcp).await {
            Err(_) => false,
            Ok(mut tls) => {
                let _ = tls
                    .write_all(b"GET /v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    .await;
                let mut resp = Vec::new();
                tls.read_to_end(&mut resp).await.is_ok()
                    && String::from_utf8_lossy(&resp).contains("200 OK")
            }
        };
        assert!(!served_200, "server must reject a client with no cert");
    }
}
