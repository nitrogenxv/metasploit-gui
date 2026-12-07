//! TLS policy and certificate pinning.
//!
//! `PinnedSha256` and `InsecureAcceptAny` deliberately do NOT validate the certificate chain,
//! the hostname, or the validity period (msfrpcd uses self-signed, often expired, certificates
//! issued for no particular name). `PinnedSha256` instead requires the leaf certificate's SHA-256
//! to equal the pin and still verifies the TLS handshake signature, so the peer must hold the
//! private key of the pinned certificate. `InsecureAcceptAny` checks only the handshake signature
//! and is open to man-in-the-middle attacks.

use crate::error::RpcError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

/// How the server certificate is validated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TlsPolicy {
    /// Normal validation against the webpki root set (default).
    #[default]
    Verify,
    /// Accept only a server certificate whose SHA-256 (over the DER) equals this value.
    /// The handshake signature is still verified, so the server must hold the pinned key.
    /// Hostname, expiry and chain checks are intentionally skipped: the pin is the trust anchor.
    PinnedSha256([u8; 32]),
    /// INSECURE: accept any certificate. Allows trivial man-in-the-middle attacks.
    /// Only for throw-away lab setups behind an explicit user opt-in.
    InsecureAcceptAny,
}

/// SHA-256 of a DER certificate.
pub fn sha256_der(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// True if `cert_der` hashes to `pin`.
pub fn fingerprint_matches(cert_der: &[u8], pin: &[u8; 32]) -> bool {
    sha256_der(cert_der) == *pin
}

/// `AA:BB:..` uppercase hex form for display and config storage.
pub fn format_fingerprint(fp: &[u8; 32]) -> String {
    fp.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Parse a fingerprint written as 64 hex digits, with optional `:` / space separators.
pub fn parse_fingerprint(s: &str) -> Option<[u8; 32]> {
    let digits: Vec<u8> = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' '))
        .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<_>>()?;
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(digits.chunks(2)) {
        *o = pair[0] << 4 | pair[1];
    }
    Some(out)
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Verifier for pin / accept-any modes. Intentionally skips chain, hostname and expiry checks;
/// with a pin it requires the leaf SHA-256 to match, and it always verifies the handshake signature.
#[derive(Debug)]
struct PinVerifier {
    pin: Option<[u8; 32]>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match &self.pin {
            Some(pin) if !fingerprint_matches(end_entity.as_ref(), pin) => {
                Err(rustls::Error::General(
                    "server certificate fingerprint does not match the pinned value".into(),
                ))
            }
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Build the rustls client config for a policy.
pub(crate) fn client_config(policy: TlsPolicy) -> Result<ClientConfig, RpcError> {
    let tls_err = |e: rustls::Error| RpcError::Tls {
        method: "tls.config".into(),
        message: e.to_string(),
    };
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(tls_err)?;
    let pin = match policy {
        TlsPolicy::Verify => {
            let roots = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            return Ok(builder.with_root_certificates(roots).with_no_client_auth());
        }
        TlsPolicy::PinnedSha256(fp) => Some(fp),
        TlsPolicy::InsecureAcceptAny => None,
    };
    let verifier = PinVerifier {
        pin,
        algs: provider.signature_verification_algorithms,
    };
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

/// Trust-on-first-use helper: connect, complete the handshake without validating, and return
/// the SHA-256 fingerprint of the server's leaf certificate. Show it to the user before pinning.
pub async fn fetch_server_fingerprint(host: &str, port: u16) -> Result<[u8; 32], RpcError> {
    const M: &str = "tls.fetch_fingerprint";
    let tls_err = |m: String| RpcError::Tls {
        method: M.into(),
        message: m,
    };
    let cfg = client_config(TlsPolicy::InsecureAcceptAny)?;
    let name = ServerName::try_from(host.to_owned()).map_err(|e| tls_err(e.to_string()))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let fut = async {
        let tcp = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|e| RpcError::transport(M, e))?;
        let tls = connector
            .connect(name, tcp)
            .await
            .map_err(|e| tls_err(e.to_string()))?;
        let cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or_else(|| tls_err("server presented no certificate".into()))?;
        Ok(sha256_der(cert.as_ref()))
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| RpcError::Timeout { method: M.into() })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_compare() {
        let der = b"not really a cert";
        let fp = sha256_der(der);
        assert!(fingerprint_matches(der, &fp));
        assert!(!fingerprint_matches(b"other", &fp));
        let mut bad = fp;
        bad[31] ^= 1;
        assert!(!fingerprint_matches(der, &bad));
    }

    #[test]
    fn fingerprint_text_roundtrip() {
        let fp = sha256_der(b"x");
        let s = format_fingerprint(&fp);
        assert_eq!(s.len(), 95);
        assert_eq!(parse_fingerprint(&s), Some(fp));
        assert_eq!(
            parse_fingerprint(&s.to_lowercase().replace(':', "")),
            Some(fp)
        );
        assert_eq!(parse_fingerprint("zz"), None);
        assert_eq!(parse_fingerprint(&s[..94]), None);
    }

    #[test]
    fn pin_verifier_accepts_only_match() {
        let der = CertificateDer::from(b"cert-bytes".to_vec());
        let name = ServerName::try_from("localhost").unwrap();
        let algs = provider().signature_verification_algorithms;
        let ok = PinVerifier {
            pin: Some(sha256_der(b"cert-bytes")),
            algs,
        };
        let bad = PinVerifier {
            pin: Some([0; 32]),
            algs,
        };
        let any = PinVerifier { pin: None, algs };
        let now = UnixTime::now();
        assert!(ok.verify_server_cert(&der, &[], &name, &[], now).is_ok());
        assert!(bad.verify_server_cert(&der, &[], &name, &[], now).is_err());
        assert!(any.verify_server_cert(&der, &[], &name, &[], now).is_ok());
    }
}
