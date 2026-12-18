//! Certificate-key identity shared by the native agent and gateway. Pins must
//! come from an authenticated enrollment/API response, never an unauthenticated
//! origin probe. TLS handshake signatures still prove possession of the key.
use anyhow::{Context, Result};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, Error, SignatureScheme,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn spki_sha256(certificate: &[u8]) -> Result<[u8; 32]> {
    let (remaining, certificate) = x509_parser::parse_x509_certificate(certificate)
        .map_err(|_| anyhow::anyhow!("invalid certificate"))?;
    anyhow::ensure!(remaining.is_empty(), "trailing certificate data");
    Ok(Sha256::digest(certificate.public_key().raw).into())
}
struct Pinned {
    expected: [u8; 32],
    verify_name: bool,
    verify_time: bool,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}
impl std::fmt::Debug for Pinned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedCertificateKey")
            .finish_non_exhaustive()
    }
}
impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        let actual = spki_sha256(certificate.as_ref())
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if actual.ct_eq(&self.expected).unwrap_u8() != 1 {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        if self.verify_name {
            let cert = rustls::server::ParsedCertificate::try_from(certificate)?;
            rustls::client::verify_server_name(&cert, name)?;
        }
        if self.verify_time {
            let (_, cert) = x509_parser::parse_x509_certificate(certificate.as_ref())
                .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
            let timestamp = i128::from(now.as_secs());
            if timestamp < i128::from(cert.validity().not_before.timestamp()) {
                return Err(Error::InvalidCertificate(rustls::CertificateError::NotValidYet));
            }
            if timestamp > i128::from(cert.validity().not_after.timestamp()) {
                return Err(Error::InvalidCertificate(rustls::CertificateError::Expired));
            }
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
/// A supplied pin is the trust anchor. Public CA/name validation remains the
/// default for every endpoint without an explicitly authenticated pin.
pub fn pinned_client_config(pin: &str) -> Result<rustls::ClientConfig> {
    config(pin, false)
}

/// The bootstrap clock uses an authenticated key and a monotonic timestamp.
/// Certificate dates become meaningful after the signed clock response.
pub fn pinned_clock_bootstrap_config(pin: &str) -> Result<rustls::ClientConfig> {
    config(pin, true)
}

fn config(pin: &str, bootstrap: bool) -> Result<rustls::ClientConfig> {
    // Stage name checks per installation, after enrolled IPs and aliases
    // are covered by the gateway certificate.
    let strict = std::env::var("PORTHUB_PIN_VERIFY_SAN").as_deref() == Ok("1");
    let expected: [u8; 32] = hex::decode(pin)
        .context("invalid SHA256 key pin")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("SHA256 key pin must contain 32 bytes"))?;
    let provider = rustls::crypto::ring::default_provider();
    let verifier = Pinned {
        expected,
        verify_name: strict,
        verify_time: !bootstrap,
        algorithms: provider.signature_verification_algorithms,
    };
    Ok(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
            .with_no_client_auth(),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_pin_requires_matching_san_and_current_certificate() {
        let cert = rcgen::generate_simple_self_signed(vec!["gateway.example".into()]).unwrap();
        let der = cert.cert.der();
        let name = ServerName::try_from("gateway.example").unwrap();
        let mut verifier = Pinned { expected: spki_sha256(der).unwrap(), verify_name: true,
            verify_time: true, algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms };
        let verify = |v: &Pinned, n: &ServerName, t| v.verify_server_cert(der, &[], n, &[], t);
        assert!(verify(&verifier, &name, UnixTime::now()).is_ok());
        assert!(verify(&verifier, &ServerName::try_from("wrong.example").unwrap(), UnixTime::now()).is_err());
        let epoch = UnixTime::since_unix_epoch(std::time::Duration::ZERO);
        assert!(verify(&verifier, &name, epoch).is_err());
        verifier.verify_time = false;
        assert!(verify(&verifier, &name, epoch).is_ok());
    }

    #[test]
    fn key_identity_is_stable_across_renewals_and_rejects_changed_keys_and_bad_der() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["gateway.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let renewed = rcgen::CertificateParams::new(vec!["renamed.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["gateway.example".into()]).unwrap();
        assert_eq!(
            spki_sha256(cert.der()).unwrap(),
            spki_sha256(renewed.der()).unwrap()
        );
        assert_ne!(
            spki_sha256(cert.der()).unwrap(),
            spki_sha256(other.cert.der()).unwrap()
        );
        assert!(spki_sha256(b"invalid").is_err());
        assert!(pinned_client_config("abcd").is_err());
        assert!(pinned_client_config(&"x".repeat(64)).is_err());
    }
}

pub mod origin;
