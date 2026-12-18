//! Device proof v1. The receiving side must pin the public key and consume
//! each proof once. The enrollment URL contains a random installer capability.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, Ed25519KeyPair, KeyPair},
};
use sha2::{Digest, Sha256};

pub const HEADER: &str = "x-porthub-device-proof";
pub const SESSION: &str = "x-porthub-agent-session";

/// Include the session in the signed envelope without changing the wire URL.
pub fn scoped_target(target: &str, session: Option<&str>) -> String {
    match session {
        Some(id) => format!("{target}\nsession:{id}"),
        None => target.to_owned(),
    }
}
pub const WINDOW: u64 = 120;
pub struct Identity(Ed25519KeyPair);
pub struct Verified {
    pub key: String,
    pub nonce: String,
}

/// Bind GET proofs to the credential headers as well as the request target.
/// Length prefixes keep absent and differently partitioned fields distinct.
pub fn get_context<'a>(header: impl Fn(&str) -> Option<&'a [u8]>) -> Vec<u8> {
    let mut context = Vec::new();
    for name in [
        "x-porthub-machine-id",
        "x-porthub-peer-id",
        "x-porthub-machine-token",
        "authorization",
        "sec-websocket-key",
    ] {
        if let Some(value) = header(name) {
            context.extend_from_slice(name.as_bytes());
            context.extend_from_slice(&(value.len() as u64).to_be_bytes());
            context.extend_from_slice(value);
        }
    }
    context
}

fn message(method: &str, target: &str, body: &[u8], stamp: &str, nonce: &str) -> String {
    format!(
        "porthub-device-v1\n{method}\n{target}\n{:x}\n{stamp}\n{nonce}",
        Sha256::digest(body)
    )
}
pub fn tunnel_pin(public_key: &str, secret: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("porthub-tunnel-v1\n{public_key}\n{secret}"))
    )
}
impl Identity {
    pub fn matches_tunnel(&self, secret: &str, pin: &str) -> bool {
        tunnel_pin(&B64.encode(self.0.public_key()), secret) == pin
    }
    /// Keep hardware identifiers local. Different devices with a cloned seed
    /// derive different keys, even with the same machine ID in the disk image.
    pub fn derive(seed: &[u8; 32], hardware: &[u8]) -> Self {
        let material = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, seed), hardware);
        Self(Ed25519KeyPair::from_seed_unchecked(material.as_ref()).expect("32 byte HMAC"))
    }
    pub fn sign(&self, method: &str, target: &str, body: &[u8], now: u64) -> Option<String> {
        let mut random = [0; 16];
        SystemRandom::new().fill(&mut random).ok()?;
        let nonce = B64.encode(random);
        let key = B64.encode(self.0.public_key());
        let signature = self
            .0
            .sign(message(method, target, body, &now.to_string(), &nonce).as_bytes());
        Some(format!("{key}.{now}.{nonce}.{}", B64.encode(signature)))
    }
}
pub fn verify(proof: &str, method: &str, target: &str, body: &[u8], now: u64) -> Option<Verified> {
    if proof.len() > 200 {
        return None;
    }
    let mut fields = proof.split('.');
    let (key, stamp, nonce, sig) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    if fields.next().is_some()
        || now.abs_diff(stamp.parse().ok()?) > WINDOW
        || B64.decode(nonce).ok()?.len() != 16
    {
        return None;
    }
    signature::UnparsedPublicKey::new(&signature::ED25519, B64.decode(key).ok()?)
        .verify(
            message(method, target, body, stamp, nonce).as_bytes(),
            &B64.decode(sig).ok()?,
        )
        .ok()?;
    Some(Verified {
        key: key.into(),
        nonce: nonce.into(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_request_binds_device_target_body_and_time() {
        let id = Identity::derive(&[4; 32], b"mac-one");
        let proof = id.sign("POST", "/sync?x=1", b"data", 500).unwrap();
        let check = |p: &str| verify(p, "POST", "/sync?x=1", b"data", 500).unwrap();
        let good = check(&proof);
        for (seed, mac) in [(4, "mac-two"), (5, "mac-one")] {
            let clone = Identity::derive(&[seed; 32], mac.as_bytes());
            assert_ne!(
                good.key,
                check(&clone.sign("POST", "/sync?x=1", b"data", 500).unwrap()).key
            );
        }
        for (method, path, data, time) in [
            ("GET", "/sync?x=1", "data", 500),
            ("POST", "/sync?x=2", "data", 500),
            ("POST", "/sync?x=1", "changed", 500),
            ("POST", "/sync?x=1", "data", 621),
        ] {
            assert!(verify(&proof, method, path, data.as_bytes(), time).is_none());
        }
    }
}
