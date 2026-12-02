use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

pub(super) fn valid(value: &str) -> bool {
    (4..=1024).contains(&value.chars().count())
}

// Prehash the complete UTF-8 password to avoid bcrypt's 72-byte input limit.
pub(super) fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_any_characters_with_unicode_length_limits() {
        for value in ["", "abc", "🔐界é"] { assert!(!valid(value)); }
        for value in ["abcd", " !@ ", "🔐界é字", "\0\n\t\r"] { assert!(valid(value)); }
        assert!(valid(&"界".repeat(1024)));
        assert!(!valid(&"界".repeat(1025)));
    }

    #[test]
    fn verification_includes_characters_beyond_bcrypt_limit() {
        let prefix = "x".repeat(72);
        let password = format!("{prefix}🔐 end ");
        let hash = bcrypt::hash(digest(&password), 4).unwrap();
        assert!(bcrypt::verify(digest(&password), &hash).unwrap());
        for other in [format!("{prefix}other"), password.trim().to_owned(), prefix] {
            assert!(!bcrypt::verify(digest(&other), &hash).unwrap());
        }
    }
}
