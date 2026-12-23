//! NIST-approved symmetric cryptography, used for every channel, sealed payment and
//! wallet file: AES-256-GCM (FIPS 197, SP 800-38D), HKDF with HMAC-SHA3-384
//! (SP 800-56C) and PBKDF2-HMAC-SHA3-384 (SP 800-132). The algorithms are approved;
//! these Rust implementations are not FIPS 140-3 validated modules.
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead as _, Payload},
};
use sha3_kdf::Sha3_384;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub type Key = [u8; KEY_LEN];
pub type Nonce = [u8; NONCE_LEN];

/// HKDF-SHA3-384 extract and expand to one 256-bit key.
pub fn derive(secret: &[u8], salt: &[u8], info: &str) -> Key {
    let mut key = [0; KEY_LEN];
    hkdf::SimpleHkdf::<Sha3_384>::new(Some(salt), secret)
        .expand(info.as_bytes(), &mut key)
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// PBKDF2-HMAC-SHA3-384. `salt` must include at least 128 random bits.
pub fn password_key(password: &[u8], salt: &[u8], rounds: u32) -> Key {
    let mut key = [0; KEY_LEN];
    pbkdf2::pbkdf2::<hmac::SimpleHmac<Sha3_384>>(password, salt, rounds, &mut key)
        .expect("HMAC accepts any key length");
    key
}

/// AES-256-GCM. Callers never use a nonce twice with one key.
pub struct Aead(Aes256Gcm);
impl Aead {
    pub fn new(key: &Key) -> Self {
        Self(Aes256Gcm::new_from_slice(key).expect("256-bit key"))
    }
    pub fn seal(&self, nonce: &Nonce, aad: &[u8], plain: &[u8]) -> Vec<u8> {
        self.0
            .encrypt(&(*nonce).into(), Payload { msg: plain, aad })
            .expect("message within AES-GCM limits")
    }
    pub fn open(&self, nonce: &Nonce, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        self.0
            .decrypt(&(*nonce).into(), Payload { msg: sealed, aad })
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// NIST GCM test vector (gcmEncryptExtIV256.rsp, Count 0 with 128-bit plaintext).
    #[test]
    fn aes_gcm_matches_the_nist_vector() {
        let key: Key = unhex("31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22")
            .try_into()
            .unwrap();
        let nonce: Nonce = unhex("0d18e06c7c725ac9e362e1ce").try_into().unwrap();
        let plain = unhex("2db5168e932556f8089a0622981d017d");
        let sealed = Aead::new(&key).seal(&nonce, &[], &plain);
        assert_eq!(
            sealed,
            unhex("fa4362189661d163fcd6a56d8bf0405ad636ac1bbedd5cc3ee727dc2ab4a9489")
        );
        assert_eq!(Aead::new(&key).open(&nonce, &[], &sealed), Some(plain));
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert_eq!(Aead::new(&key).open(&nonce, &[], &bad), None);
        assert_eq!(Aead::new(&key).open(&nonce, b"other", &sealed), None);
    }

    #[test]
    fn derived_keys_depend_on_every_input() {
        let k = derive(b"secret", b"salt", "a");
        assert_ne!(k, derive(b"secret", b"salt", "b"));
        assert_ne!(k, derive(b"secret", b"pepper", "a"));
        assert_ne!(k, derive(b"other", b"salt", "a"));
        assert_ne!(
            password_key(b"pw", b"salt-of-16-bytes", 2),
            password_key(b"pw", b"salt-of-16-bytes", 3)
        );
    }
}
