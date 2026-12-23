//! Password-encrypted secret storage.
//!
//! Argon2id output enters the salt of PBKDF2-HMAC-SHA3-384, HKDF-SHA3-384 makes the key,
//! and AES-256-GCM encrypts. Argon2id keeps password guessing expensive; the key itself
//! comes from the NIST-approved functions.
use crate::{crypto, decode, encode};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Serialize, de::DeserializeOwned};

const MAGIC: &[u8; 8] = b"FRITHv01";
const MEMORY: u32 = 256 * 1024;
const ROUNDS: u32 = 100_000;

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("operating system randomness");
    b
}
fn argon(password: &[u8], salt: &[u8; 32]) -> Option<[u8; 32]> {
    let params = Params::new(MEMORY, 3, 1, Some(32)).ok()?;
    let mut k = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut k)
        .ok()?;
    Some(k)
}
fn key(password: &[u8], salt: &[u8; 32], context: &str) -> Option<crypto::Aead> {
    let hard = argon(password, salt)?;
    let k = crypto::password_key(password, &[salt.as_slice(), &hard].concat(), ROUNDS);
    Some(crypto::Aead::new(&crypto::derive(
        &k,
        salt,
        &format!("frith/vault/{context}"),
    )))
}
/// A fresh salt per call gives a fresh key, so the fixed nonce is never reused.
pub fn lock<T: Serialize>(value: &T, password: &[u8], context: &str) -> Option<Vec<u8>> {
    let salt = random();
    let aad = [MAGIC.as_slice(), context.as_bytes()].concat();
    let sealed = key(password, &salt, context)?.seal(&[0; 12], &aad, &encode(value));
    Some([MAGIC.as_slice(), &salt, &sealed].concat())
}
pub fn unlock<T: Serialize + DeserializeOwned>(
    bytes: &[u8],
    password: &[u8],
    context: &str,
) -> Option<T> {
    decode(&open(bytes, password, context)?)
}
/// What was locked, still encoded.
pub(crate) fn open(bytes: &[u8], password: &[u8], context: &str) -> Option<Vec<u8>> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (salt, sealed) = rest.split_first_chunk::<32>()?;
    let aad = [MAGIC.as_slice(), context.as_bytes()].concat();
    key(password, salt, context)?.open(&[0; 12], &aad, sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Hash;
    #[test]
    fn argon2id_gives_openssls_answer() {
        let key = argon(b"password", b"0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(
            crate::hex(&key),
            "8c7a9a81162788761959230ae49854f48a8596450b49392b5cf2f0ce8426c395"
        );
    }
    #[test]
    fn vault_needs_the_right_password_and_context() {
        let secret = Hash(random());
        let v = lock(&secret, b"correct", "wallet").unwrap();
        assert!(v.starts_with(MAGIC));
        assert_eq!(unlock(&v, b"correct", "wallet"), Some(secret));
        assert_eq!(unlock::<Hash>(&v, b"wrong", "wallet"), None);
        assert_eq!(unlock::<Hash>(&v, b"correct", "node"), None);
        for i in [0, 20, v.len() - 1] {
            let mut bad = v.clone();
            bad[i] ^= 1;
            assert_eq!(unlock::<Hash>(&bad, b"correct", "wallet"), None);
        }
        assert_eq!(unlock::<Hash>(&v[..30], b"correct", "wallet"), None);
    }
}
