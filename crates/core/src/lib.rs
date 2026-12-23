//! Frith consensus core. Not independently audited.
#![forbid(unsafe_code)]
pub mod chain;
pub mod crypto;
pub mod origin;
pub mod params;
pub mod pow;
pub mod share;
pub mod state;
pub mod tx;
pub mod vault;
pub mod wallet;
pub mod words;

use frith_shield::{Digest, hash};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha3::{Digest as _, Sha3_384};

/// Proof-of-work digests and targets. RandomX and Argon2id produce 256 bits.
pub type Target = [u8; 32];
pub const HASH_LEN: usize = 48;
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
/// `None` unless `text` is whole bytes in hexadecimal digits.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let bytes = pairs
        .iter()
        .map(|[a, b]| Some(digit(*a)? << 4 | digit(*b)?));
    bytes.collect::<Option<_>>().filter(|_| rest.is_empty())
}
/// A SHA3-384 output, or the bytes of a 384-bit note digest. Collisions cost about
/// 2^128 operations even with a quantum computer.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash(pub [u8; HASH_LEN]);
impl Hash {
    pub const ZERO: Self = Self([0; HASH_LEN]);
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    /// The first 256 bits, for keys and seeds of that size.
    pub fn key(&self) -> [u8; 32] {
        self.0[..32].try_into().expect("longer than a key")
    }
}
impl Default for Hash {
    fn default() -> Self {
        Self::ZERO
    }
}
impl std::ops::Deref for Hash {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl std::borrow::Borrow<[u8]> for Hash {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}
impl TryFrom<&[u8]> for Hash {
    type Error = std::array::TryFromSliceError;
    fn try_from(b: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(b.try_into()?))
    }
}
impl std::fmt::Debug for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}
/// Fixed length, so there is no length prefix and exactly one encoding.
impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = s.serialize_tuple(HASH_LEN)?;
        self.0.iter().try_for_each(|b| t.serialize_element(b))?;
        t.end()
    }
}
impl<'d> Deserialize<'d> for Hash {
    fn deserialize<D: Deserializer<'d>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'d> de::Visitor<'d> for Visit {
            type Value = Hash;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "{HASH_LEN} bytes")
            }
            fn visit_seq<A: de::SeqAccess<'d>>(self, mut a: A) -> Result<Hash, A::Error> {
                let mut out = [0; HASH_LEN];
                for (i, b) in out.iter_mut().enumerate() {
                    *b = a
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(Hash(out))
            }
        }
        d.deserialize_tuple(HASH_LEN, Visit)
    }
}

/// Canonical bytes of a note-layer digest.
pub fn digest_bytes(d: &Digest) -> Hash {
    Hash(hash::to_bytes(d))
}
/// The digest these bytes encode, if they are canonical.
pub fn digest(h: &Hash) -> Option<Digest> {
    hash::from_bytes(&h.0)
}

/// Length-prefixed domain separation for every byte-level hash.
pub fn hash(domain: &str, parts: &[&[u8]]) -> Hash {
    let mut h = Sha3_384::new();
    h.update([domain.len() as u8]);
    h.update(domain);
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    Hash(h.finalize().into())
}
/// Decodes only the single canonical encoding of a value.
pub fn decode<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let (value, rest) = postcard::take_from_bytes(bytes).ok()?;
    (rest.is_empty() && encode(&value) == bytes).then_some(value)
}
pub fn encode<T: serde::Serialize>(value: &T) -> Vec<u8> {
    postcard::to_allocvec(value).expect("in-memory encoding")
}
