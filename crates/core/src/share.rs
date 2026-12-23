//! What a wallet's owner chooses to show one exchange, sealed to that exchange's address.
//!
//! A [`Link`] opens one whole wallet to the exchange for viewing; it holds no key that
//! moves coins. An origin report ([`crate::origin`]) shows where a payment's coins came
//! from. Neither is part of the consensus rules, and nothing sends them by itself.
use crate::{
    Hash, crypto, decode, encode, hash,
    tx::KEM_LEN,
    wallet::{Address, Error, MAX_ADDRESSES, Reference, Secrets, random},
};
use fips203::{
    ml_kem_1024 as kem,
    traits::{Decaps, Encaps, SerDes},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const MAGIC: &[u8; 8] = b"FRITHsh1";

/// A fresh encapsulation gives a fresh key, so the fixed nonce is never reused.
fn key(secret: &[u8; 32], ct: &[u8], kind: &str) -> crypto::Aead {
    let salt = hash("frith/share-salt", &[kind.as_bytes(), ct]);
    crypto::Aead::new(&crypto::derive(secret, &salt, "frith/share-key"))
}
/// Encrypts `value` so that only the wallet behind `to` can read it.
pub fn seal<T: Serialize>(to: &Address, kind: &str, value: &T) -> Result<Vec<u8>, Error> {
    let bytes = to.kem.as_slice().try_into().map_err(|_| Error::Address)?;
    let to = kem::EncapsKey::try_from_bytes(bytes).map_err(|_| Error::Address)?;
    let (secret, ct) = to.encaps_from_seed(&random().key());
    let ct = ct.into_bytes();
    let body = key(&secret.into_bytes(), &ct, kind).seal(&[0; 12], MAGIC, &encode(value));
    Ok([MAGIC.as_slice(), &ct, &body].concat())
}
/// Opens what was sealed to any of this wallet's receiving addresses.
pub fn open<T: Serialize + DeserializeOwned>(
    secrets: &Secrets,
    kind: &str,
    bytes: &[u8],
) -> Option<T> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (ct, body) = rest.split_first_chunk::<KEM_LEN>()?;
    let cipher = kem::CipherText::try_from_bytes(*ct).ok()?;
    (0..MAX_ADDRESSES).find_map(|i| {
        let secret = secrets.kem_at(i).1.try_decaps(&cipher).ok()?.into_bytes();
        decode(&key(&secret, ct, kind).open(&[0; 12], MAGIC, body)?)
    })
}

const LINK: &str = "link 1";
/// An exchange wallet opened to the exchange: everything the wallet receives and sends,
/// before and after linking, can be read with it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Link {
    pub chain: Hash,
    /// The customer, as numbered in the exchange's deposit address.
    pub reference: Reference,
    /// The wallet without its spend key.
    pub wallet: Secrets,
}
impl Link {
    /// `exchange` is the deposit address the exchange gave this customer.
    pub fn seal(wallet: &Secrets, chain: Hash, exchange: &Address) -> Result<Vec<u8>, Error> {
        let link = Self {
            chain,
            reference: customer(exchange)?,
            wallet: wallet.watch_only(),
        };
        seal(exchange, LINK, &link)
    }
    /// Keys that move coins are dropped even if the sender left them in.
    pub fn open(secrets: &Secrets, bytes: &[u8]) -> Option<Self> {
        let link: Self = open(secrets, LINK, bytes)?;
        let wallet = link.wallet.watch_only();
        Some(Self { wallet, ..link })
    }
}
/// The customer number in an exchange's deposit address. An ordinary address or one
/// without a number is refused.
pub fn customer(exchange: &Address) -> Result<Reference, Error> {
    let number = exchange.reference.filter(|_| exchange.exchange);
    number.ok_or(Error::Address)
}
