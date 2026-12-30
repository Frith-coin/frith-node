//! Keys, addresses, note discovery and transaction construction.
use crate::{
    HASH_LEN, Hash, decode, digest, digest_bytes, hash,
    params::Params,
    state::{allocation_notes, reward_notes},
    tx::{
        Block, KEM_LEN, OneTimeKey, REFERENCE_LEN, SENDER_LEN, Sealed, Tx, directory_id,
        signer_digest,
    },
    vault, words,
};
use fips203::{
    ml_kem_1024 as kem,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use frith_shield::{
    BATCH, DEPTH, Digest, Input, Keys, MAX_VALUE, Note, OUTPUTS, Path, Terms, Tree, Witness,
    hash::{hash_bytes, random_digest},
    note::spend_key,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    ops::Range,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Address,
    Amount,
    Funds,
    /// The coins are there, but in more pieces than one payment can spend.
    Pieces,
    /// This wallet copy does not hold the key for the requested action.
    KeyMissing,
    Unknown,
    Proof,
    /// Exchange addresses take payments only from exchange wallets.
    NotForExchange,
    /// Whom a payment signed elsewhere pays is not known here.
    Recipients,
    /// A plan in a format this version does not know.
    Version,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Error::Address => "not a valid Frith address",
            Error::Amount => "the amount must be above zero, with at most 8 decimal places",
            Error::Funds => "not enough spendable coins for the amount and fee",
            Error::Pieces => {
                "one payment can spend two received amounts, and this one needs more: join them \
                 first"
            }
            Error::KeyMissing => "this wallet only watches and cannot sign",
            Error::Unknown => "the plan is not for this wallet or this network",
            Error::Proof => "the payment's proof could not be made",
            Error::NotForExchange => "exchanges accept deposits only from an exchange wallet",
            Error::Recipients => {
                "this wallet does not know whom that payment pays, so it cannot make it again"
            }
            Error::Version => "the plan is in the format of another version of the program",
        })
    }
}

/// What a wallet is for. It is settled when the wallet is made and written into its secret
/// words, so the words of one kind never open a wallet of the other.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Ordinary,
    /// For dealing with exchanges: the only kind that pays exchange addresses. Each such
    /// payment shows the paid exchange, and nobody else, the wallet and its kind.
    Exchange,
}

/// `view` finds notes and `spend` moves them. A copy without `spend` only watches.
#[derive(Clone, Serialize, Deserialize)]
pub struct Secrets {
    pub view: Hash,
    pub spend: Option<Hash>,
    /// Public half of the spend key, so a watching copy still knows its own address.
    pub public: Hash,
    /// What both keys come from, shown to the owner as the secret words. A watching copy
    /// leaves it out.
    pub entropy: Option<Hash>,
    /// Kept beside the keys by [`Secrets::lock`].
    #[serde(skip)]
    pub kind: Kind,
}
/// The context wallet files are locked under.
const FILE: &str = "wallet";
/// Follows the keys in an exchange wallet's file.
const EXCHANGE_FILE: u8 = 1;
pub(crate) fn random() -> Hash {
    let mut b = Hash::ZERO;
    getrandom::fill(&mut b.0).expect("operating system randomness");
    b
}
fn secret_digest(secret: &Hash) -> Digest {
    hash_bytes(&hash("frith/spend-secret", &[secret]))
}
impl Secrets {
    pub fn generate() -> Self {
        Self::generate_as(Kind::Ordinary, "")
    }
    pub fn generate_as(kind: Kind, passphrase: &str) -> Self {
        let mut entropy = [0; 48];
        getrandom::fill(&mut entropy).expect("operating system randomness");
        Self::recover(entropy, kind, passphrase)
    }
    /// The wallet of these secret words and optional passphrase: both keys come from
    /// their BIP-39 seed. Another passphrase gives another wallet, and so does another kind.
    pub fn recover(entropy: words::Entropy, kind: Kind, passphrase: &str) -> Self {
        let seed = words::seed(&entropy, kind == Kind::Exchange, passphrase);
        let spend = hash("frith/seed-spend", &[&seed]);
        Self {
            view: hash("frith/seed-view", &[&seed]),
            public: digest_bytes(&spend_key(&secret_digest(&spend))),
            spend: Some(spend),
            entropy: Some(Hash(entropy)),
            kind,
        }
    }
    /// The wallet of typed secret words, which say what kind it is.
    pub fn restore(text: &str, passphrase: &str) -> Result<Self, words::Error> {
        let (entropy, exchange) = words::from_words(text)?;
        let kind = match exchange {
            true => Kind::Exchange,
            false => Kind::Ordinary,
        };
        Ok(Self::recover(entropy, kind, passphrase))
    }
    /// The wallet file: the keys, and a mark if it is an exchange wallet, under `password`.
    pub fn lock(&self, password: &[u8]) -> Option<Vec<u8>> {
        match self.kind {
            Kind::Ordinary => vault::lock(self, password, FILE),
            Kind::Exchange => vault::lock(&(self, EXCHANGE_FILE), password, FILE),
        }
    }
    pub fn unlock(file: &[u8], password: &[u8]) -> Option<Self> {
        let body = vault::open(file, password, FILE)?;
        if let Some(ordinary) = decode::<Self>(&body) {
            return Some(ordinary);
        }
        let (keys, mark) = decode::<(Self, u8)>(&body)?;
        (mark == EXCHANGE_FILE).then_some(Self {
            kind: Kind::Exchange,
            ..keys
        })
    }
    pub fn is_exchange(&self) -> bool {
        self.kind == Kind::Exchange
    }
    /// The secret words that restore this wallet, if it holds them.
    pub fn words(&self) -> Option<Vec<&'static str>> {
        let e = self.entropy.as_ref()?;
        Some(words::to_words(&e.0, self.is_exchange()))
    }
    /// The code a person types to sign a payment request's exact bytes, shown with the
    /// payment so a swapped file is never signed: eight hex digits. They depend on the
    /// spend key, so whoever prepares requests cannot search for two with the same code.
    pub fn sign_code(&self, request: &[u8]) -> String {
        let key = self.spend.as_ref().unwrap_or(&self.view);
        crate::hex(&hash("frith/sign-code", &[key, request]).0[..4])
    }
    /// Key for this wallet's local records, so they open only with the wallet's secrets.
    pub fn record_key(&self) -> crate::crypto::Key {
        crate::crypto::derive(&self.view, b"records", "frith/local-records")
    }
    /// Copy that finds and plans payments but holds no key that can move coins, for an
    /// online machine whose payments are signed elsewhere ([`Wallet::sign_request`]).
    pub fn watch_only(&self) -> Self {
        Self {
            spend: None,
            entropy: None,
            ..self.clone()
        }
    }
    fn keys(&self) -> Result<Keys, Error> {
        self.keys_at(0)
    }
    /// Keys of receiving address `index`. Each address has its own nullifier key, so its
    /// owner code differs, and its own ML-KEM key; nothing public links two of them. The
    /// spend key is shared, so one serves them all.
    pub(crate) fn keys_at(&self, index: u32) -> Result<Keys, Error> {
        let n = index.to_le_bytes();
        let nullifier = match index {
            0 => hash("frith/nullifier-key", &[&self.view]),
            _ => hash("frith/nullifier-key", &[&self.view, &n]),
        };
        Ok(Keys {
            spend: digest(&self.public).ok_or(Error::Address)?,
            nullifier: hash_bytes(&nullifier),
        })
    }
    pub(crate) fn spend_secret(&self) -> Result<Digest, Error> {
        let spend = self.spend.as_ref();
        spend.map(secret_digest).ok_or(Error::KeyMissing)
    }
    fn kem(&self) -> (kem::EncapsKey, kem::DecapsKey) {
        self.kem_at(0)
    }
    pub(crate) fn kem_at(&self, index: u32) -> (kem::EncapsKey, kem::DecapsKey) {
        let n = index.to_le_bytes();
        let parts: &[&[u8]] = match index {
            0 => &[&self.view],
            _ => &[&self.view, &n],
        };
        kem::KG::keygen_from_seed(
            hash("frith/kem-d", parts).key(),
            hash("frith/kem-z", parts).key(),
        )
    }
    pub fn address(&self) -> Result<Address, Error> {
        self.address_at(0)
    }
    /// Receiving address `index`; 0 is the wallet's main address.
    pub fn address_at(&self, index: u32) -> Result<Address, Error> {
        Ok(Address {
            owner: digest_bytes(&self.keys_at(index)?.owner()),
            kem: self.kem_at(index).0.into_bytes().to_vec(),
            exchange: false,
            reference: None,
        })
    }
}
pub type Reference = [u8; REFERENCE_LEN];

/// The same keys can be shown as an ordinary or an exchange address, with or without a
/// payment reference. Only exchange wallets pay an exchange address, and they tell that
/// exchange, and nobody else, which wallet paid. Other wallets refuse, so their coins do not
/// arrive where they would not be accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub owner: Hash,
    pub kem: Vec<u8>,
    pub exchange: bool,
    /// Sealed into every payment to this address, so one wallet can tell its payers apart.
    pub reference: Option<Reference>,
}
/// Format of [`Request`] this wallet writes and signs.
pub const REQUEST_VERSION: u8 = 3;
/// Receiving addresses a wallet can use: each adds one decapsulation per output scanned.
pub const MAX_ADDRESSES: u32 = 256;
const PREFIX: &str = "frith1";
const EXCHANGE_PREFIX: &str = "frithx1";
const CHECKSUM: usize = 8;
const SHORT_PREFIX: &str = "fr1";
const SHORT_EXCHANGE_PREFIX: &str = "frx1";
/// Whether the prefix is the ordinary or the exchange one, and the text after it.
fn split_prefix<'a>(s: &'a str, ordinary: &str, exchange: &str) -> Option<(bool, &'a str)> {
    let at = |prefix, is| s.strip_prefix(prefix).map(|digits| (is, digits));
    at(ordinary, false).or_else(|| at(exchange, true))
}
/// A short address is looked up before use, so a mistyped one is caught twice.
const SHORT_CHECKSUM: usize = 4;
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Characters for each byte count of a base58 block, as Monero encodes: eight bytes to
/// eleven characters, so encoding takes linear time and every length decodes uniquely.
const BLOCK_CHARS: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
fn base58(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 8 * 11 + 11);
    for block in bytes.chunks(8) {
        let mut n = block.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
        let mut digits = vec![b'1'; BLOCK_CHARS[block.len()]];
        for d in digits.iter_mut().rev() {
            *d = ALPHABET[(n % 58) as usize];
            n /= 58;
        }
        out.extend(digits.into_iter().map(char::from));
    }
    out
}
fn unbase58(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 11 * 8 + 8);
    for chunk in s.chunks(11) {
        let len = BLOCK_CHARS.iter().position(|c| *c == chunk.len())?;
        let mut n: u128 = 0;
        for c in chunk {
            n = n * 58 + ALPHABET.iter().position(|a| a == c)? as u128;
        }
        if n >> (8 * len) != 0 {
            return None;
        }
        out.extend(&n.to_be_bytes()[16 - len..]);
    }
    Some(out)
}
impl Address {
    fn prefix(&self) -> &'static str {
        match self.exchange {
            true => EXCHANGE_PREFIX,
            false => PREFIX,
        }
    }
    fn payload(&self) -> Vec<u8> {
        let reference = self.reference.as_ref().map_or(&[][..], |r| r);
        let mut bytes = [self.owner.as_slice(), &self.kem, reference].concat();
        let sum = hash("frith/address", &[self.prefix().as_bytes(), &bytes]);
        bytes.extend(&sum[..CHECKSUM]);
        bytes
    }
    /// The same wallet, without a reference.
    pub fn base(&self) -> Self {
        Self {
            reference: None,
            ..self.clone()
        }
    }
    /// What a transaction publishes so payers can find this address from its short form.
    pub fn published(&self) -> Vec<u8> {
        [self.owner.as_slice(), &self.kem].concat()
    }
    pub fn short(&self) -> Short {
        Short {
            id: directory_id(&self.published()),
            exchange: self.exchange,
            reference: self.reference,
        }
    }
}
/// The short form of a published address: its directory key, its flags and reference.
/// About 50 characters against 2,239. A payer's node finds the full address in the chain's
/// directory; the key commits to the owner code and ML-KEM key together, so nobody can
/// publish another key under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Short {
    pub id: [u8; 32],
    pub exchange: bool,
    pub reference: Option<Reference>,
}
impl Short {
    fn prefix(&self) -> &'static str {
        match self.exchange {
            true => SHORT_EXCHANGE_PREFIX,
            false => SHORT_PREFIX,
        }
    }
    fn payload(&self) -> Vec<u8> {
        let reference = self.reference.as_ref().map_or(&[][..], |r| r);
        let mut bytes = [self.id.as_slice(), reference].concat();
        let sum = hash("frith/short-address", &[self.prefix().as_bytes(), &bytes]);
        bytes.extend(&sum[..SHORT_CHECKSUM]);
        bytes
    }
    /// The full address, from what the directory holds under this key.
    pub fn resolve(&self, published: &[u8]) -> Result<Address, Error> {
        if published.len() != HASH_LEN + KEM_LEN || directory_id(published) != self.id {
            return Err(Error::Address);
        }
        let (owner, kem) = published.split_at(HASH_LEN);
        Ok(Address {
            owner: Hash::try_from(owner).map_err(|_| Error::Address)?,
            kem: kem.to_vec(),
            exchange: self.exchange,
            reference: self.reference,
        })
    }
}
impl std::fmt::Display for Short {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.prefix())?;
        f.write_str(&base58(&self.payload()))
    }
}
impl std::str::FromStr for Short {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        let (exchange, digits) =
            split_prefix(s, SHORT_PREFIX, SHORT_EXCHANGE_PREFIX).ok_or(Error::Address)?;
        let bytes = unbase58(digits).ok_or(Error::Address)?;
        let plain = 32 + SHORT_CHECKSUM;
        let reference = match bytes.len() {
            n if n == plain => None,
            n if n == plain + REFERENCE_LEN => Some(
                bytes[32..32 + REFERENCE_LEN]
                    .try_into()
                    .expect("checked length"),
            ),
            _ => return Err(Error::Address),
        };
        let a = Self {
            id: bytes[..32].try_into().expect("checked length"),
            exchange,
            reference,
        };
        (a.to_string() == s).then_some(a).ok_or(Error::Address)
    }
}
impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.prefix())?;
        f.write_str(&base58(&self.payload()))
    }
}
impl std::str::FromStr for Address {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        let (exchange, digits) = split_prefix(s, PREFIX, EXCHANGE_PREFIX).ok_or(Error::Address)?;
        let bytes = unbase58(digits).ok_or(Error::Address)?;
        let plain = HASH_LEN + KEM_LEN + CHECKSUM;
        let reference = match bytes.len() {
            n if n == plain => None,
            n if n == plain + REFERENCE_LEN => Some(
                bytes[HASH_LEN + KEM_LEN..n - CHECKSUM]
                    .try_into()
                    .expect("checked length"),
            ),
            _ => return Err(Error::Address),
        };
        let a = Self {
            owner: Hash::try_from(&bytes[..HASH_LEN]).expect("checked length"),
            kem: bytes[HASH_LEN..HASH_LEN + KEM_LEN].to_vec(),
            exchange,
            reference,
        };
        let key_ok = <[u8; KEM_LEN]>::try_from(a.kem.as_slice())
            .is_ok_and(|k| kem::EncapsKey::try_from_bytes(k).is_ok());
        // Comparing the full text also checks the checksum.
        (a.to_string() == s && digest(&a.owner).is_some() && key_ok)
            .then_some(a)
            .ok_or(Error::Address)
    }
}

/// ML-KEM-1024 gives a fresh secret per note; HKDF-SHA3-384 turns it into an
/// AES-256-GCM key that encrypts exactly one message, so the fixed nonce is never reused.
fn note_key(secret: &[u8; 32], ct: &[u8], commitment: &Hash) -> crate::crypto::Aead {
    let salt = hash("frith/note-salt", &[ct, commitment]);
    crate::crypto::Aead::new(&crate::crypto::derive(secret, &salt, "frith/note-key"))
}
/// A sending wallet and the salt that opens a transaction's sender seal.
pub type Sender = (Hash, Hash);
/// `salt` with its last third replaced by the mark of an exchange wallet. The rest stays
/// random, 256 bits, so the seal hides the sender as well as before, and only the paid
/// exchange, which is given the salt, can tell a marked one.
/// shortcut: the mark is the paying software's word, so a changed program can set it; prove
/// the kind inside the transfer proof if exchanges ever need more than that.
fn exchange_salt(owner: &Hash, salt: &Digest) -> Digest {
    let random = digest_bytes(salt);
    let mark = hash("frith/exchange-wallet", &[owner, &random.0[..32]]);
    let mark = hash_bytes(&mark);
    std::array::from_fn(|i| if i < 4 { salt[i] } else { mark[i] })
}
/// `seed` is the encapsulation's randomness.
pub(crate) fn seal_with(
    to: &Address,
    note: &Note,
    sender: Option<Sender>,
    seed: &[u8; 32],
) -> Result<Sealed, Error> {
    let bytes = to.kem.as_slice().try_into().map_err(|_| Error::Address)?;
    let key = kem::EncapsKey::try_from_bytes(bytes).map_err(|_| Error::Address)?;
    let (secret, ct) = key.encaps_from_seed(seed);
    let ct = ct.into_bytes().to_vec();
    let mut plain = note.value.to_le_bytes().to_vec();
    plain.extend(digest_bytes(&note.blind).0);
    plain.extend(to.reference.unwrap_or_default());
    match sender {
        Some((owner, salt)) => {
            plain.extend(owner.0);
            plain.extend(salt.0);
        }
        None => plain.extend([0; SENDER_LEN]),
    }
    let commitment = digest_bytes(&note.commitment());
    let body = note_key(&secret.into_bytes(), &ct, &commitment).seal(&[0; 12], &commitment, &plain);
    Ok(Sealed { kem: ct, body })
}

/// Where a received note came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    /// The paying transaction and output; zero for mining rewards and allocations.
    pub tx: Hash,
    pub index: u8,
    pub reference: Reference,
    /// The sending wallet, when the payer revealed it to this wallet and the
    /// transaction's proven sender seal confirms it.
    pub sender: Option<Hash>,
    /// The sender is an exchange wallet; false when the sender is not known.
    pub exchange_wallet: bool,
    /// Change or another output of this wallet's own transaction.
    pub own: bool,
    pub reward: bool,
    /// Which of this wallet's receiving addresses it was paid to.
    pub address: u32,
}
#[derive(Clone, Debug)]
pub struct Owned {
    pub note: Note,
    pub position: u32,
    /// The block that recorded it.
    pub height: u64,
    pub nullifier: Hash,
    pub origin: Origin,
}
/// A payment this wallet made, as the chain recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    pub tx: Hash,
    pub height: u64,
    /// What left the wallet besides the fee; zero for a payment to itself.
    pub amount: u64,
    pub fee: u64,
}
/// A change to a wallet's notes in one block.
pub struct Movement {
    /// True when a note enters the tree, false when one is spent.
    pub credit: bool,
    /// The block's transaction that caused it; `None` for a reward or an allocation.
    pub tx: Option<Hash>,
    pub value: u64,
    pub position: u32,
    pub origin: Origin,
}
/// Ledger access needed to build a transaction.
pub struct View<'a> {
    pub params: &'a Params,
    pub tree: &'a Tree,
    pub spent: &'a dyn Fn(&Hash) -> bool,
}
/// A payment planned by a wallet that can see its notes but not spend them, for a signer
/// that holds the spend key and no chain. It carries everything the proof needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// [`REQUEST_VERSION`]; a signer refuses plans in a format it does not know.
    pub version: u8,
    pub chain: Hash,
    /// The note tree root the inputs' paths lead to.
    pub anchor: Hash,
    pub inputs: Vec<Planned>,
    /// Recipients and amounts, as addresses; change to this wallet comes last.
    pub outputs: Vec<(String, u64)>,
    pub fee: u64,
    /// Empty, or this wallet's address, published for its short form.
    pub publish: Vec<u8>,
    /// The receiving address every input was paid to; one per transaction.
    pub address: u32,
}
/// A note the request spends, with its place in the tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planned {
    pub value: u64,
    pub blind: Hash,
    pub position: u32,
    pub siblings: Vec<Hash>,
}
struct Plan<'a> {
    notes: Vec<&'a Owned>,
    /// `OUTPUTS` or `BATCH` entries.
    outputs: Vec<(Address, u64)>,
    fee: u64,
    publish: Vec<u8>,
}
/// Everything here can be rebuilt from the secrets and the chain.
#[derive(Clone)]
pub struct Wallet {
    pub secrets: Secrets,
    /// Keys of every receiving address in use, the main address first.
    accounts: Vec<(Keys, kem::DecapsKey)>,
    pub notes: Vec<Owned>,
    /// Index in `notes` by nullifier.
    spends: HashMap<Hash, usize>,
    /// Payments this wallet made, oldest first.
    pub sent: Vec<Sent>,
    /// Rewards and allocations with the height at which they enter the tree.
    waiting: Vec<(u64, Note, Origin)>,
    /// The last block scanned.
    height: u64,
}
impl Wallet {
    pub fn new(secrets: Secrets, p: &Params) -> Result<Self, Error> {
        let keys = secrets.keys()?;
        let owner = keys.owner();
        let waiting = allocation_notes(p)
            .ok_or(Error::Address)?
            .into_iter()
            .filter(|(_, n)| n.owner == owner)
            .map(|(h, n)| {
                let reward = true;
                (
                    h,
                    n,
                    Origin {
                        reward,
                        ..Origin::default()
                    },
                )
            })
            .collect();
        Ok(Self {
            accounts: vec![(keys, secrets.kem().1)],
            secrets,
            notes: vec![],
            spends: HashMap::new(),
            sent: vec![],
            waiting,
            height: 0,
        })
    }
    /// The last block scanned.
    pub fn height(&self) -> u64 {
        self.height
    }
    /// Uses receiving addresses `0..count`, deriving any not yet in use. Each costs one
    /// more decapsulation per output scanned.
    pub fn use_addresses(&mut self, count: u32) -> Result<(), Error> {
        for i in self.accounts.len() as u32..count.min(MAX_ADDRESSES) {
            self.accounts
                .push((self.secrets.keys_at(i)?, self.secrets.kem_at(i).1));
        }
        Ok(())
    }
    pub fn addresses_in_use(&self) -> u32 {
        self.accounts.len() as u32
    }
    fn open(
        &self,
        sealed: &Sealed,
        commitment: &Hash,
    ) -> Option<(Note, Reference, Option<Sender>, u32)> {
        let ct = kem::CipherText::try_from_bytes(sealed.kem.as_slice().try_into().ok()?).ok()?;
        self.accounts
            .iter()
            .zip(0u32..)
            .find_map(|((keys, decaps), i)| {
                let (note, r, s) = Self::open_with(keys, decaps, &ct, sealed, commitment)?;
                Some((note, r, s, i))
            })
    }
    fn open_with(
        keys: &Keys,
        decaps: &kem::DecapsKey,
        ct: &kem::CipherText,
        sealed: &Sealed,
        commitment: &Hash,
    ) -> Option<(Note, Reference, Option<Sender>)> {
        let secret = decaps.try_decaps(ct).ok()?.into_bytes();
        let plain =
            note_key(&secret, &sealed.kem, commitment).open(&[0; 12], commitment, &sealed.body)?;
        let note = Note {
            owner: keys.owner(),
            value: u64::from_le_bytes(plain.get(..8)?.try_into().ok()?),
            blind: digest(&Hash::try_from(plain.get(8..8 + HASH_LEN)?).ok()?)?,
        };
        let at = 8 + HASH_LEN;
        let reference = plain.get(at..at + REFERENCE_LEN)?.try_into().ok()?;
        let at = at + REFERENCE_LEN;
        let owner = Hash::try_from(plain.get(at..at + HASH_LEN)?).ok()?;
        let salt = Hash::try_from(plain.get(at + HASH_LEN..at + SENDER_LEN)?).ok()?;
        let sender = (owner != Hash::ZERO).then_some((owner, salt));
        // Reject contents that differ from what consensus committed to.
        if digest_bytes(&note.commitment()) != *commitment {
            return None;
        }
        // The proof allows no more; a light node, which checks none, may be sent it.
        (1..=MAX_VALUE)
            .contains(&note.value)
            .then_some((note, reference, sender))
    }
    /// Processes blocks in order. `tree` may already contain later leaves; `added` is
    /// where this block's own leaves sit in it ([`crate::chain::Chain::leaves_added`]).
    /// Every note enters the tree in the block being scanned, so only those leaves are
    /// searched, however large the tree grows.
    pub fn scan(&mut self, p: &Params, block: &Block, tree: &Tree, added: Range<usize>) {
        let leaves = tree.leaves();
        let (start, end) = (added.start.min(leaves.len()), added.end.min(leaves.len()));
        self.scan_leaves(p, block, leaves.get(start..end).unwrap_or_default(), start);
    }
    /// The same for a reader without the tree: `leaves` are the block's own, the first at
    /// position `first`.
    pub fn scan_leaves(&mut self, p: &Params, block: &Block, leaves: &[Digest], first: usize) {
        let height = block.header.height;
        self.height = height;
        // Notes that enter the tree here. Leaves are in the same order.
        let mut found: Vec<(Note, Origin)> = vec![];
        let (due, later) = std::mem::take(&mut self.waiting)
            .into_iter()
            .partition(|(when, _, _)| *when <= height);
        self.waiting = later;
        found.extend(Vec::into_iter(due).map(|(_, note, origin)| (note, origin)));
        for tx in &block.txs {
            let inputs = tx.nullifiers.iter().filter_map(|n| self.spends.get(n));
            let inputs: Vec<u64> = inputs.map(|i| self.notes[*i].note.value).collect();
            let own = !inputs.is_empty();
            let id = tx.id(&block.header.chain);
            let outputs =
                tx.sealed
                    .iter()
                    .zip(&tx.outputs)
                    .zip(0u8..)
                    .filter_map(|((sealed, cm), index)| {
                        let (note, reference, sender, address) = self.open(sealed, cm)?;
                        // Believed only if it opens the seal the proof ties to the inputs.
                        let sender = sender.and_then(|(owner, salt)| {
                            let opened =
                                frith_shield::sender_seal(&digest(&owner)?, &digest(&salt)?);
                            (digest_bytes(&opened) == tx.seal).then_some((owner, salt))
                        });
                        let marked = |(owner, salt): (Hash, Hash)| {
                            digest(&salt).is_some_and(|s| exchange_salt(&owner, &s) == s)
                        };
                        let origin = Origin {
                            tx: id,
                            index,
                            reference,
                            sender: sender.map(|(owner, _)| owner),
                            exchange_wallet: sender.is_some_and(marked),
                            own,
                            reward: false,
                            address,
                        };
                        Some((note, origin))
                    });
            let before = found.len();
            found.extend(outputs);
            if own {
                let spent: u64 = inputs.iter().sum();
                let kept: u64 = found[before..].iter().map(|(n, _)| n.value).sum();
                self.sent.push(Sent {
                    tx: id,
                    height,
                    amount: spent.saturating_sub(kept).saturating_sub(tx.fee),
                    fee: tx.fee,
                });
            }
        }
        for note in reward_notes(block).unwrap_or_default() {
            let owners = self.accounts.iter().map(|(k, _)| k.owner());
            if let Some((_, address)) = owners.zip(0u32..).find(|(o, _)| *o == note.owner) {
                let reward = Origin {
                    reward: true,
                    address,
                    ..Origin::default()
                };
                self.waiting.push((height + p.maturity, note, reward));
            }
        }
        let mut taken: HashSet<u32> = HashSet::new();
        for (note, origin) in found {
            let leaf = note.commitment();
            let place = (first..)
                .zip(leaves)
                .filter(|(_, l)| **l == leaf)
                .filter_map(|(i, _)| u32::try_from(i).ok())
                .find(|i| !taken.contains(i));
            let Some(position) = place else { continue };
            taken.insert(position);
            let key = &self.accounts[origin.address as usize].0.nullifier;
            let nullifier = digest_bytes(&note.nullifier(key, position));
            self.spends.insert(nullifier, self.notes.len());
            self.notes.push(Owned {
                note,
                position,
                height,
                nullifier,
                origin,
            });
        }
    }
    /// Notes that arrive or leave in `block`, which this wallet has scanned.
    pub fn movements(&self, chain: &Hash, block: &Block) -> Vec<Movement> {
        let height = block.header.height;
        let mut out = vec![];
        let ids: Vec<Hash> = block.txs.iter().map(|tx| tx.id(chain)).collect();
        for (tx, id) in block.txs.iter().zip(&ids) {
            for n in &tx.nullifiers {
                if let Some(o) = self.spends.get(n).map(|i| &self.notes[*i]) {
                    out.push(Movement {
                        credit: false,
                        tx: Some(*id),
                        value: o.note.value,
                        position: o.position,
                        origin: o.origin,
                    });
                }
            }
        }
        for o in self.notes.iter().filter(|o| o.height == height) {
            let here = !o.origin.reward && ids.contains(&o.origin.tx);
            out.push(Movement {
                credit: true,
                tx: here.then_some(o.origin.tx),
                value: o.note.value,
                position: o.position,
                origin: o.origin,
            });
        }
        out
    }
    /// The nullifiers of this wallet's notes that `r` spends.
    pub fn nullifiers(&self, r: &Request) -> Vec<Hash> {
        let spends = |o: &&Owned| r.inputs.iter().any(|p| p.position == o.position);
        let notes = self.notes.iter().filter(spends);
        notes.map(|o| o.nullifier).collect()
    }
    /// Whether `tx` can be `r` signed: both spend the same notes under the same root, at the
    /// same fee, and return the same amount to this wallet. Whom `tx` pays is hidden.
    pub fn fits(&self, r: &Request, tx: &Tx) -> bool {
        let spends = self.nullifiers(r);
        let whole = spends.len() == r.inputs.len();
        if !whole || !spends.iter().all(|n| tx.nullifiers.contains(n)) {
            return false;
        }
        let same = (tx.anchor, tx.fee, &tx.publish) == (r.anchor, r.fee, &r.publish);
        let sealed = || tx.sealed.iter().zip(&tx.outputs);
        let back = || sealed().filter_map(|(s, cm)| self.open(s, cm).map(|o| o.0.value));
        let own = |a: &str| {
            let owner = a.parse::<Address>().ok().map(|a| a.owner);
            let mut mine = self.accounts.iter().map(|(k, _)| digest_bytes(&k.owner()));
            mine.any(|o| Some(o) == owner)
        };
        let planned = r.outputs.iter().filter(|(a, _)| own(a)).map(|(_, v)| *v);
        same && back().fold(0, u64::saturating_add) == planned.fold(0, u64::saturating_add)
    }
    pub fn unspent(&self, spent: &dyn Fn(&Hash) -> bool) -> Vec<&Owned> {
        self.notes.iter().filter(|n| !spent(&n.nullifier)).collect()
    }
    pub fn balance(&self, spent: &dyn Fn(&Hash) -> bool) -> u64 {
        let notes = self.unspent(spent);
        // A false branch can show a light node more than there is.
        notes.iter().fold(0, |s, n| s.saturating_add(n.note.value))
    }
    /// Rewards and allocations that cannot be spent yet.
    pub fn waiting(&self) -> u64 {
        self.waiting.iter().map(|(_, n, _)| n.value).sum()
    }
    /// [`Wallet::select`] among the notes of each receiving address in turn, since one
    /// transaction spends from one address: the smallest total that covers `need`.
    fn select_one_address(n: Vec<&Owned>, need: u64) -> Result<Vec<&Owned>, Error> {
        let mut groups: std::collections::BTreeMap<u32, Vec<&Owned>> = Default::default();
        for o in n {
            groups.entry(o.origin.address).or_default().push(o);
        }
        groups
            .into_values()
            .filter_map(|g| Self::select(g, need).ok())
            .min_by_key(|s| s.iter().map(|o| o.note.value).sum::<u64>())
            .ok_or(Error::Funds)
    }
    /// The smallest single note that covers `need`, else the tightest pair.
    fn select(mut n: Vec<&Owned>, need: u64) -> Result<Vec<&Owned>, Error> {
        n.sort_by_key(|o| o.note.value);
        if let Some(one) = n.iter().find(|o| o.note.value >= need) {
            return Ok(vec![one]);
        }
        let mut best: Option<(u64, usize, usize)> = None;
        let (mut i, mut j) = (0, n.len().saturating_sub(1));
        while i < j {
            let sum = n[i].note.value + n[j].note.value;
            if sum >= need {
                if best.is_none_or(|(b, _, _)| sum < b) {
                    best = Some((sum, i, j));
                }
                j -= 1;
            } else {
                i += 1;
            }
        }
        best.map(|(_, i, j)| vec![n[i], n[j]]).ok_or(Error::Funds)
    }
    pub fn pay(&self, v: &View, to: &Address, amount: u64, fee: u64) -> Result<Tx, Error> {
        let (mut tx, key) = self.pay_unsigned(v, to, amount, fee)?;
        tx.sign(&v.params.chain_id(), &key)
            .map_err(|_| Error::Proof)?;
        Ok(tx)
    }
    /// A proven payment and its one-time key, for a caller that checks the transaction
    /// before signing it with [`Tx::sign`].
    pub fn pay_unsigned(
        &self,
        v: &View,
        to: &Address,
        amount: u64,
        fee: u64,
    ) -> Result<(Tx, OneTimeKey), Error> {
        self.pay_many_unsigned(v, &[(to.clone(), amount)], fee)
    }
    /// Pays up to `BATCH - 1` recipients in one transaction, for example an exchange's
    /// withdrawals. More than one recipient costs about one extra tenth in size.
    pub fn pay_many(&self, v: &View, to: &[(Address, u64)], fee: u64) -> Result<Tx, Error> {
        let (mut tx, key) = self.pay_many_unsigned(v, to, fee)?;
        tx.sign(&v.params.chain_id(), &key)
            .map_err(|_| Error::Proof)?;
        Ok(tx)
    }
    pub fn pay_many_unsigned(
        &self,
        v: &View,
        to: &[(Address, u64)],
        fee: u64,
    ) -> Result<(Tx, OneTimeKey), Error> {
        let plan = self.pay_plan(v, to, fee)?;
        self.prove(v, plan)
    }
    /// The payments of [`Wallet::pay_many`], planned for a signer elsewhere.
    pub fn pay_request(&self, v: &View, to: &[(Address, u64)], fee: u64) -> Result<Request, Error> {
        let plan = self.pay_plan(v, to, fee)?;
        self.request(v, plan)
    }
    /// Publishes this wallet's address, so payers can use its short form. It pays the fee
    /// from one or two notes and returns the rest to this wallet.
    pub fn publish(&self, v: &View, fee: u64) -> Result<Tx, Error> {
        let plan = self.publish_plan(v, fee)?;
        self.build(v, plan)
    }
    pub fn publish_request(&self, v: &View, fee: u64) -> Result<Request, Error> {
        let plan = self.publish_plan(v, fee)?;
        self.request(v, plan)
    }
    fn publish_plan<'a>(&'a self, v: &View, fee: u64) -> Result<Plan<'a>, Error> {
        let notes = Self::select_one_address(self.unspent(v.spent), fee)?;
        self.plan(notes, &[], fee)
    }
    /// Makes a payment again with another fee; an empty `to` publishes this wallet's address.
    /// It spends every note whose nullifier is in `first`, so the chain can take only one of
    /// the two, and one more note if the new fee needs it.
    pub fn pay_again(
        &self,
        v: &View,
        first: &[Hash],
        to: &[(Address, u64)],
        fee: u64,
    ) -> Result<Tx, Error> {
        let plan = self.plan_again(v, first, to, fee)?;
        self.build(v, plan)
    }
    /// [`Wallet::pay_again`], planned for a signer elsewhere.
    pub fn request_again(
        &self,
        v: &View,
        first: &[Hash],
        to: &[(Address, u64)],
        fee: u64,
    ) -> Result<Request, Error> {
        let plan = self.plan_again(v, first, to, fee)?;
        self.request(v, plan)
    }
    fn plan_again<'a>(
        &'a self,
        v: &View,
        first: &[Hash],
        to: &[(Address, u64)],
        fee: u64,
    ) -> Result<Plan<'a>, Error> {
        let mut notes = self.unspent(&|n| !first.contains(n));
        let address = notes.first().ok_or(Error::Unknown)?.origin.address;
        let held: u64 = notes.iter().map(|n| n.note.value).sum();
        let missing = self.need(to, fee)?.saturating_sub(held);
        if missing > 0 {
            let more = self.unspent(v.spent).into_iter().filter(|n| {
                n.origin.address == address
                    && n.note.value >= missing
                    && !first.contains(&n.nullifier)
            });
            let more = more.min_by_key(|n| n.note.value);
            notes.push(more.filter(|_| notes.len() == 1).ok_or(Error::Funds)?);
        }
        self.plan(notes, to, fee)
    }
    fn pay_plan<'a>(
        &'a self,
        v: &View,
        to: &[(Address, u64)],
        fee: u64,
    ) -> Result<Plan<'a>, Error> {
        if to.is_empty() {
            return Err(Error::Amount);
        }
        let need = self.need(to, fee)?;
        let notes = Self::select_one_address(self.unspent(v.spent), need);
        let notes = notes.map_err(|e| match self.balance(v.spent) >= need {
            true => Error::Pieces,
            false => e,
        });
        self.plan(notes?, to, fee)
    }
    /// What to [`Wallet::join`] so that a later payment can spend `amount` and `fee`: groups
    /// of one or two notes, by nullifier. Each round leaves about half the pieces; none are
    /// named once one payment can do it.
    pub fn apart(&self, v: &View, amount: u64, fee: u64) -> Result<Vec<Vec<Hash>>, Error> {
        let need = amount.checked_add(fee).ok_or(Error::Amount)?;
        let mut free = self.unspent(v.spent);
        if Self::select_one_address(free.clone(), need).is_ok() {
            return Ok(vec![]);
        }
        free.sort_by_key(|o| std::cmp::Reverse(o.note.value));
        let mut groups: std::collections::BTreeMap<u32, Vec<Hash>> = Default::default();
        let (mut held, mut enough) = (0u64, false);
        for o in free {
            held = held.saturating_add(o.note.value);
            let group = groups.entry(o.origin.address).or_default();
            group.push(o.nullifier);
            // The first round pairs the notes of each address and brings all to the main one.
            // Every later payment takes away one piece, until two are left.
            let (mut payments, mut pieces) = (0, 0usize);
            for (address, notes) in &groups {
                let pairs = notes.len().div_ceil(2);
                pieces += pairs;
                payments += if *address == 0 {
                    notes.len() / 2
                } else {
                    pairs
                };
            }
            payments += pieces.saturating_sub(2);
            enough = held.saturating_sub(fee.saturating_mul(payments as u64)) >= need;
            if enough {
                break;
            }
        }
        if !enough {
            return Err(Error::Funds);
        }
        // A lone note stays where it is, unless another address holds it.
        let pairs = groups.iter().flat_map(|(address, notes)| {
            let pairs = notes.chunks(2).filter(|p| p.len() == 2 || *address != 0);
            pairs.map(<[Hash]>::to_vec)
        });
        Ok(pairs.collect())
    }
    /// Pays the notes with these nullifiers, all of one address, as one to this wallet's main
    /// address. Returns whom and what it paid as well.
    pub fn join(&self, v: &View, notes: &[Hash], fee: u64) -> Result<(Tx, (Address, u64)), Error> {
        let other = |n: &Hash| !notes.contains(n) || (v.spent)(n);
        let notes = self.unspent(&other);
        let total: u64 = notes.iter().map(|n| n.note.value).sum();
        let rest = total.checked_sub(fee).ok_or(Error::Funds)?;
        let to = (self.secrets.address()?, rest);
        let plan = self.plan(notes, std::slice::from_ref(&to), fee)?;
        Ok((self.build(v, plan)?, to))
    }
    /// What paying `to` takes from the wallet, if it may be paid at all.
    fn need(&self, to: &[(Address, u64)], fee: u64) -> Result<u64, Error> {
        if to.len() >= BATCH || to.iter().any(|(_, a)| *a == 0 || *a > MAX_VALUE) || fee > MAX_VALUE
        {
            return Err(Error::Amount);
        }
        if !self.secrets.is_exchange() && to.iter().any(|(a, _)| a.exchange) {
            return Err(Error::NotForExchange);
        }
        let amount = to
            .iter()
            .try_fold(0u64, |s, (_, a)| s.checked_add(*a))
            .filter(|s| *s <= MAX_VALUE)
            .ok_or(Error::Amount)?;
        amount.checked_add(fee).ok_or(Error::Amount)
    }
    /// Pays `to` from `notes` and returns the rest to this wallet; with nobody to pay, it
    /// publishes this wallet's address.
    fn plan<'a>(
        &self,
        notes: Vec<&'a Owned>,
        to: &[(Address, u64)],
        fee: u64,
    ) -> Result<Plan<'a>, Error> {
        let total: u64 = notes.iter().map(|n| n.note.value).sum();
        let change = total.checked_sub(self.need(to, fee)?).ok_or(Error::Funds)?;
        let me = self.secrets.address()?;
        let publish = match to.is_empty() {
            true => me.published(),
            false => vec![],
        };
        let mut outputs = to.to_vec();
        outputs.push((me, change));
        Ok(Plan {
            notes,
            outputs,
            fee,
            publish,
        })
    }
    fn build(&self, v: &View, plan: Plan) -> Result<Tx, Error> {
        let (mut tx, key) = self.prove(v, plan)?;
        tx.sign(&v.params.chain_id(), &key)
            .map_err(|_| Error::Proof)?;
        Ok(tx)
    }
    fn prove(&self, v: &View, plan: Plan) -> Result<(Tx, OneTimeKey), Error> {
        let request = self.request(v, plan)?;
        self.prove_request(v.params, &request)
    }
    fn request(&self, v: &View, plan: Plan) -> Result<Request, Error> {
        if plan.notes.is_empty() || plan.notes.len() > 2 || plan.outputs.len() > BATCH {
            return Err(Error::Amount);
        }
        let address = plan.notes[0].origin.address;
        if plan.notes.iter().any(|n| n.origin.address != address) {
            return Err(Error::Unknown);
        }
        let inputs = plan
            .notes
            .iter()
            .map(|n| {
                let path = v.tree.path(n.position).ok_or(Error::Unknown)?;
                Ok(Planned {
                    value: n.note.value,
                    blind: digest_bytes(&n.note.blind),
                    position: n.position,
                    siblings: path.siblings.iter().map(digest_bytes).collect(),
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Request {
            version: REQUEST_VERSION,
            chain: v.params.chain_id(),
            anchor: digest_bytes(&v.tree.root()),
            inputs,
            outputs: plan
                .outputs
                .iter()
                .map(|(a, v)| (a.to_string(), *v))
                .collect(),
            fee: plan.fee,
            publish: plan.publish,
            address,
        })
    }
    /// Proves a payment planned by a watch-only copy of this wallet, and signs it. The
    /// signer needs no chain: it checks that the request is for this network, spends only this
    /// wallet's notes, adds up, and pays any change back to this wallet; the caller shows
    /// the [`Wallet::recipients`] to a person before calling. A request whose anchor is not a real
    /// root makes a transaction every node rejects.
    pub fn sign_request(&self, p: &Params, r: &Request) -> Result<Tx, Error> {
        if r.chain != p.chain_id() {
            return Err(Error::Unknown);
        }
        if !r.publish.is_empty() && r.publish != self.secrets.address()?.published() {
            return Err(Error::Address);
        }
        self.recipients(r)?;
        let (mut tx, key) = self.prove_request(p, r)?;
        tx.sign(&r.chain, &key).map_err(|_| Error::Proof)?;
        Ok(tx)
    }
    /// The recipients of a request, without the change it pays back to this wallet. A request
    /// this wallet may not sign is refused here, before a person looks at it.
    pub fn recipients(&self, r: &Request) -> Result<Vec<(Address, u64)>, Error> {
        if r.version != REQUEST_VERSION {
            return Err(Error::Version);
        }
        if r.address >= MAX_ADDRESSES {
            return Err(Error::Unknown);
        }
        // Both parts of an address: with another key in it the change would still be ours,
        // but only the holder of that key could find it.
        let s = &self.secrets;
        let own = [s.address()?, s.address_at(r.address)?];
        let mut out = vec![];
        for (i, (a, v)) in r.outputs.iter().enumerate() {
            let a: Address = a.parse()?;
            let mine = own.iter().any(|o| o.owner == a.owner && o.kem == a.kem);
            match (i + 1 == r.outputs.len(), mine) {
                (true, true) => {}
                (true, false) => return Err(Error::Address),
                _ if a.exchange && !s.is_exchange() => return Err(Error::NotForExchange),
                _ => out.push((a, *v)),
            }
        }
        Ok(out)
    }
    fn prove_request(&self, p: &Params, r: &Request) -> Result<(Tx, OneTimeKey), Error> {
        let (signer, key) = Tx::one_time_key().map_err(|_| Error::Proof)?;
        Ok((self.prove_for(p, r, signer)?, key))
    }
    fn prove_for(&self, p: &Params, r: &Request, signer: Vec<u8>) -> Result<Tx, Error> {
        if r.address >= MAX_ADDRESSES {
            return Err(Error::Unknown);
        }
        let keys = self.secrets.keys_at(r.address)?;
        let owner = keys.owner();
        let root = digest(&r.anchor).ok_or(Error::Unknown)?;
        if r.inputs.is_empty() || r.inputs.len() > 2 || r.outputs.is_empty() {
            return Err(Error::Amount);
        }
        let mut inputs = [Input::padding(owner, random_digest()); 2];
        for (slot, p) in inputs.iter_mut().zip(&r.inputs) {
            let note = Note {
                owner,
                value: p.value,
                blind: digest(&p.blind).ok_or(Error::Unknown)?,
            };
            let siblings: Vec<Digest> = p
                .siblings
                .iter()
                .map(digest)
                .collect::<Option<_>>()
                .ok_or(Error::Unknown)?;
            let path = Path {
                position: p.position,
                siblings: <[Digest; DEPTH]>::try_from(siblings).map_err(|_| Error::Unknown)?,
            };
            if path.root(&note.commitment()) != root {
                return Err(Error::Unknown);
            }
            *slot = Input::new(note, path);
        }
        if r.inputs.len() == 1 {
            let first = inputs[0];
            let first = first.note.nullifier(&keys.nullifier, first.path.position);
            inputs[1] = Input::padding(owner, keys.filler(&first));
        }
        let mut outputs = r
            .outputs
            .iter()
            .map(|(a, v)| Ok((a.parse::<Address>()?, *v)))
            .collect::<Result<Vec<_>, Error>>()?;
        let spent = r
            .inputs
            .iter()
            .try_fold(0u64, |s, p| s.checked_add(p.value));
        let paid = outputs
            .iter()
            .try_fold(r.fee, |s, (_, v)| s.checked_add(*v));
        if spent.is_none() || spent != paid || outputs.iter().any(|(_, v)| *v > MAX_VALUE) {
            return Err(Error::Amount);
        }
        // Unused places pay nothing to this wallet; every output looks alike.
        let size = if outputs.len() <= OUTPUTS {
            OUTPUTS
        } else {
            BATCH
        };
        if outputs.len() > BATCH {
            return Err(Error::Amount);
        }
        let me = self.secrets.address_at(r.address)?;
        outputs.resize(size, (me, 0));
        let mut order: Vec<usize> = (0..size).collect();
        // A random order, so a place in the list never says which output is change.
        for i in (1..size).rev() {
            let mut b = [0; 8];
            getrandom::fill(&mut b).expect("operating system randomness");
            order.swap(i, (u64::from_le_bytes(b) % (i as u64 + 1)) as usize);
        }
        let outputs: Vec<(Address, u64)> = order.iter().map(|i| outputs[*i].clone()).collect();
        let terms = Terms {
            anchor: root,
            fee: r.fee,
            sole: false,
        };
        // Every transaction seals its sender; only exchanges being paid get the salt.
        let mut salt = random_digest();
        if self.secrets.is_exchange() {
            salt = exchange_salt(&digest_bytes(&owner), &salt);
        }
        let notes = outputs
            .iter()
            .map(|(a, value)| Ok(Note::new(digest(&a.owner).ok_or(Error::Address)?, *value)))
            .collect::<Result<Vec<Note>, Error>>()?;
        let witness = Witness {
            secret: self.secrets.spend_secret()?,
            keys,
            inputs,
            outputs: notes,
            salt,
        };
        let sender = (digest_bytes(&owner), digest_bytes(&salt));
        let sealed = outputs
            .iter()
            .zip(&witness.outputs)
            .map(|((a, value), n)| {
                let sender = (a.exchange && *value > 0).then_some(sender);
                seal_with(a, n, sender, &random().key())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let leaf = signer_digest(&signer);
        let s = witness.statement(terms, Digest::default(), leaf);
        let mut tx = Tx {
            anchor: digest_bytes(&terms.anchor),
            nullifiers: s.nullifiers.map(|n| digest_bytes(&n)),
            outputs: s.outputs.iter().map(digest_bytes).collect(),
            fee: terms.fee,
            sealed,
            seal: digest_bytes(&s.seal),
            publish: r.publish.clone(),
            proof: vec![],
            signer,
            signature: vec![],
        };
        let s = witness.statement(terms, tx.binding(&p.chain_id()), leaf);
        tx.proof = frith_shield::prove(&witness, &s).map_err(|_| Error::Proof)?;
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wallet holding `values`, and the tree its notes are in.
    fn holding(p: &Params, secrets: Secrets, values: &[u64]) -> (Wallet, Tree) {
        let (mut w, mut tree) = (Wallet::new(secrets, p).unwrap(), Tree::default());
        for v in values {
            let note = Note::new(w.accounts[0].0.owner(), *v);
            let position = tree.append(note.commitment()).unwrap();
            let nullifier = digest_bytes(&note.nullifier(&w.accounts[0].0.nullifier, position));
            w.notes.push(Owned {
                note,
                position,
                height: 1,
                nullifier,
                origin: Origin::default(),
            });
        }
        w.height = 1;
        (w, tree)
    }
    /// What a transaction shows everyone must not depend on its amount, on how many notes
    /// it spends, on whom it pays or on which output is change.
    #[test]
    fn transactions_of_every_kind_look_alike() {
        const EACH: usize = 24;
        let p = Params::test([Hash::ZERO, Hash([1; 48]), Hash([2; 48])]);
        let bob = Secrets::generate();
        let plain = bob.address().unwrap();
        let shop = Address {
            exchange: true,
            reference: Some(*b"order-42"),
            ..plain.clone()
        };
        type Make<'a> = Box<dyn Fn(&Wallet, &View) -> Result<Tx, Error> + Send + Sync + 'a>;
        let pay = |to: &Address, amount: u64| -> Make<'_> {
            let to = to.clone();
            Box::new(move |w, v| w.pay(v, &to, amount, 10))
        };
        let hold = |values: &[u64]| holding(&p, Secrets::generate(), values);
        let trade = Secrets::generate_as(Kind::Exchange, "");
        let from_trade = || holding(&p, trade.clone(), &[1_000]);
        let cases: Vec<(&str, (Wallet, Tree), Make)> = vec![
            ("small, one note", hold(&[1_000]), pay(&plain, 5)),
            (
                "large, one note",
                hold(&[MAX_VALUE]),
                pay(&plain, MAX_VALUE / 2),
            ),
            ("two notes", hold(&[600, 600]), pay(&plain, 1_000)),
            ("no change", hold(&[1_000]), pay(&plain, 990)),
            ("to an exchange", from_trade(), pay(&shop, 5)),
            ("from an exchange wallet", from_trade(), pay(&plain, 5)),
        ];
        let reader = Wallet::new(bob.clone(), &p).unwrap();
        let run = |(name, (w, tree), make): &(&str, (Wallet, Tree), Make)| {
            let v = View {
                params: &p,
                tree,
                spent: &|_| false,
            };
            let (mut sizes, mut rests, mut first) = (vec![], vec![], 0);
            for _ in 0..EACH {
                let tx = make(w, &v).unwrap();
                tx.check(&p, &p.chain_id()).unwrap();
                assert_eq!((tx.outputs.len(), tx.fee), (2, 10), "{name}");
                assert!(tx.publish.is_empty() && tx.nullifiers[0] != tx.nullifiers[1]);
                let shape = |s: &Sealed| (s.kem.len(), s.body.len());
                assert_eq!(shape(&tx.sealed[0]), shape(&tx.sealed[1]));
                rests.push(crate::encode(&tx).len() - tx.proof.len());
                sizes.push(tx.proof.len() as f64);
                let paid = reader.open(&tx.sealed[0], &tx.outputs[0]).is_some();
                first += usize::from(paid);
            }
            assert!(rests.iter().all(|r| *r == rests[0]), "{name} {rests:?}");
            println!("{name}: {} bytes besides the proof", rests[0]);
            (sizes, first, rests[0])
        };
        let results: Vec<(Vec<f64>, usize, usize)> = std::thread::scope(|s| {
            let run = &run;
            let jobs: Vec<_> = cases.iter().map(|c| s.spawn(move || run(c))).collect();
            jobs.into_iter().map(|j| j.join().unwrap()).collect()
        });
        assert!(results.iter().all(|r| r.2 == results[0].2));
        let stats = |v: &[f64]| {
            let n = v.len() as f64;
            let mean = v.iter().sum::<f64>() / n;
            let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
            (mean, var / n)
        };
        let (base, base_error) = stats(&results[0].0);
        println!("kind, mean proof bytes, distance from the first in standard errors, paid first");
        for ((name, ..), (sizes, first, _)) in cases.iter().zip(&results) {
            let (mean, error) = stats(sizes);
            let t = (mean - base) / (error + base_error).sqrt();
            println!("{name}: {mean:.0}, {t:+.1}, {first} of {EACH}");
            assert!(t.abs() < 5.0, "{name}: {t}");
        }
        // The recipient's place is a coin toss: 144 tosses stay within six deviations.
        let first: usize = results.iter().map(|r| r.1).sum();
        assert!((36..=108).contains(&first), "{first} of 144");
    }
    /// Thousands of worthless notes sent to a wallet neither stop it paying nor get spent.
    #[test]
    fn dust_does_not_get_in_the_way() {
        let p = Params::test([Hash::ZERO, Hash([1; 48]), Hash([2; 48])]);
        let mut values = vec![1; 5_000];
        values.extend([50_000, 70_000]);
        let (w, tree) = holding(&p, Secrets::generate(), &values);
        let v = View {
            params: &p,
            tree: &tree,
            spent: &|_| false,
        };
        let to = Secrets::generate().address().unwrap();
        let start = std::time::Instant::now();
        for (amount, spends) in [(40_000, 1), (60_000, 1), (100_000, 2)] {
            let plan = w.pay_plan(&v, &[(to.clone(), amount)], 10).unwrap();
            assert_eq!(plan.notes.len(), spends);
            assert!(plan.notes.iter().all(|n| n.note.value > 1));
        }
        println!("three plans among 5,000 dust notes: {:?}", start.elapsed());
    }

    /// A miner's many small rewards: too many pieces for one payment, until they are joined.
    #[test]
    fn small_pieces_are_joined_until_one_payment_can_spend_them() {
        let p = Params::test([Hash::ZERO, Hash([1; 48]), Hash([2; 48])]);
        let secrets = Secrets::generate();
        let to = [(Secrets::generate().address().unwrap(), 4_500)];
        let (fee, mut rounds, mut values) = (10, vec![], vec![1_000; 7]);
        values.extend([5; 100]);
        loop {
            let (w, tree) = holding(&p, secrets.clone(), &values);
            let v = View {
                params: &p,
                tree: &tree,
                spent: &|_| false,
            };
            let groups = w.apart(&v, to[0].1, fee).unwrap();
            let pays = w.pay_plan(&v, &to, fee);
            assert_eq!(pays.err(), (!groups.is_empty()).then_some(Error::Pieces));
            if groups.is_empty() {
                break;
            }
            rounds.push(groups.len());
            for notes in groups {
                let (tx, (me, value)) = w.join(&v, &notes, fee).unwrap();
                tx.check(&p, &p.chain_id()).unwrap();
                assert_eq!((me, tx.fee), (secrets.address().unwrap(), fee));
                assert!(notes.iter().all(|n| tx.nullifiers.contains(n)));
                for n in w.notes.iter().filter(|n| notes.contains(&n.nullifier)) {
                    let at = values.iter().position(|v| *v == n.note.value).unwrap();
                    values.remove(at);
                }
                values.push(value);
            }
        }
        // Five pieces are enough: two joins, then one, and the last two pay together.
        assert_eq!(rounds, [2, 1]);
        let (w, tree) = holding(&p, secrets, &values);
        let spent: &dyn Fn(&Hash) -> bool = &|_| false;
        let v = View {
            params: &p,
            tree: &tree,
            spent,
        };
        assert_eq!(w.apart(&v, 100_000, fee).err(), Some(Error::Funds));
        assert_eq!(w.apart(&v, u64::MAX, fee).err(), Some(Error::Amount));
    }

    /// A plan to join counts every payment it takes, so what it promises is there at the end.
    #[test]
    fn joining_is_offered_only_if_its_fees_leave_enough() {
        let p = Params::test([Hash::ZERO, Hash([1; 48]), Hash([2; 48])]);
        let spent: &dyn Fn(&Hash) -> bool = &|_| false;
        // What is left once `notes`, as (address, value), are joined into at most two pieces.
        let left = |mut notes: Vec<(u32, u64)>, fee: u64| -> u64 {
            for round in 0.. {
                if round > 0 && notes.len() <= 2 {
                    break;
                }
                let mut next = vec![];
                for address in 0..4 {
                    let own: Vec<u64> = notes
                        .iter()
                        .filter(|n| n.0 == address)
                        .map(|n| n.1)
                        .collect();
                    next.extend(own.chunks(2).map(|c| match c {
                        [lone] if address == 0 => (0, *lone),
                        c => (0, c.iter().sum::<u64>() - fee),
                    }));
                }
                notes = next;
            }
            notes.iter().map(|n| n.1).sum()
        };
        let fee = 10;
        for places in [vec![0; 9], vec![0, 1, 2, 3, 0, 1, 2, 3, 0], vec![1; 9]] {
            for count in 3..=places.len() {
                let values = vec![1_000; count];
                let (mut w, tree) = holding(&p, Secrets::generate(), &values);
                for (n, place) in w.notes.iter_mut().zip(&places) {
                    n.origin.address = *place;
                }
                let v = View {
                    params: &p,
                    tree: &tree,
                    spent,
                };
                let notes = places.iter().zip(&values).map(|(a, v)| (*a, *v)).collect();
                let most = left(notes, fee) - fee;
                assert!(w.apart(&v, most, fee).is_ok(), "{places:?} {count}");
                let over = w.apart(&v, most + 1, fee).err();
                assert_eq!(over, Some(Error::Funds), "{places:?} {count}");
            }
        }
    }

    /// An ordinary wallet signs no plan that pays an exchange. A changed program could, and
    /// the exchange sees that the mark of an exchange wallet is missing.
    #[test]
    fn only_an_exchange_wallet_signs_a_plan_for_an_exchange() {
        let p = Params::test([Hash::ZERO, Hash([1; 48]), Hash([2; 48])]);
        let shop = Secrets::generate();
        let deposit = Address {
            exchange: true,
            reference: Some(*b"order-42"),
            ..shop.address().unwrap()
        };
        let friend = Secrets::generate().address().unwrap();
        for kind in [Kind::Ordinary, Kind::Exchange] {
            let marked = kind == Kind::Exchange;
            let (w, tree) = holding(&p, Secrets::generate_as(kind, ""), &[1_000]);
            let v = View {
                params: &p,
                tree: &tree,
                spent: &|_| false,
            };
            let mut plan = w.pay_request(&v, &[(friend.clone(), 300)], 10).unwrap();
            plan.outputs[0].0 = deposit.to_string();
            let refused = (!marked).then_some(Error::NotForExchange);
            assert_eq!(w.recipients(&plan).err(), refused);
            assert_eq!(w.sign_request(&p, &plan).err(), refused);
            let (tx, _) = w.prove_request(&p, &plan).unwrap();
            assert!(w.fits(&plan, &tx));
            let leaves: Vec<Digest> = tx.outputs.iter().filter_map(digest).collect();
            let mut block = Block::genesis(&p, Hash::ZERO);
            block.txs.push(tx);
            let mut reader = Wallet::new(shop.clone(), &p).unwrap();
            reader.scan_leaves(&p, &block, &leaves, 0);
            let from = &reader.notes[0].origin;
            let owner = w.secrets.address().unwrap().owner;
            assert_eq!((from.sender, from.exchange_wallet), (Some(owner), marked));
            plan.version += 1;
            assert_eq!(w.recipients(&plan).err(), Some(Error::Version));
        }
    }

    /// Paid again, a payment spends the same notes whatever else the wallet holds, so nobody
    /// is paid twice; a fee those notes cannot cover takes one more, or is refused.
    #[test]
    fn a_payment_made_again_spends_the_same_notes() {
        let p = Params::test([Hash::ZERO, Hash([1; 48]), Hash([2; 48])]);
        let (w, tree) = holding(&p, Secrets::generate(), &[1_000, 30, 1_000, 5_000]);
        let v = View {
            params: &p,
            tree: &tree,
            spent: &|_| false,
        };
        let to = [(Secrets::generate().address().unwrap(), 900)];
        let spends = |tx: &Tx| -> Vec<u32> {
            tx.check(&p, &p.chain_id()).unwrap();
            let own = w
                .notes
                .iter()
                .filter(|n| tx.nullifiers.contains(&n.nullifier));
            own.map(|n| n.position).collect()
        };
        let first = w.pay_many(&v, &to, 10).unwrap();
        let used = spends(&first);
        assert_eq!(used.len(), 1);
        let again = |tx: &Tx, fee| w.pay_again(&v, &tx.nullifiers, &to, fee);
        assert_eq!(spends(&again(&first, 100).unwrap()), used);
        // 900 and 120 need 20 more than the first note: the smallest that has it is added.
        let second = again(&first, 120).unwrap();
        assert_eq!(second.fee, 120);
        let mut both = [used.clone(), vec![1]].concat();
        both.sort_unstable();
        assert_eq!(spends(&second), both);
        assert_eq!(spends(&again(&second, 130).unwrap()), both);
        assert!(matches!(again(&second, 131), Err(Error::Funds)));
        assert!(matches!(
            w.pay_again(&v, &[Hash::ZERO], &to, 10),
            Err(Error::Unknown)
        ));
        let published = w.publish(&v, 100).unwrap();
        let dearer = w.pay_again(&v, &published.nullifiers, &[], 200).unwrap();
        assert!(!dearer.publish.is_empty() && dearer.publish == published.publish);
        assert_eq!(spends(&dearer), spends(&published));
    }

    #[test]
    fn sealed_notes_hide_and_bind_their_recipient() {
        let p = Params::test([Hash::ZERO, Hash([1; 48]), Hash([2; 48])]);
        let (alice, bob) = (Secrets::generate(), Secrets::generate());
        let (wa, wb) = (
            Wallet::new(alice.clone(), &p).unwrap(),
            Wallet::new(bob.clone(), &p).unwrap(),
        );
        for (to, me, other) in [(&alice, &wa, &wb), (&bob, &wb, &wa)] {
            let note = Note {
                owner: to.keys().unwrap().owner(),
                value: 7,
                blind: random_digest(),
            };
            let cm = digest_bytes(&note.commitment());
            let s = seal_with(&to.address().unwrap(), &note, None, &[1; 32]).unwrap();
            // Every output has the same shape whatever its recipient.
            assert_eq!((s.kem.len(), s.body.len()), (KEM_LEN, crate::tx::BODY_LEN));
            assert_eq!(me.open(&s, &cm), Some((note, [0; 8], None, 0)));
            assert_eq!(other.open(&s, &cm), None);
            assert_eq!(me.open(&s, &Hash([9; 48])), None);
            for at in 0..KEM_LEN + s.body.len() {
                let mut bad = s.clone();
                match at.checked_sub(KEM_LEN) {
                    Some(i) => bad.body[i] ^= 1 << (at % 8),
                    None => bad.kem[at] ^= 1 << (at % 8),
                }
                assert_eq!(me.open(&bad, &cm), None, "byte {at}");
            }
            // A reference travels sealed, readable only by the recipient.
            let mut to = to.address().unwrap();
            to.reference = Some(*b"order-42");
            let s = seal_with(&to, &note, None, &[2; 32]).unwrap();
            assert_eq!(me.open(&s, &cm), Some((note, *b"order-42", None, 0)));
            assert_eq!(other.open(&s, &cm), None);
            // So does the sender, for exchanges: same size, readable only by them.
            let sender = (Hash([5; 48]), Hash([6; 48]));
            let s = seal_with(&to, &note, Some(sender), &[3; 32]).unwrap();
            assert_eq!(s.body.len(), crate::tx::BODY_LEN);
            assert_eq!(
                me.open(&s, &cm),
                Some((note, *b"order-42", Some(sender), 0))
            );
            assert_eq!(other.open(&s, &cm), None);
        }
    }
    /// A light node checks no proof, so a false branch can seal it any amount.
    #[test]
    fn impossible_amounts_are_not_believed() {
        let p = Params::test([Hash::ZERO, Hash([1; 48]), Hash([2; 48])]);
        let me = Secrets::generate();
        let w = Wallet::new(me.clone(), &p).unwrap();
        let opens = |value| {
            let note = Note::new(w.accounts[0].0.owner(), value);
            let s = seal_with(&me.address().unwrap(), &note, None, &[1; 32]).unwrap();
            w.open(&s, &digest_bytes(&note.commitment())).is_some()
        };
        assert!(opens(1) && opens(MAX_VALUE));
        assert!(!opens(0) && !opens(MAX_VALUE + 1) && !opens(u64::MAX));
        let (w, _) = holding(&p, me.clone(), &[MAX_VALUE; 300]);
        assert_eq!(w.balance(&|_| false), u64::MAX);
    }
    #[test]
    fn addresses_round_trip_and_reject_damage() {
        assert_eq!(unbase58(&base58(&[])), Some(vec![]));
        for len in 0..40 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 255) as u8).collect();
            assert_eq!(unbase58(&base58(&bytes)), Some(bytes.clone()), "{len}");
            assert_eq!(unbase58(&base58(&vec![0xff; len])), Some(vec![0xff; len]));
        }
        // A block that overflows its byte count, and characters outside the alphabet.
        assert_eq!(unbase58("zz"), None);
        assert_eq!(unbase58("0OIl"), None);
        let plain = Secrets::generate().address().unwrap();
        let mut forms = vec![plain.clone()];
        for (exchange, reference) in [(true, None), (false, Some([7; 8])), (true, Some([0; 8]))] {
            forms.push(Address {
                exchange,
                reference,
                ..plain.clone()
            });
        }
        let texts: Vec<String> = forms.iter().map(ToString::to_string).collect();
        for (a, s) in forms.iter().zip(&texts) {
            assert_eq!(s.parse::<Address>(), Ok(a.clone()));
            assert_eq!(a.short().to_string().parse::<Short>(), Ok(a.short()));
            assert!(s.len() <= 2_260, "{}", s.len());
            assert!(s.is_ascii() && !s.contains(['-', '_', '+', '/', '0', 'O', 'I', 'l']));
            assert_eq!(
                a.base(),
                Address {
                    reference: None,
                    ..a.clone()
                }
            );
        }
        assert!(texts[0].starts_with("frith1") && texts[1].starts_with("frithx1"));
        println!(
            "address {} characters, with reference {}",
            texts[0].len(),
            texts[2].len()
        );
        // A changed character, a changed prefix and a truncated address all fail.
        let s = &texts[0];
        let mut damaged = s.clone().into_bytes();
        let i = s.len() / 2;
        damaged[i] = if damaged[i] == b'2' { b'3' } else { b'2' };
        assert!(
            String::from_utf8(damaged)
                .unwrap()
                .parse::<Address>()
                .is_err()
        );
        assert!(
            s.replacen("frith1", "frithx1", 1)
                .parse::<Address>()
                .is_err()
        );
        assert!(s[..s.len() - 1].parse::<Address>().is_err());
        assert!(texts[2][..texts[2].len() - 11].parse::<Address>().is_err());
    }
}
