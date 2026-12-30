//! Secret words, by the rules of Bitcoin's BIP-39 at its longest: 384 bits of entropy
//! and a 12-bit SHA-256 check (entropy bits / 32) written as 36 words of its English
//! list, turned into a 64-byte seed by PBKDF2-HMAC-SHA512 with the salt "mnemonic" and
//! an optional passphrase. BIP-39 wallets stop at 24 words; the rules are the same, so
//! the 24-word reference vectors test this code. Frith's post-quantum keys come from the
//! seed ([`crate::wallet::Secrets`]).
//!
//! The words of an exchange wallet carry the same check with every bit flipped. So the words
//! alone say which kind of wallet they are, both kinds come from different seeds, and a
//! BIP-39 program refuses an exchange wallet's words instead of opening an empty wallet.
use icu_normalizer::ComposingNormalizerBorrowed;
use sha2::{Digest, Sha256, Sha512};
use std::sync::OnceLock;

pub const COUNT: usize = 36;
pub type Entropy = [u8; 48];

fn list() -> &'static [&'static str] {
    static LIST: OnceLock<Vec<&str>> = OnceLock::new();
    LIST.get_or_init(|| include_str!("words.txt").split_whitespace().collect())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// How many words were given.
    Count(usize),
    /// The position (from 1) and text of a word that is not on the list.
    Unknown(usize, String),
    /// Every word is on the list, but they do not belong together.
    Check,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Count(n) => write!(f, "expected {COUNT} words, got {n}"),
            Error::Unknown(i, w) => write!(f, "word {i}, \"{w}\", is not one of the secret words"),
            Error::Check => write!(f, "these words do not belong together; check each one"),
        }
    }
}

fn bits(bytes: &[u8]) -> impl Iterator<Item = bool> + '_ {
    bytes
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| b >> i & 1 == 1))
}

/// BIP-39 words of `entropy`, which is 16 to 48 bytes in steps of 4.
fn encode(entropy: &[u8], exchange: bool) -> Vec<&'static str> {
    let check = entropy.len() / 4;
    let digest = Sha256::digest(entropy);
    let all: Vec<bool> = bits(entropy)
        .chain(bits(&digest).take(check).map(|b| b ^ exchange))
        .collect();
    all.chunks(11)
        .map(|c| list()[c.iter().fold(0, |n, &b| n << 1 | usize::from(b))])
        .collect()
}

/// The entropy of BIP-39 words, given as list positions, and whether they are the words of
/// an exchange wallet.
fn decode(positions: &[usize]) -> Option<(Vec<u8>, bool)> {
    let all: Vec<bool> = positions
        .iter()
        .flat_map(|i| (0..11).rev().map(move |b| i >> b & 1 == 1))
        .collect();
    let check = all.len() / 33;
    let (body, given) = all.split_at(all.len() - check);
    let entropy: Vec<u8> = body
        .chunks(8)
        .map(|c| c.iter().fold(0, |n, &b| n << 1 | u8::from(b)))
        .collect();
    let digest = Sha256::digest(&entropy);
    let exchange = [false, true].into_iter().find(|flip| {
        bits(&digest)
            .take(check)
            .map(|b| b ^ flip)
            .eq(given.iter().copied())
    })?;
    Some((entropy, exchange))
}

pub fn to_words(entropy: &Entropy, exchange: bool) -> Vec<&'static str> {
    encode(entropy, exchange)
}

/// Reads the words back. Case, spacing, commas and position numbers are ignored, and each
/// word may be cut to its first four letters, which no two words share. The second answer
/// is whether they are the words of an exchange wallet.
pub fn from_words(text: &str) -> Result<(Entropy, bool), Error> {
    let words: Vec<String> = text
        .split(|c: char| c.is_whitespace() || c == ',' || c == '.')
        .filter(|w| !w.is_empty() && !w.chars().all(|c| c.is_ascii_digit()))
        .map(str::to_lowercase)
        .collect();
    if words.len() != COUNT {
        return Err(Error::Count(words.len()));
    }
    let mut positions = Vec::with_capacity(COUNT);
    for (n, w) in words.iter().enumerate() {
        let found = list()
            .iter()
            .position(|l| *l == w || (w.len() >= 4 && l.starts_with(w.as_str())));
        positions.push(found.ok_or_else(|| Error::Unknown(n + 1, w.clone()))?);
    }
    let (entropy, exchange) = decode(&positions).ok_or(Error::Check)?;
    let entropy = Entropy::try_from(entropy).map_err(|_| Error::Check)?;
    Ok((entropy, exchange))
}

fn seed_of(words: &str, passphrase: &str) -> [u8; 64] {
    let mut out = [0; 64];
    pbkdf2::pbkdf2_hmac::<Sha512>(
        words.as_bytes(),
        format!("mnemonic{passphrase}").as_bytes(),
        2048,
        &mut out,
    );
    out
}

/// The BIP-39 seed of these words, with an optional passphrase. An accented letter can be
/// typed as one character or as a letter and its accent, so the passphrase is first brought
/// to one form. That is NFC, what nearly every keyboard gives; BIP-39 itself uses NFKD.
pub fn seed(entropy: &Entropy, exchange: bool, passphrase: &str) -> [u8; 64] {
    let passphrase = ComposingNormalizerBorrowed::new_nfc().normalize(passphrase);
    seed_of(&to_words(entropy, exchange).join(" "), &passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn positions(words: &str) -> Vec<usize> {
        let l = list();
        words
            .split(' ')
            .map(|w| l.iter().position(|x| *x == w).unwrap())
            .collect()
    }

    #[test]
    fn the_list_is_bip39_english() {
        assert_eq!(list().len(), 2048);
        assert_eq!((list()[0], list()[2047]), ("abandon", "zoo"));
        let fours: std::collections::HashSet<_> =
            list().iter().map(|w| &w[..4.min(w.len())]).collect();
        assert_eq!(fours.len(), 2048);
    }
    /// From the BIP-39 reference test vectors (passphrase "TREZOR"), at 12 and 24 words.
    #[test]
    fn bip39_test_vectors() {
        let twelve = format!("{} about", ["abandon"; 11].join(" "));
        assert_eq!(encode(&[0; 16], false).join(" "), twelve);
        assert_eq!(
            hex(&seed_of(&twelve, "TREZOR")),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
        let zero = format!("{} art", ["abandon"; 23].join(" "));
        assert_eq!(encode(&[0; 32], false).join(" "), zero);
        assert_eq!(
            hex(&seed_of(&zero, "TREZOR")),
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
        );
        let legal = "legal winner thank year wave sausage worth useful legal winner thank year wave \
                     sausage worth useful legal winner thank year wave sausage worth title";
        assert_eq!(encode(&[0x7f; 32], false).join(" "), legal);
        assert_eq!(decode(&positions(legal)), Some((vec![0x7f; 32], false)));
    }
    #[test]
    fn words_give_back_their_entropy() {
        for k in 0..64u8 {
            let e: Entropy = std::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ k);
            let exchange = k % 2 == 1;
            let words = to_words(&e, exchange);
            assert_eq!(words.len(), COUNT);
            assert_eq!(from_words(&words.join(" ")), Ok((e, exchange)));
            // The other kind of the same bits has other words and another seed.
            assert_ne!(to_words(&e, !exchange), words);
            assert_ne!(seed(&e, exchange, ""), seed(&e, !exchange, ""));
            let typed: Vec<String> = words
                .iter()
                .enumerate()
                .map(|(i, w)| format!("{}. {}", i + 1, w[..4.min(w.len())].to_uppercase()))
                .collect();
            assert_eq!(from_words(&typed.join("\n")), Ok((e, exchange)));
        }
    }
    #[test]
    fn a_passphrase_is_the_same_however_its_accents_are_typed() {
        let seed = |p: &str| seed(&[7; 48], false, p);
        assert_eq!(seed("caf\u{e9} 1"), seed("cafe\u{301} 1"));
        assert_ne!(seed("caf\u{e9} 1"), seed("cafe 1"));
        // Typed as one character it is used as it stands, as before this rule.
        let words = to_words(&[7; 48], false).join(" ");
        assert_eq!(
            seed("caf\u{e9} \u{fb01}"),
            seed_of(&words, "caf\u{e9} \u{fb01}")
        );
    }
    #[test]
    fn mistakes_are_caught() {
        let words = to_words(&[9; 48], false);
        assert_eq!(from_words(&words[1..].join(" ")), Err(Error::Count(35)));
        let mut typo = words.clone();
        typo[4] = "frithx";
        assert_eq!(
            from_words(&typo.join(" ")),
            Err(Error::Unknown(5, "frithx".into()))
        );
        // A wrong word fails the 12-bit check, bar 1 in 2048 by chance.
        let mut caught = 0;
        for i in 0..COUNT {
            let mut x = words.clone();
            x[i] = if x[i] == "zoo" { "abandon" } else { "zoo" };
            caught += usize::from(from_words(&x.join(" ")) == Err(Error::Check));
        }
        assert!(caught >= COUNT - 1);
    }
}
