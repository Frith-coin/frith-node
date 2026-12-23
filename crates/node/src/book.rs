//! Addresses this wallet has paid, kept encrypted beside the node so a payment preview can
//! tell a familiar recipient from a new one, and a new one made to look familiar. The last
//! exchange paid and the payments no block has taken yet are kept the same way.

use frith_core::{
    Hash,
    crypto::{Aead, Key, derive},
    wallet::Address,
};
use std::{collections::HashSet, path::Path};

const FILE: &str = "paid.bin";
const EXCHANGE: &str = "exchange.bin";
/// The folder of the payments on their way, a file each.
const SENDING: &str = "sending";
/// Characters compared at each end of an address: as many as the wallet app marks for
/// people to compare, so a forgery good enough to pass that look is reported.
const ENDS: usize = 4;

/// What a preview says about a recipient.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    /// Paid this many times before.
    Before(u32),
    /// Never paid, and like no address paid before.
    New,
    /// Never paid, but its visible start or end matches one paid before: the usual sign
    /// of address poisoning. Holds the familiar address's short form.
    Lookalike(String),
}

/// An address cut to the parts a person compares: its start and its checksum end.
pub fn short(address: &str) -> String {
    let (head, tail) = ends(address);
    format!("{head}…{tail}")
}
fn ends(address: &str) -> (&str, &str) {
    let split = address.len().min(18);
    let tail = address.len().saturating_sub(12);
    (&address[..split], &address[tail.max(split)..])
}

/// What is sealed in a file of `dir`; none when it is missing, damaged or another wallet's.
fn open(dir: &Path, file: &str, key: &Key) -> Option<Vec<u8>> {
    let bytes = std::fs::read(dir.join(file)).ok()?;
    let (salt, sealed) = bytes.split_at_checked(32)?;
    let aead = Aead::new(&derive(key, salt, "frith/paid-book"));
    // What each file is stays bound to it, so one is never read as the other.
    let name = file.strip_suffix(".bin")?;
    aead.open(&[0; 12], name.as_bytes(), sealed)
}
fn seal(dir: &Path, file: &str, key: &Key, data: &[u8]) -> std::io::Result<()> {
    // A fresh salt makes a fresh key for every write, so the fixed nonce never repeats.
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).expect("operating system randomness");
    let aead = Aead::new(&derive(key, &salt, "frith/paid-book"));
    let name = file.trim_end_matches(".bin");
    let mut out = salt.to_vec();
    out.extend(aead.seal(&[0; 12], name.as_bytes(), data));
    let tmp = dir.join(format!("{name}.tmp"));
    std::fs::write(&tmp, out)?;
    std::fs::rename(tmp, dir.join(file))
}
/// The deposit address of the exchange this wallet paid last.
pub fn exchange(dir: &Path, key: &Key) -> Option<Address> {
    String::from_utf8(open(dir, EXCHANGE, key)?)
        .ok()?
        .parse()
        .ok()
}
pub fn remember_exchange(dir: &Path, key: &Key, address: &str) -> std::io::Result<()> {
    seal(dir, EXCHANGE, key, address.as_bytes())
}
/// Keyed, so the names do not say which transactions on the chain are this wallet's.
fn sending_file(key: &Key, id: &Hash) -> String {
    let name: String = derive(key, &id.0, "frith/sending")[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    name + ".bin"
}
/// Keeps the record of the payment `id`, so that a restart does not lose it.
pub fn keep_sending(dir: &Path, key: &Key, id: &Hash, record: &[u8]) -> std::io::Result<()> {
    let dir = dir.join(SENDING);
    std::fs::create_dir_all(&dir)?;
    seal(&dir, &sending_file(key, id), key, record)
}
/// The records kept, in no order.
pub fn sending(dir: &Path, key: &Key) -> Vec<Vec<u8>> {
    let dir = dir.join(SENDING);
    let files = std::fs::read_dir(&dir).into_iter().flatten().flatten();
    let names = files.filter_map(|f| f.file_name().into_string().ok());
    names.filter_map(|n| open(&dir, &n, key)).collect()
}
/// Deletes this wallet's records of payments that are not in `ids`.
pub fn trim_sending(dir: &Path, key: &Key, ids: &[Hash]) {
    let keep: HashSet<String> = ids.iter().map(|id| sending_file(key, id)).collect();
    let dir = dir.join(SENDING);
    let files = std::fs::read_dir(&dir).into_iter().flatten().flatten();
    for name in files.filter_map(|f| f.file_name().into_string().ok()) {
        if !keep.contains(&name) && open(&dir, &name, key).is_some() {
            let _ = std::fs::remove_file(dir.join(name));
        }
    }
}

/// An address paid before.
struct Paid {
    head: String,
    tail: String,
    times: u32,
    /// Its short form; empty in records of earlier versions.
    short: String,
}
/// One record per line.
fn load(dir: &Path, key: &Key) -> Vec<Paid> {
    let text = open(dir, FILE, key).unwrap_or_default();
    String::from_utf8(text)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut w = l.split(' ');
            Some(Paid {
                head: w.next()?.into(),
                tail: w.next()?.into(),
                times: w.next()?.parse().ok()?,
                short: w.next().unwrap_or_default().into(),
            })
        })
        .collect()
}
fn store(dir: &Path, key: &Key, book: &[Paid]) -> std::io::Result<()> {
    let line = |p: &Paid| format!("{} {} {} {}\n", p.head, p.tail, p.times, p.short);
    let text: String = book.iter().map(line).collect();
    seal(dir, FILE, key, text.as_bytes())
}
fn short_form(address: &str) -> String {
    let a = address.parse::<Address>();
    a.map(|a| a.short().to_string()).unwrap_or_default()
}
/// Whether two addresses, each given by its start and end, look the same at either one.
fn alike(a: (&str, &str), b: (&str, &str)) -> bool {
    // The prefix is the same for every address of a kind, so compare what follows it.
    let start = |h: &str| {
        let body = h.split_once('1').map_or("", |(_, body)| body);
        body.get(..ENDS).map(str::to_string)
    };
    let end = |t: &str| {
        let from = t.len().checked_sub(ENDS)?;
        t.get(from..).map(str::to_string)
    };
    let same = |x: Option<String>, y: Option<String>| x.is_some() && x == y;
    same(start(a.0), start(b.0)) || same(end(a.1), end(b.1))
}

pub fn assess(dir: &Path, key: &Key, address: &str) -> Seen {
    let (head, tail) = ends(address);
    let short_one = short_form(address);
    let book = load(dir, key);
    if let Some(p) = book.iter().find(|p| p.head == head && p.tail == tail) {
        return Seen::Before(p.times);
    }
    for p in &book {
        if alike((&p.head, &p.tail), (head, tail)) {
            return Seen::Lookalike(format!("{}…{}", p.head, p.tail));
        }
        if alike((&p.short, &p.short), (&short_one, &short_one)) {
            return Seen::Lookalike(short(&p.short));
        }
    }
    Seen::New
}

pub fn remember(dir: &Path, key: &Key, address: &str) -> std::io::Result<()> {
    let (head, tail) = ends(address);
    let mut book = load(dir, key);
    match book.iter_mut().find(|p| p.head == head && p.tail == tail) {
        Some(p) => {
            p.times += 1;
            p.short = short_form(address);
        }
        None => book.push(Paid {
            head: head.into(),
            tail: tail.into(),
            times: 1,
            short: short_form(address),
        }),
    }
    store(dir, key, &book)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_exchange_paid_opens_only_with_the_wallets_key() {
        let dir = std::env::temp_dir().join(format!("frith-book-x-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = [7u8; 32];
        assert_eq!(exchange(&dir, &key), None);
        for number in [1, 2] {
            let to = Address {
                exchange: true,
                reference: Some([number; 8]),
                ..frith_core::wallet::Secrets::generate().address().unwrap()
            };
            remember_exchange(&dir, &key, &to.to_string()).unwrap();
            assert_eq!(exchange(&dir, &key), Some(to));
        }
        assert_eq!(exchange(&dir, &[8; 32]), None);
        assert!(
            !std::fs::read(dir.join(EXCHANGE))
                .unwrap()
                .starts_with(b"frith")
        );
        std::fs::copy(dir.join(EXCHANGE), dir.join(FILE)).unwrap();
        assert!(
            load(&dir, &key).is_empty(),
            "one file is never read as the other"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn payments_on_their_way_are_kept_until_a_block_has_them() {
        let dir = std::env::temp_dir().join(format!("frith-book-s-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = [7u8; 32];
        assert!(sending(&dir, &key).is_empty());
        let ids = [Hash([1; 48]), Hash([2; 48])];
        for (id, record) in ids.iter().zip([b"one", b"two"]) {
            keep_sending(&dir, &key, id, b"old").unwrap();
            keep_sending(&dir, &key, id, record).unwrap();
        }
        let mut all = sending(&dir, &key);
        all.sort();
        assert_eq!(all, [b"one", b"two"]);
        assert!(sending(&dir, &[8; 32]).is_empty(), "another wallet's key");
        for f in std::fs::read_dir(dir.join(SENDING)).unwrap() {
            let name = f.unwrap().file_name().into_string().unwrap();
            assert!(!name.contains("0101") && !name.contains("0202"), "{name}");
        }
        trim_sending(&dir, &[8; 32], &[]);
        assert_eq!(sending(&dir, &key).len(), 2);
        trim_sending(&dir, &key, &ids[1..]);
        assert_eq!(sending(&dir, &key), [b"two"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn familiar_new_and_lookalike_recipients_are_told_apart() {
        let dir = std::env::temp_dir().join(format!("frith-book-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = [7u8; 32];
        let a = format!(
            "frith1{}{}",
            "ab12cd34ef56",
            "0".repeat(60) + "9f8e7d6c5b4a"
        );
        let b = format!(
            "frith1{}{}",
            "77aa88bb99cc",
            "1".repeat(60) + "102938475610"
        );
        // Same visible start as `a`, different everywhere else.
        let start = format!(
            "frith1{}{}",
            "ab1299ffff77",
            "2".repeat(60) + "564738291011"
        );
        // Same visible end as `a`.
        let end = format!(
            "frith1{}{}",
            "0f0f0f0f0f0f",
            "3".repeat(60) + "aabbccdd5b4a"
        );
        assert_eq!(assess(&dir, &key, &a), Seen::New);
        remember(&dir, &key, &a).unwrap();
        remember(&dir, &key, &a).unwrap();
        assert_eq!(assess(&dir, &key, &a), Seen::Before(2));
        assert_eq!(assess(&dir, &key, &b), Seen::New);
        assert!(matches!(assess(&dir, &key, &start), Seen::Lookalike(_)));
        assert!(matches!(assess(&dir, &key, &end), Seen::Lookalike(_)));
        // A record of an earlier version, without the short form, still counts.
        let (head, tail) = ends(&b);
        let old = format!("{head} {tail} 4\n");
        seal(&dir, FILE, &key, old.as_bytes()).unwrap();
        assert_eq!(assess(&dir, &key, &b), Seen::Before(4));
        // Another wallet's key cannot read the record.
        assert_eq!(assess(&dir, &[8u8; 32], &b), Seen::New);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Real addresses: the same exchange with another customer's number, which is how a
    /// deposit is stolen, and forgeries of the short form.
    #[test]
    fn lookalikes_of_real_addresses_are_reported() {
        let dir = std::env::temp_dir().join(format!("frith-book-r-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = [7u8; 32];
        let new = || frith_core::wallet::Secrets::generate().address().unwrap();
        let at = |number: u64| Address {
            exchange: true,
            reference: Some(number.to_be_bytes()),
            ..new()
        };
        let mine = at(42);
        remember(&dir, &key, &mine.to_string()).unwrap();
        assert_eq!(assess(&dir, &key, &mine.to_string()), Seen::Before(1));
        let theirs = Address {
            reference: Some(43u64.to_be_bytes()),
            ..mine.clone()
        };
        let seen = assess(&dir, &key, &theirs.to_string());
        assert!(matches!(seen, Seen::Lookalike(_)), "{seen:?}");
        // Strangers are not: one in millions shares four characters by chance.
        for _ in 0..20 {
            assert_eq!(assess(&dir, &key, &at(42).to_string()), Seen::New);
        }
        let short = mine.short().to_string();
        let n = short.len();
        let body = short.find('1').unwrap() + 1;
        let start = format!("fr1{}{}", &short[body..body + 4], "x".repeat(50));
        let end = format!("fr1{}{}", "x".repeat(50), &short[n - 4..]);
        let neither = format!("fr1{}", "x".repeat(54));
        assert!(alike((&short, &short), (&start, &start)));
        assert!(alike((&short, &short), (&end, &end)));
        assert!(!alike((&short, &short), (&neither, &neither)));
        assert!(
            !alike(("", ""), ("", "")),
            "a missing short form matches nothing"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
