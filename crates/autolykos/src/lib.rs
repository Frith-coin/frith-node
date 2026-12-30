//! Autolykos v2 proof of work, as specified by Ergo (ErgoPow paper, version 2), with a
//! fixed table of N = 2^26 elements and Frith's own constant M (see [`M_XOR`]), so
//! tables and software built for Ergo do not apply. Not independently
//! audited.
//!
//! Mining keeps a table of N elements, each a BLAKE2b-256 hash over an 8 KiB constant,
//! rebuilt for every height: about 2 GiB, which suits graphics cards. Checking a block
//! needs only 33 of those elements, so it takes no table.
#![forbid(unsafe_code)]
use blake2::{Blake2b, Digest, digest::consts::U32};

/// Elements summed per attempt.
pub const K: usize = 32;
/// Table size.
pub const N: u32 = 1 << 26;
/// Bytes kept from each element hash.
pub const ELEMENT: usize = 31;

fn h256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
/// XORed into every number of M: the first 8 bytes of BLAKE2b-256 of
/// "Frith Autolykos M", as a big-endian integer. Ergo's M uses none.
pub const M_XOR: u64 = 0x54d7371f34690c1d;
/// The 8 KiB constant M: the numbers 0..1024, each XORed with `xor`, as 8-byte
/// big-endian integers.
fn make_m(xor: u64) -> [u8; 8192] {
    let mut m = [0; 8192];
    for (i, c) in m.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        c.copy_from_slice(&(i as u64 ^ xor).to_be_bytes());
    }
    m
}
fn big_m() -> &'static [u8; 8192] {
    static M: std::sync::OnceLock<[u8; 8192]> = std::sync::OnceLock::new();
    M.get_or_init(|| make_m(M_XOR))
}
fn element_with(m: &[u8; 8192], index: u32, height: u32) -> [u8; ELEMENT] {
    let f = h256(&[&index.to_be_bytes(), &height.to_be_bytes(), m]);
    f[1..].try_into().expect("31 bytes")
}
/// Table element `index` for `height`.
pub fn element(index: u32, height: u32) -> [u8; ELEMENT] {
    element_with(big_m(), index, height)
}
/// Where an attempt starts: element `start(msg, nonce)` is mixed into the index seed.
pub fn start(msg: &[u8; 32], nonce: &[u8; 8]) -> u32 {
    let h = h256(&[msg, nonce]);
    let pre = u64::from_be_bytes(h[24..].try_into().expect("8 bytes"));
    (pre % u64::from(N)) as u32
}
/// The K table indexes an attempt sums, from its starting element `e`.
pub fn indexes(e: &[u8; ELEMENT], msg: &[u8; 32], nonce: &[u8; 8]) -> [u32; K] {
    let seed = h256(&[e, msg, nonce]);
    let mut ext = [0; 35];
    ext[..32].copy_from_slice(&seed);
    ext[32..].copy_from_slice(&seed[..3]);
    std::array::from_fn(|k| u32::from_be_bytes(ext[k..k + 4].try_into().expect("4")) % N)
}
/// The hit from K elements: BLAKE2b-256 of their sum as a 32-byte big-endian number.
pub fn finish(elements: impl Iterator<Item = [u8; ELEMENT]>) -> [u8; 32] {
    // Little-endian 64-bit limbs; 32 sums of 248-bit numbers stay below 2^253.
    let mut sum = [0u64; 4];
    for e in elements {
        let mut padded = [0; 32];
        padded[1..].copy_from_slice(&e);
        let mut carry = 0u128;
        for (limb, word) in sum.iter_mut().zip(padded.rchunks_exact(8)) {
            let v = u128::from(*limb)
                + u128::from(u64::from_be_bytes(word.try_into().expect("8")))
                + carry;
            *limb = v as u64;
            carry = v >> 64;
        }
    }
    let mut bytes = [0; 32];
    for (chunk, limb) in bytes.rchunks_exact_mut(8).zip(sum) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    h256(&[&bytes])
}
/// The hit for `msg` (BLAKE2b-256 of the block without its nonce), `nonce` and `height`,
/// computed without a table. Lower is better; it must be at most the target.
pub fn hit(msg: &[u8; 32], nonce: &[u8; 8], height: u32) -> [u8; 32] {
    let e = element(start(msg, nonce), height);
    finish(
        indexes(&e, msg, nonce)
            .into_iter()
            .map(|i| element(i, height)),
    )
}

/// A full table for one height, for mining.
pub struct Table {
    pub height: u32,
    data: Vec<[u8; ELEMENT]>,
}
impl Table {
    /// Builds all N elements on `threads` threads. Takes many seconds on a processor.
    pub fn new(height: u32, threads: usize) -> Self {
        let mut data = vec![[0; ELEMENT]; N as usize];
        let per = data.len().div_ceil(threads.max(1));
        std::thread::scope(|s| {
            for (t, chunk) in data.chunks_mut(per).enumerate() {
                s.spawn(move || {
                    for (j, out) in chunk.iter_mut().enumerate() {
                        *out = element((t * per + j) as u32, height);
                    }
                });
            }
        });
        Self { height, data }
    }
    pub fn hit(&self, msg: &[u8; 32], nonce: &[u8; 8]) -> [u8; 32] {
        let e = &self.data[start(msg, nonce) as usize];
        finish(
            indexes(e, msg, nonce)
                .into_iter()
                .map(|i| self.data[i as usize]),
        )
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

    /// Ergo's vector for height 614,400, where its table had 70,464,240 elements
    /// (AutolykosPowSchemeSpec, also in sigma-rust). Checked with that table size and
    /// Ergo's M, so everything but Frith's constant is tested against Ergo.
    #[test]
    fn matches_the_ergo_vector() {
        let ergo = make_m(0);
        let element = |i, h| element_with(&ergo, i, h);
        let msg: [u8; 32] =
            unhex("548c3e602a8f36f8f2738f5f643b02425038044d98543a51cabaa9785e7e864f")
                .try_into()
                .unwrap();
        let nonce: [u8; 8] = unhex("0000000000003105").try_into().unwrap();
        let (height, n) = (614_400u32, 70_464_240u64);
        let h = h256(&[&msg, &nonce]);
        let i = (u64::from_be_bytes(h[24..].try_into().unwrap()) % n) as u32;
        let e = element(i, height);
        let seed = h256(&[&e, &msg, &nonce]);
        let mut ext = seed.to_vec();
        ext.extend_from_slice(&seed[..3]);
        let idx = (0..K)
            .map(|k| (u64::from(u32::from_be_bytes(ext[k..k + 4].try_into().unwrap())) % n) as u32);
        let hit = finish(idx.map(|i| element(i, height)));
        assert_eq!(
            hit.to_vec(),
            unhex("0002fcb113fe65e5754959872dfdbffea0489bf830beb4961ddc0e9e66a1412a")
        );
    }

    #[test]
    fn frith_constant_is_derived_from_its_string() {
        let h = h256(&[b"Frith Autolykos M"]);
        assert_eq!(M_XOR, u64::from_be_bytes(h[..8].try_into().unwrap()));
        assert_ne!(element(5, 9), element_with(&make_m(0), 5, 9));
    }

    #[test]
    fn table_and_direct_hits_agree() {
        // A small check: the table path reads the same elements as the direct path.
        let msg = [7; 32];
        let nonce = 42u64.to_be_bytes();
        let e = element(start(&msg, &nonce), 5);
        let idx = indexes(&e, &msg, &nonce);
        assert!(idx.iter().all(|&i| i < N));
        assert_eq!(
            hit(&msg, &nonce, 5),
            finish(idx.into_iter().map(|i| element(i, 5)))
        );
    }
}

#[cfg(test)]
mod timing {
    use super::*;
    #[test]
    #[ignore = "timing only; builds the 2 GiB table"]
    fn verification_and_table() {
        let t = std::time::Instant::now();
        for n in 0..200u64 {
            std::hint::black_box(hit(&[1; 32], &n.to_be_bytes(), 9));
        }
        eprintln!(
            "check without table: {:.3} ms",
            t.elapsed().as_secs_f64() / 200.0 * 1e3
        );
        let threads = std::thread::available_parallelism().unwrap().get();
        let t = std::time::Instant::now();
        let table = Table::new(9, threads);
        eprintln!(
            "table on {threads} threads: {:.1} s",
            t.elapsed().as_secs_f64()
        );
        assert_eq!(
            table.hit(&[1; 32], &5u64.to_be_bytes()),
            hit(&[1; 32], &5u64.to_be_bytes(), 9)
        );
        let t = std::time::Instant::now();
        for n in 0..1_000_000u64 {
            std::hint::black_box(table.hit(&[1; 32], &n.to_be_bytes()));
        }
        eprintln!(
            "one thread with table: {:.0} hashes/s",
            1e6 / t.elapsed().as_secs_f64()
        );
    }
}
