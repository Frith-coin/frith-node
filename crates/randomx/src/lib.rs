//! RandomX proof of work (version 1), written in Rust: the standard parameters, checked
//! against the reference test vectors, and Frith's variant, which differs only in its
//! key salt and AES constants. Not independently audited.
//!
//! The program generators, virtual machine rules and constants are ported from the
//! RandomX reference implementation, Copyright (c) 2018-2019 tevador and
//! Copyright (c) 2014-2019 The Monero Project, under the BSD-3-Clause license in
//! `LICENSE-RandomX`. The x86-64 code generator in `jit.rs` is separate work.
#![deny(unsafe_code)]
mod aes;
mod fpu;
#[cfg(target_arch = "x86_64")]
mod jit;
mod pages;
mod superscalar;
mod vm;

use blake2::{
    Blake2bVar,
    digest::{Update, VariableOutput},
};
use std::sync::Arc;
pub use vm::Vm;

const ARGON_MEMORY: u32 = 262_144;
const ARGON_ITERATIONS: u32 = 3;
/// Which RandomX to compute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// RandomX as Monero uses it.
    Standard,
    /// Frith's: its own key salt and AES constants, so that software and hardware
    /// set up for standard RandomX cannot mine it unchanged.
    Frith,
}
impl Variant {
    fn salt(self) -> &'static [u8] {
        match self {
            Self::Standard => b"RandomX\x03",
            Self::Frith => b"Frith-RX\x01",
        }
    }
    fn keys(self) -> &'static aes::Keys {
        match self {
            Self::Standard => &aes::STANDARD,
            Self::Frith => aes::frith(),
        }
    }
}
const CACHE_ACCESSES: usize = 8;
const DATASET_BASE: u64 = 2_147_483_648;
const DATASET_EXTRA: u64 = 33_554_368;
/// Number of 64-byte items in the full dataset (a little over 2 GiB).
pub const DATASET_ITEMS: u64 = (DATASET_BASE + DATASET_EXTRA) / 64;
const CACHE_LINES: u64 = ARGON_MEMORY as u64 * 1024 / 64;

fn blake2b<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut h = Blake2bVar::new(N).expect("valid output length");
    h.update(input);
    let mut out = [0; N];
    h.finalize_variable(&mut out).expect("matching length");
    out
}

/// `2^x / divisor` scaled into 64 bits, as RandomX defines it.
fn reciprocal(divisor: u32) -> u64 {
    let p = 1u64 << 63;
    let (q, r) = (p / u64::from(divisor), p % u64::from(divisor));
    let shift = 64 - u64::from(divisor).leading_zeros();
    (q << shift).wrapping_add((r << shift) / u64::from(divisor))
}

/// The 256 MiB cache derived from a key, enough to verify hashes.
pub struct Cache {
    memory: Vec<argon2::Block>,
    programs: Vec<superscalar::Program>,
    variant: Variant,
    /// The programs as machine code, with each one's offset.
    #[cfg(target_arch = "x86_64")]
    jit: Option<(jit::Code, Vec<usize>)>,
}
impl Cache {
    /// Standard RandomX, using generated machine code where supported.
    pub fn new(key: &[u8]) -> Self {
        Self::of(Variant::Standard, key)
    }
    /// Frith's variant, using generated machine code where supported.
    pub fn frith(key: &[u8]) -> Self {
        Self::of(Variant::Frith, key)
    }
    pub fn of(variant: Variant, key: &[u8]) -> Self {
        #[allow(unused_mut)]
        let mut cache = Self::interpreted_of(variant, key);
        #[cfg(target_arch = "x86_64")]
        {
            let mut asm = jit::Asm::default();
            let mut offsets = vec![];
            for p in &cache.programs {
                offsets.push(asm.0.len());
                jit::superscalar(&mut asm, &p.ops());
            }
            cache.jit = jit::Code::new(asm.0.len().next_multiple_of(4096))
                .and_then(|mut code| code.write(&asm.0).then_some((code, offsets)));
        }
        cache
    }
    /// Always interprets: slower, and the reference for the generated code.
    pub fn interpreted(key: &[u8]) -> Self {
        Self::interpreted_of(Variant::Standard, key)
    }
    pub fn interpreted_of(variant: Variant, key: &[u8]) -> Self {
        let params = argon2::Params::new(ARGON_MEMORY, ARGON_ITERATIONS, 1, None)
            .expect("RandomX parameters are valid");
        let mut memory = vec![argon2::Block::default(); ARGON_MEMORY as usize];
        argon2::Argon2::new(argon2::Algorithm::Argon2d, argon2::Version::V0x13, params)
            .fill_memory(key, variant.salt(), &mut memory)
            .expect("RandomX inputs are valid");
        let mut generator = superscalar::Generator::new(key);
        let programs = (0..CACHE_ACCESSES)
            .map(|_| superscalar::Program::generate(&mut generator))
            .collect();
        Self {
            memory,
            programs,
            variant,
            #[cfg(target_arch = "x86_64")]
            jit: None,
        }
    }
    fn line(&self, index: u64) -> &[u64] {
        let word = (index & (CACHE_LINES - 1)) * 8;
        let at = (word & 127) as usize;
        &self.memory[(word >> 7) as usize].as_ref()[at..at + 8]
    }
    /// One 64-byte dataset item, computed from the cache.
    pub fn item(&self, number: u64) -> [u64; 8] {
        const MUL: u64 = 6364136223846793005;
        const ADD: [u64; 7] = [
            9298411001130361340,
            12065312585734608966,
            9306329213124626780,
            5281919268842080866,
            10536153434571861004,
            3398623926847679864,
            9549104520008361294,
        ];
        let mut r = [0; 8];
        r[0] = (number + 1).wrapping_mul(MUL);
        for i in 1..8 {
            r[i] = r[0] ^ ADD[i - 1];
        }
        let mut address = number;
        for (_i, program) in self.programs.iter().enumerate() {
            prefetch(self.line(address));
            #[cfg(target_arch = "x86_64")]
            if let Some((code, offsets)) = &self.jit {
                code.superscalar(offsets[_i], &mut r);
            } else {
                program.execute(&mut r);
            }
            #[cfg(not(target_arch = "x86_64"))]
            program.execute(&mut r);
            let line = self.line(address);
            for (x, m) in r.iter_mut().zip(line) {
                *x ^= m;
            }
            address = r[program.address];
        }
        r
    }
    #[cfg(test)]
    fn word(&self, index: usize) -> u64 {
        self.memory[index >> 7].as_ref()[index & 127]
    }
}

/// The full dataset, about 2 GiB, for fast hashing.
pub struct Dataset {
    items: pages::Pages,
    variant: Variant,
}
impl Dataset {
    /// Builds the dataset on `threads` threads.
    pub fn new(cache: &Cache, threads: usize) -> Self {
        let total = DATASET_ITEMS as usize;
        let mut items = pages::Pages::new(total * 8);
        let per = total.div_ceil(threads.max(1));
        std::thread::scope(|s| {
            for (i, chunk) in items.chunks_mut(per * 8).enumerate() {
                s.spawn(move || {
                    #[cfg(target_arch = "x86_64")]
                    jit::serialize();
                    for (j, out) in chunk.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                        out.copy_from_slice(&cache.item((i * per + j) as u64));
                    }
                });
            }
        });
        Self {
            items,
            variant: cache.variant,
        }
    }
    /// Start of the dataset, for generated code.
    #[cfg(target_arch = "x86_64")]
    fn base(&self) -> *const u8 {
        self.items.as_ptr().cast()
    }
    fn line(&self, number: u64) -> &[u64] {
        let at = number as usize * 8;
        &self.items[at..at + 8]
    }
}

/// What a virtual machine reads dataset items from.
#[derive(Clone)]
pub enum Memory {
    /// Computes items from the cache: slow, about 256 MiB.
    Light(Arc<Cache>),
    /// Reads the prepared dataset: fast, about 2 GiB.
    Full(Arc<Dataset>),
}
impl Memory {
    fn variant(&self) -> Variant {
        match self {
            Self::Light(c) => c.variant,
            Self::Full(d) => d.variant,
        }
    }
    fn prefetch(&self, number: u64) {
        if let Self::Full(d) = self {
            prefetch(d.line(number));
        }
    }
    fn read(&self, number: u64, r: &mut [u64]) {
        let mut xor = |line: &[u64]| {
            for (x, m) in r.iter_mut().zip(line) {
                *x ^= m;
            }
        };
        match self {
            Self::Light(c) => xor(&c.item(number)),
            Self::Full(d) => xor(d.line(number)),
        }
    }
}

/// Starts loading a cache line that is needed shortly.
fn prefetch(line: &[u64]) {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::{_MM_HINT_NTA, _mm_prefetch};
        #[allow(unsafe_code)]
        // SAFETY: a prefetch hint never faults; SSE is part of x86-64.
        unsafe {
            _mm_prefetch::<_MM_HINT_NTA>(line.as_ptr().cast())
        };
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = line;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reciprocals_match_the_reference() {
        let cases = [
            (3, 12297829382473034410),
            (13, 11351842506898185609),
            (33, 17887751829051686415),
            (65537, 18446462603027742720),
            (15000001, 10316166306300415204),
            (3845182035, 10302264209224146340),
            (0xffffffff, 9223372039002259456),
        ];
        for (d, r) in cases {
            assert_eq!(reciprocal(d), r);
        }
    }

    #[test]
    fn cache_and_dataset_items_match_the_reference() {
        let cache = Cache::new(b"test key 000");
        assert_eq!(cache.word(0), 0x191e0e1d23c02186);
        assert_eq!(cache.word(1568413), 0xf1b62fe6210bf8b1);
        assert_eq!(cache.word(33554431), 0x1f47f056d05cd99b);
        assert_eq!(cache.item(0)[0], 0x680588a85ae222db);
        assert_eq!(cache.item(10000000)[0], 0x7943a1f6186ffb72);
        assert_eq!(cache.item(20000000)[0], 0x9035244d718095e1);
        assert_eq!(cache.item(30000000)[0], 0x145a5091f7853099);
        let slow = Cache::interpreted(b"test key 000");
        assert_eq!(slow.item(10000000), cache.item(10000000));
    }
}
