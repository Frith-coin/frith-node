//! The AES-based generators and hash of RandomX. Each uses single AES rounds on four
//! independent 128-bit columns.
//!
//! Ported from the RandomX reference implementation; see `LICENSE-RandomX`.
use aes::{
    Block,
    hazmat::{cipher_round, equiv_inv_cipher_round},
};

type Lane = [u8; 16];

/// A constant written as `_mm_set_epi32(a, b, c, d)` in the reference.
const fn lane(w: [u32; 4]) -> Lane {
    let mut out = [0; 16];
    let mut i = 0;
    while i < 4 {
        let b = w[3 - i].to_le_bytes();
        let mut j = 0;
        while j < 4 {
            out[4 * i + j] = b[j];
            j += 1;
        }
        i += 1;
    }
    out
}
fn enc(s: &mut Lane, key: &Lane) {
    let mut b = Block::from(*s);
    cipher_round(&mut b, &Block::from(*key));
    *s = b.into();
}
fn dec(s: &mut Lane, key: &Lane) {
    let mut b = Block::from(*s);
    equiv_inv_cipher_round(&mut b, &Block::from(*key));
    *s = b.into();
}
fn split(state: &[u8; 64]) -> [Lane; 4] {
    std::array::from_fn(|i| state[16 * i..16 * i + 16].try_into().expect("16 bytes"))
}
fn join(lanes: &[Lane; 4]) -> [u8; 64] {
    let mut out = [0; 64];
    for (i, l) in lanes.iter().enumerate() {
        out[16 * i..16 * i + 16].copy_from_slice(l);
    }
    out
}
fn put(words: &mut [u64], lanes: &[Lane; 4]) {
    for (pair, l) in words.as_chunks_mut::<2>().0.iter_mut().zip(lanes) {
        pair[0] = u64::from_le_bytes(l[..8].try_into().expect("8 bytes"));
        pair[1] = u64::from_le_bytes(l[8..].try_into().expect("8 bytes"));
    }
}
fn get(words: &[u64]) -> [Lane; 4] {
    std::array::from_fn(|i| {
        let mut l = [0; 16];
        l[..8].copy_from_slice(&words[2 * i].to_le_bytes());
        l[8..].copy_from_slice(&words[2 * i + 1].to_le_bytes());
        l
    })
}

/// The constants of the generators and the hash. RandomX's own come from the reference;
/// Frith's are BLAKE2b-512 hashes of public strings, so none is chosen by hand.
pub struct Keys {
    gen1: [Lane; 4],
    gen4: [Lane; 8],
    state: [Lane; 4],
    hash: [Lane; 2],
}
pub const STANDARD: Keys = Keys {
    gen1: GEN1,
    gen4: GEN4,
    state: HASH_STATE,
    hash: HASH_KEYS,
};
/// Frith's constants.
pub fn frith() -> &'static Keys {
    static KEYS: std::sync::OnceLock<Keys> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let lanes = |tag: &str| -> Vec<Lane> {
            let a: [u8; 64] = crate::blake2b(format!("{tag} 0").as_bytes());
            let b: [u8; 64] = crate::blake2b(format!("{tag} 1").as_bytes());
            let all = [a, b].concat();
            all.as_chunks::<16>().0.to_vec()
        };
        let take = |tag: &str, n: usize| lanes(tag)[..n].to_vec();
        Keys {
            gen1: take("Frith RandomX AesGenerator1R keys", 4)
                .try_into()
                .expect("4"),
            gen4: take("Frith RandomX AesGenerator4R keys", 8)
                .try_into()
                .expect("8"),
            state: take("Frith RandomX AesHash1R state", 4)
                .try_into()
                .expect("4"),
            hash: take("Frith RandomX AesHash1R xkeys", 2)
                .try_into()
                .expect("2"),
        }
    })
}

const GEN1: [Lane; 4] = [
    lane([0xb4f44917, 0xdbb5552b, 0x62716609, 0x6daca553]),
    lane([0x0da1dc4e, 0x1725d378, 0x846a710d, 0x6d7caf07]),
    lane([0x3e20e345, 0xf4c0794f, 0x9f947ec6, 0x3f1262f1]),
    lane([0x49169154, 0x16314c88, 0xb1ba317c, 0x6aef8135]),
];
const GEN4: [Lane; 8] = [
    lane([0x99e5d23f, 0x2f546d2b, 0xd1833ddb, 0x6421aadd]),
    lane([0xa5dfcde5, 0x06f79d53, 0xb6913f55, 0xb20e3450]),
    lane([0x171c02bf, 0x0aa4679f, 0x515e7baf, 0x5c3ed904]),
    lane([0xd8ded291, 0xcd673785, 0xe78f5d08, 0x85623763]),
    lane([0x229effb4, 0x3d518b6d, 0xe3d6a7a6, 0xb5826f73]),
    lane([0xb272b7d2, 0xe9024d4e, 0x9c10b3d9, 0xc7566bf3]),
    lane([0xf63befa7, 0x2ba9660a, 0xf765a38b, 0xf273c9e7]),
    lane([0xc0b0762d, 0x0c06d1fd, 0x915839de, 0x7a7cd609]),
];
const HASH_STATE: [Lane; 4] = [
    lane([0xd7983aad, 0xcc82db47, 0x9fa856de, 0x92b52c0d]),
    lane([0xace78057, 0xf59e125a, 0x15c7b798, 0x338d996e]),
    lane([0xe8a07ce4, 0x5079506b, 0xae62c7d0, 0x6a770017]),
    lane([0x7e994948, 0x79a10005, 0x07ad828d, 0x630a240c]),
];
const HASH_KEYS: [Lane; 2] = [
    lane([0x06890201, 0x90dc56bf, 0x8b24949f, 0xf6fa8389]),
    lane([0xed18f99b, 0xee1043c6, 0x51f4e03c, 0x61b263d1]),
];

/// AesGenerator1R: fills `out` and leaves the final state in `state`.
pub fn fill1(k: &Keys, state: &mut [u8; 64], out: &mut [u64]) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        #[allow(unsafe_code)]
        // SAFETY: the processor supports AES-NI.
        return unsafe { ni::fill1(k, state, out) };
    }
    fill1_soft(k, state, out)
}
fn fill1_soft(k: &Keys, state: &mut [u8; 64], out: &mut [u64]) {
    let mut s = split(state);
    for chunk in out.as_chunks_mut::<8>().0 {
        dec(&mut s[0], &k.gen1[0]);
        enc(&mut s[1], &k.gen1[1]);
        dec(&mut s[2], &k.gen1[2]);
        enc(&mut s[3], &k.gen1[3]);
        put(chunk, &s);
    }
    *state = join(&s);
}

/// AesGenerator4R: fills `out`, whose length is a multiple of 64.
pub fn fill4(keys: &Keys, state: &[u8; 64], out: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        #[allow(unsafe_code)]
        // SAFETY: the processor supports AES-NI.
        return unsafe { ni::fill4(keys, state, out) };
    }
    fill4_soft(keys, state, out)
}
fn fill4_soft(keys: &Keys, state: &[u8; 64], out: &mut [u8]) {
    let mut s = split(state);
    for chunk in out.as_chunks_mut::<64>().0 {
        for k in 0..4 {
            dec(&mut s[0], &keys.gen4[k]);
            enc(&mut s[1], &keys.gen4[k]);
            dec(&mut s[2], &keys.gen4[k + 4]);
            enc(&mut s[3], &keys.gen4[k + 4]);
        }
        chunk.copy_from_slice(&join(&s));
    }
}

/// AesHash1R of the scratchpad.
pub fn hash1(k: &Keys, input: &[u64]) -> [u8; 64] {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        #[allow(unsafe_code)]
        // SAFETY: the processor supports AES-NI.
        return unsafe { ni::hash1(k, input) };
    }
    hash1_soft(k, input)
}
fn hash1_soft(keys: &Keys, input: &[u64]) -> [u8; 64] {
    let mut s = keys.state;
    for chunk in input.as_chunks::<8>().0 {
        let x = get(chunk);
        enc(&mut s[0], &x[0]);
        dec(&mut s[1], &x[1]);
        enc(&mut s[2], &x[2]);
        dec(&mut s[3], &x[3]);
    }
    for k in &keys.hash {
        enc(&mut s[0], k);
        dec(&mut s[1], k);
        enc(&mut s[2], k);
        dec(&mut s[3], k);
    }
    join(&s)
}

/// The same functions with the processor's AES instructions.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod ni {
    use super::{Keys, Lane};
    use std::arch::x86_64::{
        __m128i, _mm_aesdec_si128 as dec, _mm_aesenc_si128 as enc, _mm_loadu_si128,
        _mm_storeu_si128,
    };
    fn load(p: *const u8) -> __m128i {
        // SAFETY: callers pass 16 readable bytes; unaligned loads are allowed.
        unsafe { _mm_loadu_si128(p.cast()) }
    }
    fn store(p: *mut u8, x: __m128i) {
        // SAFETY: callers pass 16 writable bytes.
        unsafe { _mm_storeu_si128(p.cast(), x) }
    }
    fn keys<const N: usize>(k: &[Lane; N]) -> [__m128i; N] {
        std::array::from_fn(|i| load(k[i].as_ptr()))
    }
    fn state(s: &[u8; 64]) -> [__m128i; 4] {
        std::array::from_fn(|i| load(s[16 * i..].as_ptr()))
    }
    fn put(s: &mut [u8], x: &[__m128i; 4]) {
        assert!(s.len() >= 64);
        for (i, v) in x.iter().enumerate() {
            store(s[16 * i..].as_mut_ptr(), *v);
        }
    }
    #[target_feature(enable = "aes")]
    pub fn fill1(keys_in: &Keys, st: &mut [u8; 64], out: &mut [u64]) {
        let k = keys(&keys_in.gen1);
        let mut s = state(st);
        for chunk in out.as_chunks_mut::<8>().0 {
            s = [
                dec(s[0], k[0]),
                enc(s[1], k[1]),
                dec(s[2], k[2]),
                enc(s[3], k[3]),
            ];
            for (i, v) in s.iter().enumerate() {
                store(chunk[2 * i..].as_mut_ptr().cast(), *v);
            }
        }
        put(st, &s);
    }
    #[target_feature(enable = "aes")]
    pub fn fill4(keys_in: &Keys, st: &[u8; 64], out: &mut [u8]) {
        let k = keys(&keys_in.gen4);
        let mut s = state(st);
        for chunk in out.as_chunks_mut::<64>().0 {
            for j in 0..4 {
                s = [
                    dec(s[0], k[j]),
                    enc(s[1], k[j]),
                    dec(s[2], k[j + 4]),
                    enc(s[3], k[j + 4]),
                ];
            }
            put(chunk, &s);
        }
    }
    #[target_feature(enable = "aes")]
    pub fn hash1(keys_in: &Keys, input: &[u64]) -> [u8; 64] {
        let mut s = keys(&keys_in.state);
        for chunk in input.as_chunks::<8>().0 {
            let x: [__m128i; 4] = std::array::from_fn(|i| load(chunk[2 * i..].as_ptr().cast()));
            s = [
                enc(s[0], x[0]),
                dec(s[1], x[1]),
                enc(s[2], x[2]),
                dec(s[3], x[3]),
            ];
        }
        for k in keys(&keys_in.hash) {
            s = [enc(s[0], k), dec(s[1], k), enc(s[2], k), dec(s[3], k)];
        }
        let mut out = [0; 64];
        put(&mut out, &s);
        out
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn generator_1r_matches_the_reference() {
        let mut state = [0; 64];
        let seed = "6c19536eb2de31b6c0065f7f116e86f960d8af0c57210a6584c3237b9d064dc7";
        for (i, b) in state[..32].iter_mut().enumerate() {
            *b = u8::from_str_radix(&seed[2 * i..2 * i + 2], 16).unwrap();
        }
        let mut out = [0u64; 8];
        super::fill1(&super::STANDARD, &mut state, &mut out);
        let hex: String = state[..32].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "fa89397dd6ca422513aeadba3f124b5540324c4ad4b6db434394307a17c833ab"
        );
    }

    #[test]
    fn hardware_and_software_rounds_agree() {
        for k in [&super::STANDARD, super::frith()] {
            let mut a = [3u8; 64];
            let mut b = a;
            let (mut x, mut y) = (vec![0u64; 4096], vec![0u64; 4096]);
            super::fill1(k, &mut a, &mut x);
            super::fill1_soft(k, &mut b, &mut y);
            assert_eq!((a, &x), (b, &y));
            assert_eq!(super::hash1(k, &x), super::hash1_soft(k, &x));
            let (mut p, mut q) = ([0u8; 2176], [0u8; 2176]);
            super::fill4(k, &a, &mut p);
            super::fill4_soft(k, &a, &mut q);
            assert_eq!(p, q);
        }
    }
}

#[cfg(test)]
mod timing {
    #[test]
    #[ignore = "timing only"]
    fn scratchpad_fill_and_hash() {
        let mut sp = vec![0u64; 262144];
        let mut state = [7u8; 64];
        let t = std::time::Instant::now();
        for _ in 0..20 {
            super::fill1(&super::STANDARD, &mut state, &mut sp);
            std::hint::black_box(super::hash1(&super::STANDARD, &sp));
        }
        eprintln!(
            "fill + hash: {:.2} ms",
            t.elapsed().as_secs_f64() / 20.0 * 1e3
        );
    }
}
