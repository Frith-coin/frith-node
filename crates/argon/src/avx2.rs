//! The memory fill of RFC 9106 for one pass and one lane. Each new block is computed in
//! registers from the one before, so no block is copied.
#![allow(unsafe_code)]
use crate::{Block, WORDS};
use std::arch::x86_64::*;

type State = [__m256i; 32];
/// In the first half, blocks to read are known in advance and loaded this far ahead.
const AHEAD: usize = 2;

/// Fills the blocks after the first two. Panics without AVX2.
pub fn fill(memory: &mut [Block]) {
    assert!(
        is_x86_feature_detected!("avx2") && memory.len() >= 8 && memory.len().is_multiple_of(4)
    );
    // SAFETY: the processor has AVX2.
    unsafe { fill_avx2(memory) }
}
#[target_feature(enable = "avx2")]
fn load(block: &[u64; WORDS]) -> State {
    let mut s = [_mm256_setzero_si256(); 32];
    for (v, w) in s.iter_mut().zip(block.as_chunks::<4>().0) {
        // SAFETY: `w` is 32 readable bytes; the load needs no alignment.
        *v = unsafe { _mm256_loadu_si256(w.as_ptr().cast()) };
    }
    s
}
#[inline]
#[target_feature(enable = "avx2")]
fn mix(x: __m256i, y: __m256i) -> __m256i {
    let z = _mm256_mul_epu32(x, y);
    _mm256_add_epi64(_mm256_add_epi64(x, y), _mm256_add_epi64(z, z))
}
/// BlaMka's G on four columns at once.
#[inline]
#[target_feature(enable = "avx2")]
fn g(a: &mut __m256i, b: &mut __m256i, c: &mut __m256i, d: &mut __m256i) {
    let by24 = _mm256_setr_epi8(
        3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13,
        14, 15, 8, 9, 10,
    );
    let by16 = _mm256_setr_epi8(
        2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12,
        13, 14, 15, 8, 9,
    );
    *a = mix(*a, *b);
    *d = _mm256_shuffle_epi32::<0xb1>(_mm256_xor_si256(*d, *a));
    *c = mix(*c, *d);
    *b = _mm256_shuffle_epi8(_mm256_xor_si256(*b, *c), by24);
    *a = mix(*a, *b);
    *d = _mm256_shuffle_epi8(_mm256_xor_si256(*d, *a), by16);
    *c = mix(*c, *d);
    let t = _mm256_xor_si256(*b, *c);
    *b = _mm256_or_si256(_mm256_srli_epi64::<63>(t), _mm256_add_epi64(t, t));
}
/// Sets `out` to the compression of `s`, the previous block, with `other`, and `s` to it.
#[target_feature(enable = "avx2")]
fn compress(s: &mut State, other: &[u64; WORDS], out: &mut [u64; WORDS]) {
    for (v, o) in s.iter_mut().zip(load(other)) {
        *v = _mm256_xor_si256(*v, o);
    }
    let before = *s;
    for row in s.as_chunks_mut::<4>().0 {
        let [a, b, c, d] = row;
        g(a, b, c, d);
        *b = _mm256_permute4x64_epi64::<0x39>(*b);
        *c = _mm256_permute4x64_epi64::<0x4e>(*c);
        *d = _mm256_permute4x64_epi64::<0x93>(*d);
        g(a, b, c, d);
        *b = _mm256_permute4x64_epi64::<0x93>(*b);
        *c = _mm256_permute4x64_epi64::<0x4e>(*c);
        *d = _mm256_permute4x64_epi64::<0x39>(*d);
    }
    // Each register now holds parts of two columns, so two are done together.
    for i in 0..4 {
        let [
            mut a0,
            mut a1,
            mut b0,
            mut b1,
            mut c0,
            mut c1,
            mut d0,
            mut d1,
        ] = std::array::from_fn(|k| s[4 * k + i]);
        g(&mut a0, &mut b0, &mut c0, &mut d0);
        g(&mut a1, &mut b1, &mut c1, &mut d1);
        (b0, b1) = (
            _mm256_alignr_epi8::<8>(b1, b0),
            _mm256_alignr_epi8::<8>(b0, b1),
        );
        (d0, d1) = (
            _mm256_alignr_epi8::<8>(d0, d1),
            _mm256_alignr_epi8::<8>(d1, d0),
        );
        g(&mut a0, &mut b0, &mut c1, &mut d0);
        g(&mut a1, &mut b1, &mut c0, &mut d1);
        (b0, b1) = (
            _mm256_alignr_epi8::<8>(b0, b1),
            _mm256_alignr_epi8::<8>(b1, b0),
        );
        (d0, d1) = (
            _mm256_alignr_epi8::<8>(d1, d0),
            _mm256_alignr_epi8::<8>(d0, d1),
        );
        for (k, v) in [a0, a1, b0, b1, c0, c1, d0, d1].into_iter().enumerate() {
            s[4 * k + i] = v;
        }
    }
    for ((v, b), w) in s.iter_mut().zip(before).zip(out.as_chunks_mut::<4>().0) {
        *v = _mm256_xor_si256(*v, b);
        // SAFETY: `w` is 32 writable bytes; the store needs no alignment.
        unsafe { _mm256_storeu_si256(w.as_mut_ptr().cast(), *v) };
    }
}
fn words(block: &Block) -> &[u64; WORDS] {
    block.as_ref().try_into().expect("block size")
}
/// The block that block `at` reads besides the one before it.
fn other(random: u64, at: usize) -> usize {
    let area = at as u64 - 1;
    let x = random & 0xffff_ffff;
    (area - 1 - ((area * ((x * x) >> 32)) >> 32)) as usize
}
#[target_feature(enable = "avx2")]
fn fill_avx2(memory: &mut [Block]) {
    let total = memory.len();
    let segment = total / 4;
    let mut s = load(words(&memory[1]));
    let (mut addresses, mut input) = ([0; WORDS], [0; WORDS]);
    for at in 2..total {
        let (slice, k) = (at / segment, at % segment);
        let random = if slice < 2 {
            let opening = k == 0 || at == 2;
            if opening {
                // Pass, lane, slice, blocks, passes, type, counter.
                input[..7].copy_from_slice(&[0, 0, slice as u64, total as u64, 1, 2, 0]);
            }
            if opening || k % WORDS == 0 {
                input[6] += 1;
                let mut once = [0; WORDS];
                compress(&mut load(&[0; WORDS]), &input, &mut once);
                compress(&mut load(&[0; WORDS]), &once, &mut addresses);
            }
            if k % WORDS + AHEAD < WORDS && k + AHEAD < segment {
                let soon = other(addresses[k % WORDS + AHEAD], at + AHEAD);
                for line in words(&memory[soon]).as_chunks::<8>().0 {
                    _mm_prefetch::<_MM_HINT_T0>(line.as_ptr().cast());
                }
            }
            addresses[k % WORDS]
        } else {
            memory[at - 1].as_ref()[0]
        };
        let (done, rest) = memory.split_at_mut(at);
        let out = rest[0].as_mut().try_into().expect("block size");
        compress(&mut s, words(&done[other(random, at)]), out);
    }
}
