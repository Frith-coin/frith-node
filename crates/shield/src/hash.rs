//! Poseidon2 over Goldilocks with width 12: 384-bit digests and a 384-bit capacity,
//! so generic collision search costs about 2^128 even with a quantum computer.
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{Goldilocks, Poseidon2Goldilocks, default_goldilocks_poseidon2_12};
use p3_symmetric::Permutation;
use std::sync::OnceLock;

pub type F = Goldilocks;
pub const RATE: usize = 6;
pub const STATE: usize = 2 * RATE;
pub type Digest = [F; RATE];
pub const DIGEST_BYTES: usize = 8 * RATE;
pub const MODULUS: u64 = F::ORDER_U64;

/// Separate capacity tags keep every use of the sponge in its own domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Domain {
    Key = 0x4d4e_0001,
    Owner = 0x4d4e_0002,
    Note = 0x4d4e_0003,
    Bytes = 0x4d4e_0005,
    Sender = 0x4d4e_0006,
    Filler = 0x4d4e_0007,
}

pub fn permute(state: [F; STATE]) -> [F; STATE] {
    static P: OnceLock<Poseidon2Goldilocks<STATE>> = OnceLock::new();
    P.get_or_init(default_goldilocks_poseidon2_12)
        .permute(state)
}

/// Initial capacity: domain, variant, block count, then zeros.
pub fn capacity(domain: Domain, variant: u64, blocks: usize) -> Digest {
    let mut c = [F::ZERO; RATE];
    c[0] = F::from_u64(domain as u64);
    c[1] = F::from_u64(variant);
    c[2] = F::from_usize(blocks);
    c
}

/// Overwrite-mode sponge. The block count is fixed in the capacity before absorbing.
pub fn sponge(domain: Domain, variant: u64, blocks: &[Digest]) -> Digest {
    *duplex(domain, variant, blocks.len(), blocks)
        .last()
        .expect("at least one block")
}
/// The same sponge, returning its output after every block. `count` is the length of the
/// complete message, of which `blocks` may be only the start.
pub fn duplex(domain: Domain, variant: u64, count: usize, blocks: &[Digest]) -> Vec<Digest> {
    let mut state = [F::ZERO; STATE];
    state[RATE..].copy_from_slice(&capacity(domain, variant, count));
    let step = |block: &Digest| {
        state[..RATE].copy_from_slice(block);
        state = permute(state);
        state[..RATE].try_into().expect("rate elements")
    };
    blocks.iter().map(step).collect()
}

/// Merkle node: truncated permutation with feed-forward, so it is not invertible.
pub fn compress(left: &Digest, right: &Digest) -> Digest {
    let mut state = [F::ZERO; STATE];
    state[..RATE].copy_from_slice(left);
    state[RATE..].copy_from_slice(right);
    let out = permute(state);
    std::array::from_fn(|i| out[i] + state[i])
}

pub fn to_bytes(d: &Digest) -> [u8; DIGEST_BYTES] {
    let mut b = [0; DIGEST_BYTES];
    for (chunk, x) in b.as_chunks_mut::<8>().0.iter_mut().zip(d) {
        chunk.copy_from_slice(&x.as_canonical_u64().to_le_bytes());
    }
    b
}

/// Rejects non-canonical elements, so each digest has exactly one encoding.
pub fn from_bytes(b: &[u8; DIGEST_BYTES]) -> Option<Digest> {
    let mut d = [F::ZERO; RATE];
    for (x, chunk) in d.iter_mut().zip(b.as_chunks::<8>().0) {
        let v = u64::from_le_bytes(*chunk);
        if v >= MODULUS {
            return None;
        }
        *x = F::from_u64(v);
    }
    Some(d)
}

/// Maps arbitrary bytes into the field, 7 bytes per element, length included.
pub fn hash_bytes(data: &[u8]) -> Digest {
    let mut elements = vec![F::from_usize(data.len())];
    elements.extend(data.chunks(7).map(|c| {
        let mut b = [0; 8];
        b[..c.len()].copy_from_slice(c);
        F::from_u64(u64::from_le_bytes(b))
    }));
    elements.resize(elements.len().next_multiple_of(RATE), F::ZERO);
    sponge(Domain::Bytes, 0, elements.as_chunks::<RATE>().0)
}

/// Uniform field elements from the operating system, by rejection sampling.
pub fn random_digest() -> Digest {
    std::array::from_fn(|_| {
        loop {
            let mut b = [0; 8];
            getrandom::fill(&mut b).expect("operating system randomness");
            let v = u64::from_le_bytes(b);
            if v < MODULUS {
                return F::from_u64(v);
            }
        }
    })
}
