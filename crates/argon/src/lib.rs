//! Argon2id with one pass and one lane, for Frith's memory lane: the standard function,
//! filled in place with AVX2 where the processor has it and by the `argon2` crate
//! elsewhere. Not independently audited.
#![deny(unsafe_code)]
#[cfg(target_arch = "x86_64")]
mod avx2;

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use blake2::{
    Blake2b512, Blake2bVar, Digest,
    digest::{Update, VariableOutput},
};

pub use argon2::Block;
const WORDS: usize = Block::SIZE / 8;

/// The inputs that stay the same for every hash of the lane.
pub struct Lane<'a> {
    pub secret: &'a [u8],
    pub data: &'a [u8],
    /// Memory in 1 KiB blocks, a multiple of four and at least eight.
    pub blocks: u32,
}
impl Lane<'_> {
    /// Hashes `input`, reusing `memory` between calls.
    pub fn hash(
        &self,
        memory: &mut Vec<Block>,
        salt: &[u8],
        input: &[u8],
    ) -> Result<[u8; 32], String> {
        if self.blocks < 8 || !self.blocks.is_multiple_of(4) {
            return Err("unsupported memory size".into());
        }
        memory.resize(self.blocks as usize, Block::default());
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("avx2") {
            let first = self.first(salt, input)?;
            for (block, number) in memory.iter_mut().zip(0u32..2) {
                let bytes = expand(&first, number)?;
                let words = bytes.as_chunks::<8>().0.iter();
                for (w, b) in block.as_mut().iter_mut().zip(words) {
                    *w = u64::from_le_bytes(*b);
                }
            }
            avx2::fill(memory);
            let mut h = Blake2bVar::new(32).expect("valid length");
            h.update(&32u32.to_le_bytes());
            for w in memory[memory.len() - 1].as_ref() {
                h.update(&w.to_le_bytes());
            }
            let mut out = [0; 32];
            h.finalize_variable(&mut out).expect("matching length");
            return Ok(out);
        }
        self.portable(memory, salt, input)
    }
    fn portable(
        &self,
        memory: &mut [Block],
        salt: &[u8],
        input: &[u8],
    ) -> Result<[u8; 32], String> {
        let params = ParamsBuilder::new()
            .m_cost(self.blocks)
            .t_cost(1)
            .p_cost(1)
            .output_len(32)
            .data(AssociatedData::new(self.data).map_err(|e| e.to_string())?)
            .build()
            .map_err(|e| e.to_string())?;
        let mut out = [0; 32];
        Argon2::new_with_secret(self.secret, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|e| e.to_string())?
            .hash_password_into_with_memory(input, salt, &mut out, memory)
            .map_err(|e| e.to_string())?;
        Ok(out)
    }
    /// H0 of RFC 9106, section 3.2.
    fn first(&self, salt: &[u8], input: &[u8]) -> Result<[u8; 64], String> {
        let mut h = Blake2b512::new();
        // Lanes, output length, memory, passes, version 0x13, type Argon2id.
        for n in [1, 32, self.blocks, 1, 0x13, 2] {
            Digest::update(&mut h, n.to_le_bytes());
        }
        for part in [input, salt, self.secret, self.data] {
            let len = u32::try_from(part.len()).map_err(|e| e.to_string())?;
            Digest::update(&mut h, len.to_le_bytes());
            Digest::update(&mut h, part);
        }
        Ok(h.finalize().into())
    }
}
/// Block `number` of lane 0: H' of RFC 9106, section 3.3, to 1024 bytes.
fn expand(first: &[u8; 64], number: u32) -> Result<[u8; Block::SIZE], String> {
    let mut v: [u8; 64] = Blake2b512::new()
        .chain_update(1024u32.to_le_bytes())
        .chain_update(first)
        .chain_update(number.to_le_bytes())
        .chain_update(0u32.to_le_bytes())
        .finalize()
        .into();
    let mut out = [0; Block::SIZE];
    for half in out[..Block::SIZE - 64].as_chunks_mut::<32>().0 {
        half.copy_from_slice(&v[..32]);
        v = Blake2b512::digest(v).into();
    }
    out[Block::SIZE - 64..].copy_from_slice(&v);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every answer must equal the `argon2` crate's: blocks are judged by it.
    #[test]
    fn matches_the_argon2_crate() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut bytes = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect()
        };
        let sizes = [8, 12, 16, 508, 512, 516, 1024, 2052];
        let cases = (0..400).map(|i| sizes[i % sizes.len()]).chain([65_536; 24]);
        let (mut memory, mut other) = (vec![], vec![]);
        for (i, blocks) in cases.enumerate() {
            let (secret, data) = (bytes(i % 40), bytes(i % 33));
            let lane = Lane {
                secret: &secret,
                data: &data,
                blocks,
            };
            let (salt, input) = (bytes(8 + i % 60), bytes(i * 7 % 400));
            let got = lane.hash(&mut memory, &salt, &input).unwrap();
            other.resize(blocks as usize, Block::default());
            let want = lane.portable(&mut other, &salt, &input).unwrap();
            assert_eq!(got, want, "case {i}, {blocks} blocks");
        }
    }
    #[test]
    fn unsupported_sizes_are_refused() {
        for blocks in [0, 4, 10] {
            let lane = Lane {
                secret: &[],
                data: &[],
                blocks,
            };
            assert!(lane.hash(&mut vec![], &[0; 16], b"x").is_err());
        }
    }
}
