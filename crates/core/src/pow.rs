//! Proof-of-work hashing, difficulty and the work score used for chain selection.
//!
//! One absolute schedule sets the overall block rate. A bounded balance term moves
//! blocks between lanes without changing that rate, so losing a lane does not stall
//! the chain and a returning lane cannot mint a backlog.
use crate::{
    Hash, Target,
    params::{LANES, Params, Pow},
    tx::Header,
};
use frith_randomx::{Cache, Dataset, Memory, Vm};
use num_bigint::BigUint;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicUsize, Ordering::Relaxed},
};

const ONE: i128 = 65_536;
/// Argon2id lane memory in KiB.
pub const ARGON_MEMORY: u32 = 64 * 1024;

/// RandomX keys change every 2048 blocks and are fixed 64 blocks in advance.
pub fn seed_height(height: u64) -> u64 {
    if height <= 2048 + 64 {
        0
    } else {
        (height - 65) & !2047
    }
}

/// The RandomX cache for a key, about 256 MiB, shared by everything in this process that
/// hashes with that key and freed when the last user drops it.
pub fn cache(seed: &Hash) -> Arc<Cache> {
    static SHARED: Mutex<Vec<(Hash, Weak<Cache>)>> = Mutex::new(vec![]);
    // Held while building, so threads that start together build it once.
    let mut shared = SHARED.lock().unwrap_or_else(|e| e.into_inner());
    shared.retain(|(_, c)| c.strong_count() > 0);
    let known = shared.iter().find(|(s, _)| s == seed);
    if let Some(c) = known.and_then(|(_, c)| c.upgrade()) {
        return c;
    }
    let built = Arc::new(Cache::frith(seed.as_slice()));
    shared.push((*seed, Arc::downgrade(&built)));
    built
}

/// One thread's hasher. Full memory mode uses about 2 GiB and is for mining.
pub struct Hasher {
    pow: Pow,
    full: bool,
    vm: Option<(Hash, Vm)>,
    memory: Vec<frith_argon::Block>,
}
impl Hasher {
    pub fn new(pow: Pow, full: bool) -> Self {
        Self {
            pow,
            full,
            vm: None,
            memory: vec![],
        }
    }
    /// Uses a virtual machine already prepared for `seed`.
    pub fn with_vm(pow: Pow, seed: Hash, vm: Vm) -> Self {
        Self {
            vm: Some((seed, vm)),
            ..Self::new(pow, true)
        }
    }
    pub fn hash(&mut self, lane: u8, seed: &Hash, header: &[u8]) -> Result<Target, String> {
        match (self.pow, lane) {
            (Pow::Test, _) => Ok(test_pow(lane, seed, header)),
            (Pow::Real, 0) => self.randomx(seed, header),
            (Pow::Real, 1) => argon(&mut self.memory, seed, header),
            (Pow::Real, _) => autolykos(header),
        }
    }
    fn randomx(&mut self, seed: &Hash, header: &[u8]) -> Result<Target, String> {
        if self.vm.as_ref().is_none_or(|(s, _)| s != seed) {
            self.vm = None;
            let cache = cache(seed);
            let memory = if self.full {
                let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
                Memory::Full(Arc::new(Dataset::new(&cache, threads)))
            } else {
                Memory::Light(cache)
            };
            self.vm = Some((*seed, Vm::new(memory)));
        }
        let (_, vm) = self.vm.as_mut().expect("initialized above");
        Ok(vm.hash(header))
    }
}

fn test_pow(lane: u8, seed: &Hash, header: &[u8]) -> Target {
    let h = crate::hash("frith/test-pow", &[&[lane], seed, header]);
    h[..32].try_into().expect("longer than a target")
}
/// Argon2's secret and associated-data inputs, which standard Argon2id software leaves
/// empty: with Frith's values its hashes differ from every other use of these settings.
const ARGON_SECRET: &[u8] = b"Frith Argon2id lane secret";
const ARGON_DATA: &[u8] = b"Frith Argon2id lane";
fn argon(
    memory: &mut Vec<frith_argon::Block>,
    seed: &Hash,
    header: &[u8],
) -> Result<Target, String> {
    frith_argon::Lane {
        secret: ARGON_SECRET,
        data: ARGON_DATA,
        blocks: ARGON_MEMORY,
    }
    .hash(memory, seed.as_slice(), header)
}

/// One header's work to check: its RandomX key, encoding and target.
pub struct WorkJob {
    pub id: Hash,
    pub lane: u8,
    pub seed: Hash,
    pub header: Vec<u8>,
    pub target: Target,
}
/// Checks the work of many headers at once on up to eight cores, for catching up.
/// RandomX keys change every 2048 blocks, so the last two are kept.
#[derive(Default)]
pub struct Checker {
    caches: Vec<(Hash, Arc<Cache>)>,
}
impl Checker {
    /// Ids of the jobs whose header meets its target, in no order. The jobs build on each
    /// other, so none after the first failure is worth finishing: a long list of headers
    /// without work costs its sender's victim a few hashes, not one for each.
    pub fn check(&mut self, pow: Pow, jobs: &[WorkJob]) -> Vec<Hash> {
        if pow == Pow::Real {
            for j in jobs.iter().filter(|j| j.lane == 0) {
                if !self.caches.iter().any(|(s, _)| *s == j.seed) {
                    if self.caches.len() == 2 {
                        self.caches.remove(0);
                    }
                    self.caches.push((j.seed, cache(&j.seed)));
                }
            }
        }
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = cores.min(8).min(jobs.len()).max(1);
        let caches = &self.caches;
        let failed = &AtomicUsize::new(usize::MAX);
        std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads)
                .map(|t| {
                    s.spawn(move || {
                        let mut vms: Vec<(Hash, Vm)> = vec![];
                        let mut memory = vec![];
                        let mut passed = vec![];
                        for (i, j) in jobs.iter().enumerate().skip(t).step_by(threads) {
                            if i > failed.load(Relaxed) {
                                break;
                            }
                            let digest = match (pow, j.lane) {
                                (Pow::Test, _) => Ok(test_pow(j.lane, &j.seed, &j.header)),
                                (Pow::Real, 0) => {
                                    if !vms.iter().any(|(s, _)| *s == j.seed) {
                                        let Some((_, c)) =
                                            caches.iter().find(|(s, _)| *s == j.seed)
                                        else {
                                            continue;
                                        };
                                        vms.push((j.seed, Vm::new(Memory::Light(c.clone()))));
                                    }
                                    let vm = vms.iter_mut().find(|(s, _)| *s == j.seed);
                                    Ok(vm.expect("prepared above").1.hash(&j.header))
                                }
                                (Pow::Real, 1) => argon(&mut memory, &j.seed, &j.header),
                                (Pow::Real, _) => autolykos(&j.header),
                            };
                            match digest.is_ok_and(|d| d <= j.target) {
                                true => passed.push(j.id),
                                false => {
                                    failed.fetch_min(i, Relaxed);
                                }
                            }
                        }
                        passed
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|w| w.join().expect("work check"))
                .collect()
        })
    }
}

/// Autolykos v2 over the header: the message is BLAKE2b-256 of the header with a zero
/// nonce, so a miner hashes it once per job.
fn autolykos(header: &[u8]) -> Result<Target, String> {
    let h: Header = crate::decode(header).ok_or("undecodable header")?;
    let height = u32::try_from(h.height).map_err(|_| "height beyond the lane's range")?;
    Ok(frith_autolykos::hit(
        &autolykos_message(&h),
        &h.nonce.to_be_bytes(),
        height,
    ))
}
pub fn autolykos_message(h: &Header) -> [u8; 32] {
    use blake2::{Blake2b, Digest, digest::consts::U32};
    let zero = Header {
        nonce: 0,
        ..h.clone()
    };
    Blake2b::<U32>::digest(crate::encode(&zero)).into()
}

/// Distance from schedule in 1/65536 doublings (the aserti3 exponent), from genesis.
fn schedule(p: &Params, height: u64, time: u64) -> i128 {
    let ideal = i128::from(p.spacing) * i128::from(height);
    let drift = i128::from(time) - i128::from(p.genesis_time) - ideal;
    (drift * ONE).div_euclid(i128::from(p.half_life))
}
/// `limit * 2^(exponent / 65536)`, between 1 and `limit`, using the published
/// aserti3-2d integer approximation.
fn scale(limit: &Target, exponent: i128) -> BigUint {
    let limit = BigUint::from_bytes_be(limit);
    if exponent >= 0 {
        return limit;
    }
    let (shifts, f) = (exponent >> 16, (exponent & 0xffff) as u128);
    let cubic = 195_766_423_245_049 * f + 971_821_376 * f * f + 5_127 * f * f * f + (1 << 47);
    let factor = 65_536 + (cubic >> 48);
    let t = (limit * factor) >> (16 - shifts).min(1024) as usize;
    t.max(BigUint::from(1u8))
}
/// Per-lane balance in 1/65536 doublings: higher makes that lane easier.
pub type Skew = [i64; LANES];
/// A lane's offset from the mean, so clamped balances cannot move every lane at once.
fn lane_bias(skew: &Skew, lane: u8) -> i128 {
    let sum: i128 = skew.iter().copied().map(i128::from).sum();
    (i128::from(skew[usize::from(lane)]) * LANES as i128 - sum).div_euclid(LANES as i128)
}
pub fn next_target(p: &Params, height: u64, time: u64, skew: &Skew, lane: u8) -> Target {
    let e = schedule(p, height, time) + lane_bias(skew, lane);
    let bytes = scale(&p.easiest[usize::from(lane)], e).to_bytes_be();
    let mut out = [0; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}
/// A block by one lane makes it harder and the others easier, keeping the sum at zero.
/// After `lane_half` blocks in a row by one lane it is one doubling harder than the rest.
pub fn next_skew(p: &Params, skew: &Skew, lane: u8) -> Skew {
    let step = (ONE as u64 / (LANES as u64 * p.lane_half)) as i64;
    let limit = (p.lane_limit * ONE as u64) as i64;
    std::array::from_fn(|l| {
        let change = if l == usize::from(lane) {
            -(LANES as i64 - 1) * step
        } else {
            step
        };
        (skew[l] + change).clamp(-limit, limit)
    })
}
/// Work credited to a block, in lane-0 hashes. Lane scarcity never earns extra credit,
/// and a lane that has become easy is credited only for its reduced cost.
pub fn score(p: &Params, height: u64, time: u64, skew: &Skew, lane: u8) -> BigUint {
    let e = schedule(p, height, time).min(0) + lane_bias(skew, lane).max(0);
    (BigUint::from(1u8) << 256usize) / (scale(&p.easiest[0], e) + 1u8)
}
/// A target `doublings` times easier, for pool shares.
pub fn ease(target: &Target, doublings: u32) -> Target {
    let t = BigUint::from_bytes_be(target) << doublings as usize;
    let bytes = t.to_bytes_be();
    let mut out = [0xff; 32];
    if bytes.len() <= 32 {
        out = [0; 32];
        out[32 - bytes.len()..].copy_from_slice(&bytes);
    }
    out
}
/// `amount` times the chance that one share solves the block: the share's expected part
/// of a block, exact even where `ease` capped the share target.
pub fn share_part(amount: u64, block: &Target, share: &Target) -> u64 {
    let b = BigUint::from_bytes_be(block) + 1u8;
    let s = BigUint::from_bytes_be(share) + 1u8;
    let part = BigUint::from(amount) * b / s;
    u64::try_from(part).unwrap_or(amount).min(amount)
}
/// Expected hashes for a target, saturating at 2^40 so share totals cannot overflow.
pub fn weight(target: &Target) -> u128 {
    let w = (BigUint::from(1u8) << 256usize) / (BigUint::from_bytes_be(target) + 1u8);
    u128::try_from(w).unwrap_or(u128::MAX).min(1 << 40)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm, Argon2, Version};

    #[test]
    fn one_cache_serves_every_hasher_of_a_key() {
        let seed = Hash([5; crate::HASH_LEN]);
        let first = cache(&seed);
        let mut hashers = [0, 1].map(|_| Hasher::new(Pow::Real, false));
        let hashes = hashers.each_mut().map(|h| h.hash(0, &seed, b"header"));
        assert_eq!(hashes[0], hashes[1]);
        assert_eq!(Arc::strong_count(&first), 3);
        drop((hashers, first));
        assert_eq!(Arc::strong_count(&cache(&seed)), 1);
    }

    #[test]
    fn a_failed_header_ends_the_check_but_not_of_those_before_it() {
        let job = |i: u8| WorkJob {
            id: Hash([i; crate::HASH_LEN]),
            lane: 0,
            seed: Hash::ZERO,
            header: vec![i],
            target: [if i == 40 { 0 } else { 0xff }; 32],
        };
        let jobs: Vec<WorkJob> = (0..200).map(job).collect();
        let passed = Checker::default().check(Pow::Test, &jobs);
        assert!((0..40).all(|i| passed.contains(&jobs[i].id)));
        assert!(!passed.contains(&jobs[40].id));
    }

    #[test]
    fn argon_lane_differs_from_plain_argon2id() {
        let (seed, header) = (Hash([4; crate::HASH_LEN]), b"header".as_slice());
        let ours = argon(&mut vec![], &seed, header).unwrap();
        let standard = |secret: &[u8], data: &[u8]| {
            let params = argon2::ParamsBuilder::new()
                .m_cost(ARGON_MEMORY)
                .t_cost(1)
                .p_cost(1)
                .output_len(32)
                .data(argon2::AssociatedData::new(data).unwrap())
                .build()
                .unwrap();
            let mut out = [0; 32];
            Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
                .unwrap()
                .hash_password_into(header, seed.as_slice(), &mut out)
                .unwrap();
            out
        };
        assert_ne!(ours, standard(&[], &[]));
        assert_eq!(ours, standard(ARGON_SECRET, ARGON_DATA));
        assert_eq!(ours, argon(&mut vec![], &seed, header).unwrap());
    }
}
