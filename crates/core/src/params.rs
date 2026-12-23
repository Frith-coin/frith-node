//! Network parameters.
use crate::{Hash, Target, hash};

pub const COIN: u64 = 100_000_000; // 8 decimals
pub const CAP: u64 = 22_000_000 * COIN;
/// Disclosed genesis allocations: the founder, then the two co-founders.
pub const ALLOCATIONS: [u64; 3] = [1_000_000 * COIN, 500_000 * COIN, 500_000 * COIN];
pub const ALLOCATED: u64 = ALLOCATIONS[0] + ALLOCATIONS[1] + ALLOCATIONS[2];
pub const MINING: u64 = CAP - ALLOCATED;
pub const VERSION: u32 = 10;
pub const MAX_TXS: usize = 60;
/// Pools pay every miner in the block itself, so this bounds the miners one pool can pay
/// per block. The depth-32 note tree has room for over 150 years of blocks full of ordinary
/// payments, or 50 years if every block from the first is full of batch payments instead.
pub const MAX_PAYOUTS: usize = 256;
/// Proof-of-work lanes: 0 is RandomX (processors), 1 is Argon2id (memory) and 2 is
/// Autolykos v2 (graphics cards).
pub const LANES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pow {
    Real,
    /// Instant SHA3 work for automated tests only.
    Test,
}
#[derive(Clone, Debug)]
pub struct Params {
    pub name: &'static str,
    pub pow: Pow,
    pub genesis_time: u64,
    pub spacing: u64,
    pub half_life: u64,
    /// Limits per lane; their ratio also calibrates one lane's work against the other.
    pub easiest: [Target; LANES],
    /// Blocks of imbalance that make the scarcer lane twice as easy relative to the other.
    pub lane_half: u64,
    /// Bound on that relative adjustment, as a power of two.
    pub lane_limit: u64,
    pub first_reward: u64,
    pub halving: u64,
    /// Halving eras that pay a reward; blocks after them earn only fees.
    pub eras: u64,
    pub maturity: u64,
    pub vesting_steps: u64,
    pub vesting_interval: u64,
    pub max_future: u64,
    pub min_fee: u64,
    /// Disclosed genesis recipients, in the order of [`ALLOCATIONS`].
    pub allocations: [Hash; 3],
}
impl Params {
    /// Public testnet candidate. Its coins have no monetary value.
    pub fn testnet(allocations: [Hash; 3]) -> Self {
        // About 4096 RandomX, 256 Argon2id or 2^28 Autolykos hashes per block at launch
        // difficulty; the ratios also set how one lane's work counts against another's.
        let mut easiest = [[0xff; 32]; LANES];
        easiest[0][..2].copy_from_slice(&[0, 0x0f]);
        easiest[1][0] = 0;
        easiest[2][..4].copy_from_slice(&[0, 0, 0, 0x0f]);
        Self {
            name: "frith-testnet-10",
            pow: Pow::Real,
            genesis_time: 1_797_033_600,
            spacing: 420, // 7 minutes
            half_life: 4 * 3600,
            easiest,
            lane_half: 10, // about 70 minutes
            lane_limit: 3,
            // Steady issuance ending in January 2100, five eras of 1,098,000
            // seven-minute blocks (about 14.6 years each) from the December 2026 genesis.
            first_reward: 940_125_741,
            halving: 1_098_000,
            eras: 5,
            maturity: 100,
            vesting_steps: 48, // monthly over 4 years
            vesting_interval: 6_261,
            max_future: 600,
            min_fee: COIN / 1000,
            allocations,
        }
    }
    /// The main network: the testnet's rules under its own name, so no testnet block
    /// or transaction can be replayed on it.
    pub fn mainnet(allocations: [Hash; 3]) -> Self {
        Self {
            name: "frith-main",
            ..Self::testnet(allocations)
        }
    }
    pub fn is_main(&self) -> bool {
        self.name == "frith-main"
    }
    pub fn test(allocations: [Hash; 3]) -> Self {
        Self {
            name: "frith-unit-test",
            pow: Pow::Test,
            genesis_time: 1_000_000,
            spacing: 10,
            half_life: 200,
            easiest: [[0x7f; 32]; LANES],
            lane_half: 36,
            lane_limit: 8,
            first_reward: 10 * COIN,
            halving: 1_000_000,
            eras: 64,
            maturity: 3,
            vesting_steps: 2,
            vesting_interval: 4,
            max_future: 600,
            min_fee: 10,
            allocations,
        }
    }
    /// Every consensus number and both allocation recipients select a distinct network.
    pub fn chain_id(&self) -> Hash {
        let numbers = [
            self.genesis_time,
            self.spacing,
            self.half_life,
            self.first_reward,
            self.halving,
            self.maturity,
            self.vesting_steps,
            self.vesting_interval,
            self.max_future,
            self.min_fee,
            self.pow as u64,
            self.lane_half,
            self.lane_limit,
            LANES as u64,
            MAX_PAYOUTS as u64,
            MAX_TXS as u64,
            VERSION.into(),
            self.eras,
        ]
        .map(u64::to_le_bytes)
        .concat();
        let [a, b, c] = &self.allocations;
        hash(
            "frith/chain",
            &[
                self.name.as_bytes(),
                &numbers,
                &self.easiest.concat(),
                a,
                b,
                c,
            ],
        )
    }
    pub fn subsidy(&self, height: u64) -> u64 {
        if height == 0 {
            return 0;
        }
        let era = (height - 1) / self.halving;
        if era >= self.eras.min(64) {
            0
        } else {
            self.first_reward >> era
        }
    }
    /// Total ever mined under the schedule.
    pub fn scheduled(&self) -> u128 {
        (0..self.eras.min(64))
            .map(|era| u128::from(self.first_reward >> era) * u128::from(self.halving))
            .sum()
    }
    /// Unlock height, recipient and amount of each allocation tranche.
    pub fn vesting(&self) -> impl Iterator<Item = (u64, Hash, u64)> + '_ {
        (1..=self.vesting_steps).flat_map(move |step| {
            std::array::from_fn::<_, 3, _>(|i| {
                let even = ALLOCATIONS[i] / self.vesting_steps;
                let value = if step == self.vesting_steps {
                    ALLOCATIONS[i] - even * (self.vesting_steps - 1)
                } else {
                    even
                };
                (step * self.vesting_interval, self.allocations[i], value)
            })
        })
    }
}
