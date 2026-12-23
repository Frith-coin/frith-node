//! Replays of historic chain-level attacks on other coins, in the form each would take here:
//! Bitcoin CVE-2018-17144 (one coin spent twice in a block), Monero's 2017 key-image bug
//! (one coin, two spend tags), Verge's 2018 timestamp and single-algorithm attacks, and
//! the network split that a deep-reorganization limit such as Bitcoin Cash's can cause.
use frith_core::{
    Hash,
    chain::{Accepted, Chain, Error},
    encode,
    params::{LANES, Params},
    pow::{Hasher, next_skew, next_target, score},
    state::Invalid,
    tx::{Block, Tx, TxError},
    wallet::{Secrets, View, Wallet},
};

const NOW: u64 = 2_000_000;
const FEE: u64 = 10;

fn solve(c: &Chain, b: &mut Block) {
    let mut h = Hasher::new(c.params().pow, false);
    while h
        .hash(b.header.lane, &c.next_seed(), &encode(&b.header))
        .unwrap()
        > b.header.target
    {
        b.header.nonce += 1;
    }
}
fn block(c: &mut Chain, txs: &[Tx], spacing: u64) -> Block {
    block_for(c, txs, spacing, Hash([7; 48]))
}
fn block_for(c: &mut Chain, txs: &[Tx], spacing: u64, miner: Hash) -> Block {
    let t = c.header(&c.tip()).unwrap().time + spacing;
    let lane = (c.height() % LANES as u64) as u8;
    let mut b = c.template(lane, txs, t, &|r| vec![(miner, r)]).unwrap();
    solve(c, &mut b);
    b
}
fn mine(c: &mut Chain, txs: &[Tx]) -> Block {
    let spacing = c.params().spacing;
    let b = block(c, txs, spacing);
    assert!(matches!(c.accept(&b, NOW), Ok(Accepted::Best { .. })));
    b
}
fn rescan(c: &Chain, secrets: &Secrets) -> Wallet {
    let mut w = Wallet::new(secrets.clone(), c.params()).unwrap();
    for h in 1..=c.height() {
        let b = c.block(&c.at(h).unwrap()).unwrap().unwrap();
        w.scan(c.params(), &b, &c.state.tree, c.leaves_added(h));
    }
    w
}
/// A chain where the founder holds one spendable note.
fn funded() -> (Chain, Secrets) {
    let s = Secrets::generate();
    let other = || Secrets::generate().address().unwrap().owner;
    let owners = [s.address().unwrap().owner, other(), other()];
    let mut c = Chain::memory(Params::test(owners)).unwrap();
    for _ in 0..4 {
        mine(&mut c, &[]);
    }
    (c, s)
}
fn pay(c: &Chain, from: &Secrets, amount: u64) -> Tx {
    let to = Secrets::generate().address().unwrap();
    let view = View {
        params: c.params(),
        tree: &c.state.tree,
        spent: &|n| c.state.is_spent(n),
    };
    rescan(c, from).pay(&view, &to, amount, FEE).unwrap()
}
/// A block carrying exactly these transactions, built around the template's checks.
fn forced(c: &mut Chain, txs: Vec<Tx>) -> Block {
    let mut b = block(c, &[], c.params().spacing);
    b.txs = txs;
    b.header.body = b.body_hash();
    solve(c, &mut b);
    b
}

/// Bitcoin CVE-2018-17144: a block spending one coin twice crashed nodes, and on some
/// versions would have created coins. Every form is refused without a crash and leaves
/// the chain as it was.
#[test]
fn bitcoin_2018_one_note_spent_twice() {
    let (mut c, founder) = funded();
    let tip = c.tip();
    // Two different payments from the same note: independent wallets, same note.
    let (first, second) = (pay(&c, &founder, 500), pay(&c, &founder, 700));
    assert_ne!(first, second);
    assert_eq!(first.nullifiers[0], second.nullifiers[0]);
    c.check_tx(&first).unwrap();
    c.check_tx(&second).unwrap();
    // Both in one block.
    let b = forced(&mut c, vec![first.clone(), second.clone()]);
    assert_eq!(c.accept(&b, NOW), Err(Error::State(Invalid::Spent(1))));
    // The same transaction twice in one block.
    let b = forced(&mut c, vec![first.clone(), first.clone()]);
    assert_eq!(c.accept(&b, NOW), Err(Error::State(Invalid::Spent(1))));
    // One transaction naming the note in both inputs.
    let mut both = first.clone();
    both.nullifiers[1] = both.nullifiers[0];
    assert!(c.check_tx(&both).is_err());
    let b = forced(&mut c, vec![both]);
    assert!(matches!(
        c.accept(&b, NOW),
        Err(Error::State(Invalid::Tx(0, _)))
    ));
    assert_eq!(c.tip(), tip, "nothing changed");
    // The honest path still works, and only once.
    mine(&mut c, std::slice::from_ref(&first));
    assert_eq!(c.check_tx(&second), Err(Invalid::Spent(0)));
    let b = forced(&mut c, vec![second]);
    assert_eq!(c.accept(&b, NOW), Err(Error::State(Invalid::Spent(0))));
}

/// Monero, 2017: one output could carry several valid key images. Here a note's spend
/// tag (its nullifier) is the same however the spend is built, so a second spend of the
/// note is always seen.
#[test]
fn monero_2017_a_note_has_one_spend_tag() {
    let (mut c, founder) = funded();
    let tags: Vec<Hash> = (0..4)
        .map(|_| pay(&c, &founder, 100).nullifiers[0])
        .collect();
    assert!(
        tags.windows(2).all(|w| w[0] == w[1]),
        "four builds, one tag"
    );
    let first = pay(&c, &founder, 100);
    let stale = rescan(&c, &founder);
    mine(&mut c, std::slice::from_ref(&first));
    // A copy of the wallet from before the spend, unaware of it, tries again.
    let view = View {
        params: c.params(),
        tree: &c.state.tree,
        spent: &|_| false,
    };
    let to = Secrets::generate().address().unwrap();
    let retry = stale.pay(&view, &to, 100, FEE).unwrap();
    assert!(retry.nullifiers.contains(&first.nullifiers[0]));
    assert!(matches!(c.check_tx(&retry), Err(Invalid::Spent(_))));
    // Altered spend-tag bytes on an unspent payment break its signature and proof; they
    // never make a second valid tag for the note.
    let mut altered = pay(&c, &founder, 50);
    altered.nullifiers[0].0[0] ^= 1;
    assert_eq!(
        c.check_tx(&altered),
        Err(Invalid::Tx(0, TxError::Signature))
    );
}

fn number(b: &[u8]) -> f64 {
    b.iter().fold(0.0, |a, x| a * 256.0 + f64::from(*x))
}
/// Verge, 2018: forged timestamps made one algorithm's difficulty collapse, so blocks
/// came almost free. Here, for every lane, height, timestamp and lane balance, the work
/// a block is credited with never exceeds what it costs to mine, in lane-0 hashes.
#[test]
fn verge_2018_timestamps_never_buy_cheap_work() {
    let allocations = [1, 2, 3].map(|b| Hash([b; 48]));
    let mut seed = 0x5eed_u64;
    let mut next = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let mut worst = 0f64;
    for p in [Params::test(allocations), Params::testnet(allocations)] {
        let limit = (p.lane_limit * 65_536) as i64;
        for _ in 0..50_000 {
            let height = next(10_000_000);
            let ideal = p.genesis_time + height * p.spacing;
            // From far behind schedule to far ahead of it, as a liar would choose.
            let time = (ideal + next(400 * p.half_life)).saturating_sub(200 * p.half_life);
            let skew = std::array::from_fn(|_| next(2 * limit as u64) as i64 - limit);
            let lane = next(LANES as u64) as u8;
            let target = next_target(&p, height, time, &skew, lane);
            let hashes = 2f64.powi(256) / (number(&target) + 1.0);
            // One hash of this lane counts as easiest[lane] / easiest[0] lane-0 hashes.
            let rate = number(&p.easiest[usize::from(lane)]) / number(&p.easiest[0]);
            let cost = hashes * rate;
            let credit = number(&score(&p, height, time, &skew, lane).to_bytes_be());
            worst = worst.max(credit / cost);
            assert!(credit <= cost * 1.001, "credit {credit} for cost {cost}");
        }
    }
    println!("highest credit per unit of work: {worst:.4}");
}

/// The timestamp rules themselves: no block may claim to be no later than the median of
/// the last eleven, or more than ten minutes ahead of the receiving node's clock.
#[test]
fn verge_2018_timestamp_rules_hold() {
    let (mut c, _) = funded();
    let mut times: Vec<u64> = (0..=c.height())
        .rev()
        .take(11)
        .map(|h| c.header(&c.at(h).unwrap()).unwrap().time)
        .collect();
    times.sort_unstable();
    let median = times[times.len() / 2];
    let spacing = c.params().spacing;
    let mut early = block(&mut c, &[], spacing);
    early.header.time = median;
    solve(&c, &mut early);
    assert_eq!(c.accept(&early, NOW), Err(Error::OldTime));
    let mut ahead = block(&mut c, &[], spacing);
    ahead.header.time = NOW + c.params().max_future + 1;
    solve(&c, &mut ahead);
    assert_eq!(c.accept(&ahead, NOW), Err(Error::FutureTime));
    // The same block is fine once the clock reaches it.
    assert!(matches!(
        c.accept(&ahead, ahead.header.time),
        Ok(Accepted::Best { .. })
    ));
}

/// Event-driven model of mining, using the chain's own target, balance and credit rules.
#[derive(Clone)]
struct Sim {
    p: Params,
    height: u64,
    time: f64,
    skew: [i64; LANES],
    work: f64,
    progress: [f64; LANES],
}
impl Sim {
    fn new(p: Params) -> Self {
        Self {
            p,
            height: 0,
            time: 0.0,
            skew: [0; LANES],
            work: 0.0,
            progress: [1.0; LANES],
        }
    }
    /// `rates` in lane-0-equivalent hashes per second.
    fn step(&mut self, rates: [f64; LANES]) {
        let now = self.p.genesis_time + self.time as u64;
        let wait: [f64; LANES] = std::array::from_fn(|l| {
            let t = next_target(&self.p, self.height, now, &self.skew, l as u8);
            let rate = number(&self.p.easiest[l]) / number(&self.p.easiest[0]);
            self.progress[l] * 2f64.powi(256) / number(&t) * rate / rates[l].max(1e-12)
        });
        let lane = (0..LANES)
            .min_by(|a, b| wait[*a].total_cmp(&wait[*b]))
            .unwrap();
        self.work +=
            number(&score(&self.p, self.height, now, &self.skew, lane as u8).to_bytes_be());
        self.time += wait[lane].max(1.0);
        for other in (0..LANES).filter(|l| *l != lane && wait[*l] > 0.0) {
            self.progress[other] *= 1.0 - wait[lane] / wait[other];
        }
        self.progress[lane] = 1.0;
        self.skew = next_skew(&self.p, &self.skew, lane as u8);
        self.height += 1;
    }
    fn until(&mut self, seconds: f64, rates: [f64; LANES]) {
        let end = self.time + seconds;
        while self.time < end {
            self.step(rates);
        }
    }
}
/// Verge, 2018: an attacker who controlled one of five algorithms rewrote the chain.
/// Here the attacker mines one lane only, on a private branch, for a day. The answer is
/// the smallest multiple of that lane's honest hash rate that matches the honest chain.
#[test]
fn verge_2018_one_lane_takeover_needs_the_whole_network() {
    let mut p = Params::testnet([1, 2, 3].map(|b| Hash([b; 48])));
    p.easiest = [[0xff; 32]; LANES];
    let day = 86_400.0;
    for honest_rates in [[1000.0; LANES], [1000.0, 4000.0, 16000.0]] {
        let total: f64 = honest_rates.iter().sum();
        let mut base = Sim::new(p.clone());
        base.until(30.0 * day, honest_rates);
        let mut honest = base.clone();
        honest.until(day, honest_rates);
        let honest_work = honest.work - base.work;
        for lane in 0..LANES {
            let attack = |multiple: f64| {
                let mut s = base.clone();
                s.progress = [1.0; LANES];
                let mut rates = [0.0; LANES];
                rates[lane] = honest_rates[lane] * multiple;
                s.until(day, rates);
                s.work - base.work
            };
            let (mut low, mut high) = (0.1f64, 10_000.0f64);
            for _ in 0..30 {
                let mid = (low * high).sqrt();
                if attack(mid) >= honest_work {
                    high = mid
                } else {
                    low = mid
                }
            }
            let share = honest_rates[lane] * high / (total + honest_rates[lane] * high);
            println!(
                "honest {honest_rates:?}, lane {lane}: attacker needs {high:.1}x that lane = {:.2}x the whole network ({:.0}% of all hashing)",
                honest_rates[lane] * high / total,
                share * 100.0
            );
            // At least the whole honest network's rate, in that one lane.
            assert!(
                honest_rates[lane] * high >= total * 0.99,
                "lane {lane}: {high}"
            );
        }
    }
}

/// As a node syncs: headers first, so a deep branch shows its work, then the blocks.
fn copy(from: &Chain, to: &mut Chain) {
    let headers: Vec<_> = (1..=from.height())
        .map(|h| from.header(&from.at(h).unwrap()).unwrap().clone())
        .collect();
    let _ = to.accept_headers(&headers, NOW);
    for h in 1..=from.height() {
        let _ = to.accept(&from.block(&from.at(h).unwrap()).unwrap().unwrap(), NOW);
    }
}
fn grow(c: &mut Chain, blocks: usize, spacing: u64, miner: u8) {
    for _ in 0..blocks {
        let block = block_for(c, &[], spacing, Hash([miner; 48]));
        assert!(matches!(c.accept(&block, NOW), Ok(Accepted::Best { .. })));
    }
}
/// Bitcoin Cash's ten-block finality rule protects against deep rewrites but can split
/// the network for good. Frith has no depth limit and no checkpoints: every node follows
/// the valid chain with the most work, so a split of any length ends once the two sides
/// reach each other.
#[test]
fn bitcoin_cash_style_reorg_limit_splits_a_long_partition() {
    let (mut a, _) = funded();
    let mut b = Chain::memory(a.params().clone()).unwrap();
    copy(&a, &mut b);
    grow(&mut a, 1_005, 10, 7);
    grow(&mut b, 1_050, 10, 8);
    assert!(b.tip_work() > a.tip_work());
    copy(&b, &mut a);
    copy(&a, &mut b);
    assert_eq!(a.tip(), b.tip(), "one chain after the partition");
    println!("a 1,005-block split ended on one chain");
}

/// Found while replaying the attack above: a long, cheap branch from early in the chain,
/// fed to a node that is still joining, used to hold it there for good, because the depth
/// limit also refused the real chain. With no depth limit the real chain's greater work
/// wins.
#[test]
fn a_cheap_long_branch_cannot_capture_a_joining_node() {
    let (base, _) = funded();
    let p = base.params().clone();
    // The honest chain runs slightly ahead of schedule, so its blocks are harder.
    let mut honest = Chain::memory(p.clone()).unwrap();
    copy(&base, &mut honest);
    grow(&mut honest, 1_100, 9, 7);
    // The attacker's branch is longer but runs behind schedule, at the easiest targets.
    let mut fake = Chain::memory(p.clone()).unwrap();
    copy(&base, &mut fake);
    grow(&mut fake, 1_300, 30, 6);
    assert!(fake.height() > honest.height());
    assert!(fake.tip_work() < honest.tip_work());
    let cost = |c: &Chain| -> f64 {
        (1..=c.height())
            .map(|h| 2f64.powi(256) / (number(&c.header(&c.at(h).unwrap()).unwrap().target) + 1.0))
            .sum()
    };
    println!(
        "attacker branch costs {:.0} hashes, honest chain {:.0}",
        cost(&fake),
        cost(&honest)
    );
    // Even without a known minimum work, the real chain's far greater work wins.
    let mut naive = Chain::memory(p.clone()).unwrap();
    copy(&fake, &mut naive);
    copy(&honest, &mut naive);
    assert_eq!(
        naive.tip(),
        honest.tip(),
        "a node with no min_work recovers"
    );
}
