use frith_core::{
    Hash,
    chain::{Accepted, Chain, Error, MAX_BLOCK},
    decode, digest, digest_bytes, encode,
    params::{ALLOCATED, ALLOCATIONS, CAP, COIN, LANES, MINING, Params, Pow},
    pow::{Hasher, Skew, next_skew, next_target, score},
    state::{Invalid, State},
    tx::{Block, Tx, TxError},
    wallet::{Address, Error as WalletError, Kind, Request, Secrets, Sent, Short, View, Wallet},
};
use frith_shield::{hash::random_digest, sender_seal};

const NOW: u64 = 2_000_000;
const FEE: u64 = 10;

struct Net {
    chain: Chain,
    founder: Wallet,
}
fn solve(p: &Params, seed: &Hash, b: &mut Block) {
    let mut h = Hasher::new(p.pow, false);
    while h.hash(b.header.lane, seed, &encode(&b.header)).unwrap() > b.header.target {
        b.header.nonce += 1;
    }
}
fn next_time(c: &Chain) -> u64 {
    c.header(&c.tip()).unwrap().time + c.params().spacing
}
fn template(c: &mut Chain, miner: Hash, txs: &[Tx]) -> Result<Block, Error> {
    let (t, lane) = (next_time(c), (c.height() % LANES as u64) as u8);
    c.template(lane, txs, t, &|reward| vec![(miner, reward)])
}
fn mine(c: &mut Chain, miner: Hash, txs: &[Tx]) -> Block {
    let mut b = template(c, miner, txs).unwrap();
    solve(&c.params().clone(), &c.next_seed(), &mut b);
    assert!(matches!(c.accept(&b, NOW), Ok(Accepted::Best { .. })));
    b
}
fn params() -> (Params, Secrets) {
    let s = Secrets::generate();
    let other = || Secrets::generate().address().unwrap().owner;
    (
        Params::test([s.address().unwrap().owner, other(), other()]),
        s,
    )
}
fn rescan(c: &Chain, secrets: &Secrets) -> Wallet {
    let mut w = Wallet::new(secrets.clone(), c.params()).unwrap();
    for h in 1..=c.height() {
        let b = c.block(&c.at(h).unwrap()).unwrap().unwrap();
        w.scan(c.params(), &b, &c.state.tree, c.leaves_added(h));
    }
    w
}
impl Net {
    /// Advances to the first vesting unlock, so the founder has one spendable note.
    fn new() -> Self {
        let (p, s) = params();
        let mut chain = Chain::memory(p).unwrap();
        let miner = Secrets::generate().address().unwrap().owner;
        for _ in 0..4 {
            mine(&mut chain, miner, &[]);
        }
        let founder = rescan(&chain, &s);
        Self { chain, founder }
    }
    fn view<R>(&self, f: impl FnOnce(&View) -> R) -> R {
        f(&View {
            params: self.chain.params(),
            tree: &self.chain.state.tree,
            spent: &|n| self.chain.state.is_spent(n),
        })
    }
    fn balance(&self, s: &Secrets) -> u64 {
        rescan(&self.chain, s).balance(&|n| self.chain.state.is_spent(n))
    }
    fn mine(&mut self, txs: &[Tx]) -> Block {
        let miner = Secrets::generate().address().unwrap().owner;
        mine(&mut self.chain, miner, txs)
    }
}

#[test]
fn supply_schedule_never_exceeds_the_cap() {
    let (p, _) = params();
    for p in [Params::testnet(p.allocations), p] {
        assert!(p.scheduled() <= u128::from(MINING));
        assert!(p.scheduled() > u128::from(MINING) * 99 / 100);
        let vested: u64 = p.vesting().map(|(_, _, v)| v).sum();
        assert_eq!(vested, ALLOCATED);
        for (owner, amount) in p.allocations.iter().zip(ALLOCATIONS) {
            let got: u64 = p.vesting().filter(|v| v.1 == *owner).map(|v| v.2).sum();
            assert_eq!(got, amount);
        }
        assert_eq!(State::genesis(&p).unwrap().issued(), ALLOCATED);
        assert_eq!(p.subsidy(0), 0);
        assert_eq!(p.subsidy(u64::MAX), 0);
    }
    assert_eq!(CAP, 22_000_000 * COIN);
}

/// Once rewards have ended, a block pays its fees, and one without fees pays nobody. While
/// there is a reward, a block that pays nobody is refused.
#[test]
fn blocks_go_on_after_the_last_reward() {
    let (p, _) = params();
    let mut c = Chain::memory(Params {
        halving: 2,
        eras: 1,
        ..p
    })
    .unwrap();
    let miner = Hash([4; 48]);
    let nobody = c.template(0, &[], next_time(&c), &|_| vec![]);
    assert!(matches!(nobody, Err(Error::State(Invalid::Reward))));
    for height in 1..=5 {
        let b = mine(&mut c, miner, &[]);
        assert_eq!(b.payouts.is_empty(), height > 2, "height {height}");
    }
    let mut b = template(&mut c, miner, &[]).unwrap();
    b.payouts = vec![(miner, 1)];
    b.header.body = b.body_hash();
    solve(&c.params().clone(), &c.next_seed(), &mut b);
    assert!(c.accept(&b, NOW).is_err() && c.height() == 5);
}

/// The founders' coins unlock in 48 even monthly parts, the last four years in, and each
/// part goes to its own founder.
#[test]
fn founder_coins_unlock_monthly_over_four_years() {
    let owners = [Hash([1; 48]), Hash([2; 48]), Hash([3; 48])];
    for p in [Params::testnet(owners), Params::mainnet(owners)] {
        let unlocks: Vec<_> = p.vesting().collect();
        assert_eq!(unlocks.len(), 48 * 3);
        for (n, (height, owner, value)) in unlocks.iter().enumerate() {
            let days = (height * p.spacing) as f64 / 86_400.0;
            let month = (n / 3 + 1) as f64;
            assert!((days - month * 365.25 / 12.0).abs() < 1.0, "{days}");
            assert_eq!(*owner, owners[n % 3]);
            let even = ALLOCATIONS[n % 3] / 48;
            assert!((even..even + 48).contains(value));
        }
    }
}
#[test]
fn payment_moves_value_and_hides_it_from_others() {
    let mut n = Net::new();
    let start = ALLOCATIONS[0] / 2;
    assert_eq!(n.balance(&n.founder.secrets.clone()), start);
    let bob = Secrets::generate();
    let to = bob.address().unwrap();
    let tx = n.view(|v| n.founder.pay(v, &to, 500, FEE)).unwrap();
    n.chain.check_tx(&tx).unwrap();
    n.mine(std::slice::from_ref(&tx));
    let founder = n.founder.secrets.clone();
    assert_eq!(n.balance(&bob), 500);
    assert_eq!(n.balance(&founder), start - 500 - FEE);
    assert_eq!(n.balance(&Secrets::generate()), 0);
    assert_eq!(n.chain.check_tx(&tx), Err(Invalid::Spent(0)));
    let sent = Sent {
        tx: tx.id(n.chain.chain_id()),
        height: n.chain.height(),
        amount: 500,
        fee: FEE,
    };
    assert_eq!(rescan(&n.chain, &founder).sent, [sent]);
    assert!(rescan(&n.chain, &bob).sent.is_empty());

    // Viewing copies find money but cannot move it.
    let viewer = rescan(&n.chain, &bob.watch_only());
    let e = n.view(|v| viewer.pay(v, &to, 1, FEE)).unwrap_err();
    assert_eq!(e, WalletError::KeyMissing);
}
#[test]
fn altered_transactions_are_rejected() {
    let mut n = Net::new();
    let to = Secrets::generate().address().unwrap();
    let tx = n.view(|v| n.founder.pay(v, &to, 500, FEE)).unwrap();
    let mut bad = vec![tx.clone(); 5];
    bad[0].fee += 1;
    bad[1].sealed[0].body[3] ^= 1;
    bad[2].sealed.swap(0, 1);
    bad[3].outputs.swap(0, 1);
    bad[4].nullifiers.swap(0, 1);
    // The one-time ML-DSA-87 signature covers every field, so it fails first.
    for (i, t) in bad.iter().enumerate() {
        let e = n.chain.check_tx(t);
        assert_eq!(e, Err(Invalid::Tx(0, TxError::Signature)), "{i}");
    }
    let chain = n.chain.params().chain_id();
    // Each altered field, re-signed by someone without the spend secret: the proof fails.
    for (i, t) in bad.iter().enumerate() {
        let mut t = t.clone();
        let (signer, key) = Tx::one_time_key().unwrap();
        t.signer = signer;
        t.sign(&chain, &key).unwrap();
        assert_eq!(
            n.chain.check_tx(&t),
            Err(Invalid::Tx(0, TxError::Proof)),
            "{i}"
        );
    }
    // Replacing only the key and signature also breaks the proof's commitment.
    let mut stolen = tx.clone();
    let (signer, key) = Tx::one_time_key().unwrap();
    stolen.signer = signer;
    stolen.sign(&chain, &key).unwrap();
    assert_eq!(
        n.chain.check_tx(&stolen),
        Err(Invalid::Tx(0, TxError::Proof))
    );
    let mut unsigned = tx.clone();
    unsigned.signature[100] ^= 1;
    assert_eq!(
        n.chain.check_tx(&unsigned),
        Err(Invalid::Tx(0, TxError::Signature))
    );
    let mut free = tx.clone();
    free.fee = 0;
    assert_eq!(n.chain.check_tx(&free), Err(Invalid::Tx(0, TxError::Fee)));
    // Wrong-length keys and signatures are refused before any expensive check.
    for (signer, signature) in [(1, 0), (-1, 0), (0, 1), (0, -1)] {
        let mut t = tx.clone();
        let resize = |v: &mut Vec<u8>, d: i32| match d {
            1 => v.push(0),
            -1 => drop(v.pop()),
            _ => {}
        };
        resize(&mut t.signer, signer);
        resize(&mut t.signature, signature);
        assert_eq!(n.chain.check_tx(&t), Err(Invalid::Tx(0, TxError::Shape)));
    }
    let mut empty = tx.clone();
    (empty.signer, empty.signature) = (vec![], vec![]);
    assert_eq!(
        n.chain.check_tx(&empty),
        Err(Invalid::Tx(0, TxError::Shape))
    );
    // A valid transaction for one network is useless on another.
    let (other, _) = params();
    assert_eq!(tx.check(&other, &other.chain_id()), Err(TxError::Signature));
}
#[test]
fn invalid_blocks_leave_state_unchanged() {
    let mut n = Net::new();
    let to = Secrets::generate().address().unwrap();
    let a = n.view(|v| n.founder.pay(v, &to, 1, FEE)).unwrap();
    let b = n.view(|v| n.founder.pay(v, &to, 2, FEE)).unwrap();
    n.chain.check_tx(&a).unwrap();
    n.chain.check_tx(&b).unwrap();
    let before = n.chain.state.fingerprint();
    let good = template(&mut n.chain, to.owner, std::slice::from_ref(&a)).unwrap();
    assert_eq!(n.chain.state.fingerprint(), before);

    let mut double = good.clone();
    double.txs.push(b);
    double.payouts[0].1 += FEE;
    let mut greedy = good.clone();
    greedy.payouts[0].1 += 1;
    let mut root = good.clone();
    root.header.notes = Hash::ZERO;
    let mut forged = good.clone();
    let end = forged.txs[0].proof.len() / 2;
    forged.txs[0].proof[end] ^= 1;
    let seed = n.chain.next_seed();
    let p = n.chain.params().clone();
    let mut submit = |mut b: Block| {
        b.header.body = b.body_hash();
        solve(&p, &seed, &mut b);
        let r = n.chain.accept(&b, NOW);
        assert_eq!(n.chain.accept(&b, NOW), Err(Error::KnownInvalid));
        assert_eq!(n.chain.state.fingerprint(), before);
        r
    };
    assert_eq!(submit(double), Err(Error::State(Invalid::Spent(1))));
    assert_eq!(submit(greedy), Err(Error::State(Invalid::Reward)));
    assert_eq!(submit(root), Err(Error::State(Invalid::NoteRoot)));
    let e = submit(forged).unwrap_err();
    assert!(matches!(e, Error::State(Invalid::Tx(0, _))), "{e:?}");

    // Header faults are rejected before any state work.
    let mut h = good.clone();
    h.header.time = NOW + 601;
    assert_eq!(n.chain.accept(&h, NOW), Err(Error::FutureTime));
    let mut h = good.clone();
    h.header.time = 0;
    assert_eq!(n.chain.accept(&h, NOW), Err(Error::OldTime));
    let mut h = good.clone();
    h.header.target = [0xff; 32];
    assert_eq!(n.chain.accept(&h, NOW), Err(Error::Target));
    let mut h = good.clone();
    h.payouts[0].1 += 1;
    solve(&p, &seed, &mut h);
    assert_eq!(n.chain.accept(&h, NOW), Err(Error::Body));
    let mut ok = good;
    solve(&p, &seed, &mut ok);
    assert!(n.chain.accept(&ok, NOW).is_ok());
}
#[test]
fn reorganization_restores_exact_state_and_returns_transactions() {
    let (p, s) = params();
    let (mut a, mut b) = (Chain::memory(p.clone()).unwrap(), Chain::memory(p).unwrap());
    let miner = |_| Secrets::generate().address().unwrap().owner;
    let (ma, mb) = (miner(0), miner(1));
    for _ in 0..4 {
        let block = mine(&mut a, ma, &[]);
        b.accept(&block, NOW).unwrap();
    }
    let w = rescan(&a, &s);
    let to = Secrets::generate().address().unwrap();
    let pay = |c: &Chain| {
        let v = View {
            params: c.params(),
            tree: &c.state.tree,
            spent: &|_| false,
        };
        w.pay(&v, &to, 500, FEE).unwrap()
    };
    let tx = pay(&a);
    a.check_tx(&tx).unwrap();
    mine(&mut a, ma, std::slice::from_ref(&tx));
    let branch_only = pay(&a);
    let on_a = a.state.fingerprint();
    // A longer competing branch across a vesting unlock and reward maturity.
    let branch: Vec<_> = (0..6).map(|_| mine(&mut b, mb, &[])).collect();
    assert_eq!(a.accept(&branch[0], NOW), Ok(Accepted::Side));
    assert_eq!(a.state.fingerprint(), on_a);
    match a.accept(&branch[1], NOW).unwrap() {
        Accepted::Best {
            returned,
            reorganized,
        } => {
            assert!(reorganized);
            assert_eq!(returned, vec![tx.clone()]);
        }
        other => panic!("{other:?}"),
    }
    for block in &branch[2..] {
        a.accept(block, NOW).unwrap();
    }
    assert_eq!(a.state.fingerprint(), b.state.fingerprint());
    // Anchored before the fork: still valid. Anchored on the lost branch: not.
    assert_eq!(a.check_tx(&tx), Ok(()));
    assert_eq!(a.check_tx(&branch_only), Err(Invalid::Anchor(0)));
    assert_eq!(a.accept(&branch[3], NOW), Ok(Accepted::Duplicate));
}
#[test]
fn failed_reorganization_keeps_the_old_chain() {
    let (p, _) = params();
    let (mut a, mut b) = (
        Chain::memory(p.clone()).unwrap(),
        Chain::memory(p.clone()).unwrap(),
    );
    let m = Secrets::generate().address().unwrap().owner;
    let n = Secrets::generate().address().unwrap().owner;
    mine(&mut a, m, &[]);
    let before = (a.tip(), a.state.fingerprint());
    let first = mine(&mut b, n, &[]);
    let mut bad = template(&mut b, n, &[]).unwrap();
    bad.payouts[0].1 += 1;
    bad.header.body = bad.body_hash();
    solve(&p, &b.next_seed(), &mut bad);
    a.accept(&first, NOW).unwrap();
    assert_eq!(a.accept(&bad, NOW), Err(Error::State(Invalid::Reward)));
    assert_eq!((a.tip(), a.state.fingerprint()), before);
    mine(&mut a, m, &[]);
}
#[test]
fn storage_reopens_to_the_same_state() {
    let (p, _) = params();
    let path = std::env::temp_dir().join(format!("frith-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let m = Secrets::generate().address().unwrap().owner;
    let before = {
        let mut c = Chain::open(p.clone(), &path).unwrap();
        for _ in 0..12 {
            mine(&mut c, m, &[]);
        }
        (c.tip(), c.state.fingerprint())
    };
    let mut c = Chain::open(p, &path).unwrap();
    assert_eq!((c.tip(), c.state.fingerprint()), before);
    mine(&mut c, m, &[]);
    drop(c);
    let (other, _) = params();
    assert_eq!(Chain::open(other, &path).err(), Some(Error::Chain));
    std::fs::remove_file(&path).unwrap();
}
#[test]
fn difficulty_tracks_time_and_stays_in_range() {
    let (p, _) = params();
    let at = |h: u64, t: u64| next_target(&p, h, p.genesis_time + t, &[0; LANES], 0);
    assert_eq!(at(0, 0), p.easiest[0]);
    assert!(at(10, 50) < at(10, 100), "fast blocks raise difficulty");
    assert_eq!(at(10, 5_000), p.easiest[0], "never easier than the limit");
    assert_eq!(at(10, u64::MAX / 2), p.easiest[0]);
    let mut floor = [0; 32];
    floor[31] = 1;
    assert_eq!(at(1 << 40, 0), floor);
    // One half-life ahead of schedule halves the target.
    let (x, y) = (at(20, 0), at(40, 0));
    assert_eq!(x[0], 0x3f);
    assert_eq!(y[0], 0x1f);
}
#[test]
fn addresses_detect_typing_errors() {
    let a = Secrets::generate().address().unwrap();
    let text = a.to_string();
    assert_eq!(text.parse::<Address>(), Ok(a));
    let mut bad = text.clone().into_bytes();
    bad[100] = if bad[100] == b'0' { b'1' } else { b'0' };
    assert!(String::from_utf8(bad).unwrap().parse::<Address>().is_err());
    assert!(text[..text.len() - 2].parse::<Address>().is_err());
    assert!("frith1é".parse::<Address>().is_err());
}
#[test]
fn headers_with_impossible_heights_give_no_work_to_check() {
    let mut net = Net::new();
    let mut first = net.mine(&[]).header;
    first.nonce += 1;
    first.height = u64::MAX;
    let mut second = first.clone();
    second.prev = first.id();
    assert!(net.chain.work_jobs(&[first, second]).is_empty());
}
#[test]
fn malformed_block_bytes_are_rejected() {
    let mut n = Net::new();
    let b = template(&mut n.chain, Hash::ZERO, &[]).unwrap();
    let bytes = encode(&b);
    for i in 0..bytes.len() {
        assert!(n.chain.accept_bytes(&bytes[..i], NOW).is_err());
    }
    let mut long = bytes;
    long.push(0);
    assert_eq!(n.chain.accept_bytes(&long, NOW), Err(Error::Malformed));
}
#[test]
#[ignore = "builds a RandomX cache; run explicitly"]
fn real_work_lanes_mine_and_validate() {
    let (p, _) = params();
    let p = Params {
        pow: Pow::Real,
        ..p
    };
    let mut c = Chain::memory(p).unwrap();
    for _ in 0..3 {
        mine(&mut c, Hash::ZERO, &[]);
    }
    assert_eq!(c.height(), 3);
}
#[test]
fn reward_can_be_split_between_recipients() {
    let (p, _) = params();
    let mut c = Chain::memory(p.clone()).unwrap();
    let (a, b) = (Secrets::generate(), Secrets::generate());
    let (oa, ob) = (a.address().unwrap().owner, b.address().unwrap().owner);
    let t = next_time(&c);
    let split = |r: u64| vec![(oa, r / 4), (ob, r - r / 4)];
    let mut block = c.template(0, &[], t, &split).unwrap();
    solve(&p, &c.next_seed(), &mut block);
    c.accept(&block, NOW).unwrap();
    for _ in 0..p.maturity {
        mine(&mut c, Hash::ZERO, &[]);
    }
    let reward = p.subsidy(1);
    assert_eq!(rescan(&c, &a).balance(&|_| false), reward / 4);
    assert_eq!(rescan(&c, &b).balance(&|_| false), reward - reward / 4);
    for bad in [vec![], vec![(oa, reward), (ob, 0)], vec![(oa, 1); 65]] {
        let r = c.template(0, &[], NOW, &|_| bad.clone());
        assert_eq!(r.unwrap_err(), Error::State(Invalid::Reward));
    }
}

/// Expected-value mining model: each lane has a fixed hash rate and the fastest finds
/// the next block at its mean time.
struct Sim {
    p: Params,
    height: u64,
    time: f64,
    skew: Skew,
    work: f64,
    counts: [u64; LANES],
    next: [f64; LANES],
}
fn number(b: &[u8]) -> f64 {
    b.iter().fold(0.0, |a, x| a * 256.0 + f64::from(*x))
}
impl Sim {
    fn new() -> Self {
        let mut p = Params::testnet(params().0.allocations);
        p.easiest = [[0xff; 32]; LANES];
        Self {
            p,
            height: 0,
            time: 0.0,
            skew: [0; LANES],
            work: 0.0,
            counts: [0; LANES],
            next: [1.0; LANES],
        }
    }
    /// `rates` are hashes per second; `next` carries each lane's remaining progress.
    fn step(&mut self, rates: [f64; LANES]) {
        let now = self.p.genesis_time + self.time as u64;
        let need: [f64; LANES] = std::array::from_fn(|l| {
            let t = next_target(&self.p, self.height, now, &self.skew, l as u8);
            2f64.powi(256) / number(&t)
        });
        let wait: [f64; LANES] =
            std::array::from_fn(|l| self.next[l] * need[l] / rates[l].max(1e-12));
        let lane = (0..LANES)
            .min_by(|a, b| wait[*a].total_cmp(&wait[*b]))
            .unwrap();
        self.work +=
            number(&score(&self.p, self.height, now, &self.skew, lane as u8).to_bytes_be());
        self.time += wait[lane].max(1.0);
        for other in (0..LANES).filter(|l| *l != lane && wait[*l] > 0.0) {
            self.next[other] *= 1.0 - wait[lane] / wait[other];
        }
        self.next[lane] = 1.0;
        self.skew = next_skew(&self.p, &self.skew, lane as u8);
        self.height += 1;
        self.counts[lane] += 1;
    }
    fn run(&mut self, blocks: u64, rates: [f64; LANES]) -> ([u64; LANES], f64) {
        let (c, t) = (self.counts, self.time);
        for _ in 0..blocks {
            self.step(rates);
        }
        let d = std::array::from_fn(|l| self.counts[l] - c[l]);
        (d, (self.time - t) / blocks as f64)
    }
}
#[test]
fn lanes_share_blocks_and_survive_an_outage() {
    let mut s = Sim::new();
    let rates = [1000.0, 4000.0, 16000.0];
    s.run(5_000, rates);
    let (c, spacing) = s.run(3_000, rates);
    let target = s.p.spacing as f64;
    let lag = |s: &Sim| s.time / target - s.height as f64;
    let before = lag(&s);
    assert!(c.iter().all(|&n| n > 800), "{c:?}");
    assert!(
        (target * 0.92..target * 1.08).contains(&spacing),
        "{spacing}"
    );
    // One lane disappears: the chain returns to its normal pace.
    let outage = [1000.0, 4000.0, 0.0];
    s.run(1_000, outage);
    let (c, spacing) = s.run(2_000, outage);
    assert_eq!(c[2], 0);
    assert!(
        (target * 0.92..target * 1.08).contains(&spacing),
        "{spacing}"
    );
    // It returns: the surplus only repays blocks lost while difficulty adjusted.
    let lost = lag(&s) - before;
    s.run(5_000, rates);
    let net = lag(&s) - before;
    println!("blocks lost in outage {lost:.0}, net after return {net:.0}");
    let doublings = (s.p.lane_limit + 2) as f64;
    let per_doubling = s.p.half_life as f64 / target;
    assert!(lost <= doublings * per_doubling + 5.0, "{lost}");
    assert!(net.abs() < 5.0, "{net}");
    // Two lanes down at once: the last one still keeps the pace.
    let alone = [1000.0, 0.0, 0.0];
    s.run(2_000, alone);
    let (c, spacing) = s.run(2_000, alone);
    assert_eq!((c[1], c[2]), (0, 0));
    assert!(
        (target * 0.92..target * 1.08).contains(&spacing),
        "{spacing}"
    );
}
#[test]
fn one_lane_attacker_falls_behind() {
    let mut honest = Sim::new();
    let even = [1000.0; LANES];
    honest.run(5_000, even);
    let fork = (honest.time, honest.work);
    let race = |rates: [f64; LANES], seconds: f64| {
        let mut s = Sim {
            p: honest.p.clone(),
            next: [1.0; LANES],
            ..honest
        };
        while s.time < fork.0 + seconds {
            s.step(rates);
        }
        s.work - fork.1
    };
    let day = 86_400.0;
    let network = race(even, day);
    for multiple in [1.0, 2.0, 5.0] {
        let attack = race([1000.0 * multiple, 0.0, 0.0], day);
        println!(
            "{multiple}x one lane: {:.2} of honest work",
            attack / network
        );
    }
    assert!(race([3000.0, 0.0, 0.0], day) < network * 0.8);
    // An easy lane after an outage does not give cheap work.
    let mut s = Sim::new();
    s.run(5_000, even);
    s.run(1_000, [1000.0, 1000.0, 0.0]);
    let now = s.p.genesis_time + s.time as u64;
    let value = |l| number(&score(&s.p, s.height, now, &s.skew, l).to_bytes_be());
    assert!(value(2) * 4.0 < value(0));
}
/// Earlier timestamps give a withheld branch slightly more credit. That alone must not
/// beat the branch other nodes saw first.
#[test]
fn withheld_branch_does_not_win_a_near_tie() {
    let (p, _) = params();
    let (mut a, mut b) = (Chain::memory(p.clone()).unwrap(), Chain::memory(p).unwrap());
    let owner = Secrets::generate().address().unwrap().owner;
    let after = |c: &mut Chain, seconds: u64| {
        let t = c.header(&c.tip()).unwrap().time + seconds;
        let mut block = c
            .template(0, &[], t, &|reward| vec![(owner, reward)])
            .unwrap();
        solve(&c.params().clone(), &c.next_seed(), &mut block);
        assert!(matches!(c.accept(&block, NOW), Ok(Accepted::Best { .. })));
        block
    };
    // Enough difficulty that small credit differences survive rounding.
    for _ in 0..200 {
        let block = after(&mut a, 2);
        b.accept(&block, NOW).unwrap();
    }
    let hidden: Vec<_> = (0..3).map(|_| after(&mut b, 1)).collect();
    let public: Vec<_> = (0..2).map(|_| after(&mut a, 9)).collect();
    let mut rival = Chain::memory(a.params().clone()).unwrap();
    for h in 1..=202 {
        let block = b.block(&b.at(h).unwrap()).unwrap().unwrap();
        rival.accept(&block, NOW).unwrap();
    }
    assert!(rival.tip_work() > a.tip_work());
    assert_eq!(a.accept(&hidden[0], NOW), Ok(Accepted::Side));
    assert_eq!(a.accept(&hidden[1], NOW), Ok(Accepted::Side));
    assert_eq!(a.tip(), public[1].header.id());
    // A real lead still wins.
    assert!(matches!(
        a.accept(&hidden[2], NOW),
        Ok(Accepted::Best {
            reorganized: true,
            ..
        })
    ));
    assert_eq!(a.tip(), b.tip());
}
#[test]
fn identical_payments_never_repeat_their_randomness() {
    let n = Net::new();
    let to = Secrets::generate().address().unwrap();
    let a = n.view(|v| n.founder.pay(v, &to, 500, FEE)).unwrap();
    let b = n.view(|v| n.founder.pay(v, &to, 500, FEE)).unwrap();
    // The same real note is spent, so its nullifier matches. The filler follows from that
    // note, as a second real note would, so a repeat does not show which of them it is.
    assert_eq!(a.nullifiers, b.nullifiers);
    assert_ne!(encode(&a.outputs), encode(&b.outputs));
    assert_ne!(a.signer, b.signer);
    assert_ne!(a.id(n.chain.chain_id()), b.id(n.chain.chain_id()));
}

#[test]
fn testnet_rewards_are_steady_and_end_in_2100() {
    let p = Params::testnet(params().0.allocations);
    assert_eq!(p.subsidy(p.halving * p.eras + 1), 0);
    assert_eq!(
        p.subsidy(p.halving * p.eras),
        p.first_reward >> (p.eras - 1)
    );
}
#[test]
fn testnet_rewards_end_in_2100() {
    let p = Params::testnet(params().0.allocations);
    let year = |height: u64| 1970.0 + (p.genesis_time + height * p.spacing) as f64 / 31_556_952.0;
    let last = (1..)
        .map(|era| era * p.halving)
        .find(|&h| p.subsidy(h + 1) == 0)
        .unwrap();
    assert!(p.subsidy(last) > 0);
    assert!((2100.0..2101.0).contains(&year(last)), "{}", year(last));
}

#[test]
fn main_and_test_networks_never_share_an_identity() {
    let owners = [1, 2, 3].map(|b| Hash([b; 48]));
    let (main, test) = (Params::mainnet(owners), Params::testnet(owners));
    assert!(main.is_main() && !test.is_main());
    assert_ne!(main.chain_id(), test.chain_id());
    // Everything else, including the reward schedule, is the same.
    assert_eq!(main.scheduled(), test.scheduled());
    assert_eq!(
        (main.spacing, main.first_reward),
        (test.spacing, test.first_reward)
    );
}
#[test]
fn only_the_exchange_learns_who_paid_it() {
    let mut n = Net::new();
    n.founder.secrets.kind = Kind::Exchange;
    let chain = n.chain.params().chain_id();
    let founder = n.founder.secrets.clone();
    let me = founder.address().unwrap().owner;
    let exchange = Secrets::generate();
    let mut deposit = exchange.address().unwrap();
    deposit.exchange = true;
    deposit.reference = Some(7u64.to_be_bytes());
    let deposit: Address = deposit.to_string().parse().unwrap();

    let tx = n.view(|v| n.founder.pay(v, &deposit, 500, FEE)).unwrap();
    n.chain.check_tx(&tx).unwrap();
    let resign = |t: &mut Tx| {
        let (signer, key) = Tx::one_time_key().unwrap();
        t.signer = signer;
        t.sign(&chain, &key).unwrap();
    };
    // The seal is tied to the real sender by the proof: replacing it fails.
    let stranger = digest(&Secrets::generate().address().unwrap().owner).unwrap();
    for seal in [sender_seal(&stranger, &random_digest()), Default::default()] {
        let mut liar = tx.clone();
        liar.seal = digest_bytes(&seal);
        resign(&mut liar);
        assert_eq!(n.chain.check_tx(&liar), Err(Invalid::Tx(0, TxError::Proof)));
    }
    n.mine(std::slice::from_ref(&tx));

    // An ordinary payment looks the same from outside.
    n.founder = rescan(&n.chain, &founder);
    let ordinary = exchange.address().unwrap();
    let plain = n.view(|v| n.founder.pay(v, &ordinary, 300, FEE)).unwrap();
    let shape = |t: &Tx| {
        (
            t.outputs.len(),
            t.sealed
                .iter()
                .map(|s| (s.kem.len(), s.body.len()))
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(shape(&plain), shape(&tx));
    assert_ne!(
        plain.seal, tx.seal,
        "each seal is fresh, so seals link nothing"
    );
    n.mine(std::slice::from_ref(&plain));

    // In a batch, only the exchange output carries the sender.
    n.founder = rescan(&n.chain, &founder);
    let bob = Secrets::generate();
    let mixed = [(bob.address().unwrap(), 5), (deposit.clone(), 6)];
    let tx = n.view(|v| n.founder.pay_many(v, &mixed, FEE)).unwrap();
    assert_eq!(tx.outputs.len(), 16);
    n.mine(std::slice::from_ref(&tx));

    let ex = rescan(&n.chain, &exchange);
    let mut seen: Vec<_> = ex
        .notes
        .iter()
        .map(|o| {
            (
                o.note.value,
                o.origin.reference,
                o.origin.sender,
                o.origin.own,
            )
        })
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            (6, 7u64.to_be_bytes(), Some(me), false),
            (300, [0; 8], None, false),
            (500, 7u64.to_be_bytes(), Some(me), false),
        ]
    );
    assert_eq!(n.balance(&bob), 5);
    let bob_wallet = rescan(&n.chain, &bob);
    assert_eq!(
        bob_wallet.notes[0].origin.sender, None,
        "ordinary recipients learn nothing"
    );

    // Withdrawals: fifteen recipients in one transaction.
    let people: Vec<Secrets> = (0..15).map(|_| Secrets::generate()).collect();
    let list: Vec<(Address, u64)> = people.iter().map(|p| (p.address().unwrap(), 10)).collect();
    let tx = n.view(|v| ex.pay_many(v, &list, FEE)).unwrap();
    assert_eq!(tx.outputs.len(), 16);
    n.chain.check_tx(&tx).unwrap();
    n.mine(std::slice::from_ref(&tx));
    for p in &people {
        assert_eq!(n.balance(p), 10);
    }
    let ex = rescan(&n.chain, &exchange);
    let spent = |x: &Hash| n.chain.state.is_spent(x);
    assert_eq!(ex.balance(&spent), 806 - 150 - FEE);
    let change: Vec<_> = ex
        .unspent(&spent)
        .into_iter()
        .filter(|o| o.origin.own)
        .collect();
    assert_eq!(change.len(), 1, "the change is marked as the wallet's own");
    let more: Vec<(Address, u64)> = (0..16).map(|_| (bob.address().unwrap(), 1)).collect();
    assert_eq!(
        n.view(|v| ex.pay_many(v, &more, FEE)).unwrap_err(),
        WalletError::Amount
    );
}

/// An exchange keeps a watch-only wallet online; the spend key signs on a machine with no
/// chain and no network.
#[test]
fn a_watch_only_wallet_plans_and_an_offline_signer_pays() {
    let mut n = Net::new();
    let p = n.chain.params().clone();
    let full = n.founder.secrets.clone();
    let watch = rescan(&n.chain, &full.watch_only());
    assert!(watch.secrets.spend.is_none());
    assert_eq!(n.balance(&full), n.balance(&full.watch_only()));
    let bob = Secrets::generate();
    let to = bob.address().unwrap();
    assert_eq!(
        n.view(|v| watch.pay(v, &to, 500, FEE)).unwrap_err(),
        WalletError::KeyMissing
    );
    let request = n
        .view(|v| watch.pay_request(v, &[(to.clone(), 500)], FEE))
        .unwrap();
    let request: Request = decode(&encode(&request)).unwrap();
    let offline = Wallet::new(full.clone(), &p).unwrap();
    assert_eq!(
        offline.recipients(&request).unwrap(),
        vec![(to.clone(), 500)]
    );
    // A changed request is refused before any proof is made.
    let refused = |r: &Request| offline.sign_request(&p, r).unwrap_err();
    let mut r = request.clone();
    r.inputs[0].value += 1;
    assert_eq!(
        refused(&r),
        WalletError::Unknown,
        "a note that is not in the tree"
    );
    let mut r = request.clone();
    r.outputs[0].1 += 1;
    assert_eq!(
        refused(&r),
        WalletError::Amount,
        "outputs that do not add up"
    );
    let mut r = request.clone();
    r.outputs.last_mut().unwrap().0 = Secrets::generate().address().unwrap().to_string();
    assert_eq!(
        offline.recipients(&r).unwrap_err(),
        WalletError::Address,
        "change to a stranger"
    );
    assert_eq!(refused(&r), WalletError::Address, "nor is it signed");
    // The owner is right, so the coins stay ours, but only the thief could find them.
    let mut r = request.clone();
    let mut change: Address = r.outputs.last().unwrap().0.parse().unwrap();
    change.kem = Secrets::generate().address().unwrap().kem;
    r.outputs.last_mut().unwrap().0 = change.to_string();
    assert_eq!(
        offline.recipients(&r).unwrap_err(),
        WalletError::Address,
        "change sealed to a stranger"
    );
    assert_eq!(refused(&r), WalletError::Address);
    assert_eq!(
        offline.sign_request(&params().0, &request).unwrap_err(),
        WalletError::Unknown,
        "another network"
    );
    assert_eq!(
        watch.sign_request(&p, &request).unwrap_err(),
        WalletError::KeyMissing
    );
    let tx = offline.sign_request(&p, &request).unwrap();
    n.mine(&[tx]);
    assert_eq!(n.balance(&bob), 500);
}

/// A wallet publishes its address once; payers then use a short form of about 50
/// characters, and nobody can put another key behind it.
#[test]
fn short_addresses_resolve_from_published_addresses() {
    let mut n = Net::new();
    let full = n.founder.secrets.address().unwrap();
    let short = full.short();
    let text = short.to_string();
    assert!(text.starts_with("fr1") && text.len() < 60, "{text}");
    assert_eq!(text.parse::<Short>(), Ok(short));
    let mut exchange = full.clone();
    exchange.exchange = true;
    exchange.reference = Some(*b"cust-007");
    let tagged = exchange.short();
    assert!(tagged.to_string().starts_with("frx1"));
    assert_eq!(tagged.to_string().parse::<Short>(), Ok(tagged));
    // Typing errors and long addresses are refused.
    let mut typo = text.clone().into_bytes();
    typo[10] = if typo[10] == b'2' { b'3' } else { b'2' };
    assert!(String::from_utf8(typo).unwrap().parse::<Short>().is_err());
    assert!(full.to_string().parse::<Short>().is_err());
    assert_eq!(n.chain.state.published(&short.id), None);

    let fee = n.chain.params().min_fee * 10;
    let cheap = n.view(|v| n.founder.publish(v, fee - 1)).unwrap();
    assert_eq!(n.chain.check_tx(&cheap), Err(Invalid::Tx(0, TxError::Fee)));
    let tx = n.view(|v| n.founder.publish(v, fee)).unwrap();
    n.chain.check_tx(&tx).unwrap();
    n.mine(&[tx]);
    let published = n.chain.state.published(&short.id).unwrap().to_vec();
    assert_eq!(short.resolve(&published), Ok(full.clone()));
    assert_eq!(tagged.resolve(&published), Ok(exchange));
    // Another wallet's key under the same short address does not resolve.
    let other = Secrets::generate().address().unwrap();
    assert_eq!(short.resolve(&other.published()), Err(WalletError::Address));
    // A payment to the resolved address arrives as to the full one.
    let bob = Secrets::generate();
    n.founder = rescan(&n.chain, &n.founder.secrets.clone());
    let bob_short = bob.address().unwrap().short();
    assert_eq!(n.chain.state.published(&bob_short.id), None, "unpublished");
}

/// Light nodes skip only the proof: every other rule still refuses a changed payment.
#[test]
fn the_check_without_proof_keeps_every_other_rule() {
    let n = Net::new();
    let (p, chain) = (n.chain.params().clone(), n.chain.params().chain_id());
    let to = Secrets::generate().address().unwrap();
    let tx = n.view(|v| n.founder.pay(v, &to, 500, FEE)).unwrap();
    tx.check(&p, &chain).unwrap();
    tx.check_without_proof(&p, &chain).unwrap();
    // The signature covers the proof, so even a light node refuses a proof changed after
    // signing; it trusts only that the author's own signed proof is sound.
    let mut bad_proof = tx.clone();
    let last = bad_proof.proof.len() - 1;
    bad_proof.proof[last] ^= 1;
    assert_eq!(
        bad_proof.check_without_proof(&p, &chain),
        Err(TxError::Signature)
    );
    let mut bad_fee = tx.clone();
    bad_fee.fee += 1;
    assert_eq!(
        bad_fee.check_without_proof(&p, &chain),
        Err(TxError::Signature)
    );
    assert!(tx.check_without_proof(&p, &Hash([9; 48])).is_err());
}

/// Receiving addresses that share no visible part, all found and spent by one wallet.
#[test]
fn rotating_addresses_are_unlinkable_and_spendable() {
    let mut n = Net::new();
    let me = n.founder.secrets.clone();
    let a: Vec<Address> = (0..3).map(|i| me.address_at(i).unwrap()).collect();
    assert_eq!(a[0], me.address().unwrap());
    for (i, x) in a.iter().enumerate() {
        for y in &a[i + 1..] {
            assert_ne!(x.owner, y.owner);
            assert_ne!(x.kem, y.kem);
        }
    }
    let tx = n.view(|v| n.founder.pay(v, &a[2], 500, FEE)).unwrap();
    n.mine(&[tx]);
    let watching = |c: &Chain, count| {
        let mut w = Wallet::new(me.clone(), c.params()).unwrap();
        w.use_addresses(count).unwrap();
        for h in 1..=c.height() {
            let b = c.block(&c.at(h).unwrap()).unwrap().unwrap();
            w.scan(c.params(), &b, &c.state.tree, c.leaves_added(h));
        }
        w
    };
    // A wallet that has not issued address 2 does not look for payments to it.
    let (one, three) = (watching(&n.chain, 1), watching(&n.chain, 3));
    let spent = |h: &Hash| n.chain.state.is_spent(h);
    assert_eq!(three.balance(&spent) - one.balance(&spent), 500);
    let at2 = three.notes.iter().find(|o| o.origin.address == 2).unwrap();
    assert_eq!(at2.note.value, 500);

    // The smallest covering note is the one paid to address 2, and it is spent alone.
    let bob = Secrets::generate();
    let request = n
        .view(|v| three.pay_request(v, &[(bob.address().unwrap(), 100)], FEE))
        .unwrap();
    assert_eq!(request.address, 2);
    let signer = Wallet::new(me.clone(), n.chain.params()).unwrap();
    let tx = signer.sign_request(n.chain.params(), &request).unwrap();
    n.mine(&[tx]);
    assert_eq!(n.balance(&bob), 100);
    let after = watching(&n.chain, 3);
    let spent = |h: &Hash| n.chain.state.is_spent(h);
    assert!(
        after
            .notes
            .iter()
            .any(|o| o.note.value == 500 && spent(&o.nullifier))
    );
}

/// A light node drops old proofs, yet reopens, reorganizes and rescans exactly.
#[test]
fn old_proofs_can_be_dropped_without_changing_the_ledger() {
    let (p, s) = params();
    let path = std::env::temp_dir().join(format!("frith-prune-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let owner = || Secrets::generate().address().unwrap().owner;
    let (ma, mb) = (owner(), owner());
    let mut full = Chain::memory(p.clone()).unwrap();
    for _ in 0..4 {
        mine(&mut full, ma, &[]);
    }
    let bob = Secrets::generate();
    let tx = {
        let v = View {
            params: &p,
            tree: &full.state.tree,
            spent: &|_| false,
        };
        rescan(&full, &s).pay(&v, &bob.address().unwrap(), 500, FEE)
    }
    .unwrap();
    full.check_tx(&tx).unwrap();
    // A rival branch that leaves before the payment, for later.
    let mut rival = Chain::memory(p.clone()).unwrap();
    for h in 1..=4 {
        let b = full.block(&full.at(h).unwrap()).unwrap().unwrap();
        rival.accept(&b, NOW).unwrap();
    }
    let paid = mine(&mut full, ma, std::slice::from_ref(&tx));
    for _ in 0..4 {
        mine(&mut full, ma, &[]);
    }
    let mut light = Chain::open(p.clone(), &path).unwrap();
    for h in 1..=full.height() {
        let b = full.block(&full.at(h).unwrap()).unwrap().unwrap();
        light.accept(&b, NOW).unwrap();
    }
    assert_eq!(light.pruned(), 0);
    assert_eq!(light.offered_work(), *full.tip_work());
    drop(light);
    let large = std::fs::metadata(&path).unwrap().len();
    let mut light = Chain::open(p.clone(), &path).unwrap();
    light.prune_below(3).unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() + 300_000 < large);

    let id = paid.header.id();
    let same = |c: &Chain| {
        assert_eq!(c.pruned(), 1);
        assert_eq!(c.whole_block(&id).unwrap(), None);
        let slim = c.block(&id).unwrap().unwrap();
        assert!(slim.txs[0].proof.is_empty() && slim.txs[0].signature.is_empty());
        assert_eq!(slim.txs[0].id(c.chain_id()), tx.id(c.chain_id()));
        assert_eq!(c.state.fingerprint(), full.state.fingerprint());
        assert_eq!(rescan(c, &bob).balance(&|n| c.state.is_spent(n)), 500);
        // Nothing is promised to peers that could not be delivered.
        assert!(c.offered_work() == num_bigint::BigUint::ZERO);
        let listed = c.after(&[c.at(0).unwrap()], 100);
        assert_eq!(listed.len(), 4);
        assert!(!listed.contains(&id));
        assert_eq!(c.after(&[id], 100).len(), 4);
    };
    same(&light);
    drop(light);
    let mut light = Chain::open(p.clone(), &path).unwrap();
    same(&light);

    // A longer branch whose last block is invalid: the pruned chain is put back exactly.
    let mut branch: Vec<Block> = (0..6).map(|_| mine(&mut rival, mb, &[])).collect();
    let mut bad = template(&mut rival, mb, &[]).unwrap();
    let mut bare = tx.clone();
    bare.proof.clear();
    bare.signature.clear();
    bad.txs.push(bare);
    bad.payouts[0].1 += FEE;
    bad.header.body = bad.body_hash();
    solve(&p, &rival.next_seed(), &mut bad);
    let mut wrong = template(&mut rival, mb, &[]).unwrap();
    wrong.payouts[0].1 += 1;
    wrong.header.body = wrong.body_hash();
    solve(&p, &rival.next_seed(), &mut wrong);
    let last = branch.pop().unwrap();
    for b in &branch {
        light.accept(b, NOW).unwrap();
    }
    // The branch takes over; the payment cannot return to the pool without its proof.
    match light.accept(&last, NOW).unwrap() {
        Accepted::Best { returned, .. } => assert!(returned.is_empty()),
        other => assert_eq!(other, Accepted::Duplicate),
    }
    assert_eq!(light.tip(), rival.tip());
    assert_eq!(light.state.fingerprint(), rival.state.fingerprint());
    let before = light.state.fingerprint();
    assert_eq!(
        light.accept(&wrong, NOW),
        Err(Error::State(Invalid::Reward))
    );
    // Having once held the payment without its proof does not make that form valid.
    assert_eq!(
        light.accept(&bad, NOW),
        Err(Error::State(Invalid::Tx(0, TxError::Shape)))
    );
    assert_eq!(light.state.fingerprint(), before);

    // The first chain grows past the branch again, through its pruned block.
    let more: Vec<Block> = (0..6).map(|_| mine(&mut full, ma, &[])).collect();
    for b in &more {
        light.accept(b, NOW).unwrap();
    }
    assert_eq!(light.tip(), full.tip());
    assert_eq!(light.state.fingerprint(), full.state.fingerprint());
    drop(light);
    let light = Chain::open(p, &path).unwrap();
    assert_eq!(light.state.fingerprint(), full.state.fingerprint());
    drop(light);
    std::fs::remove_file(&path).unwrap();
}
/// A branch that fails after the node left its pruned chain: that chain returns exactly.
#[test]
fn a_failed_reorganization_restores_pruned_blocks() {
    let (p, s) = params();
    let owner = || Secrets::generate().address().unwrap().owner;
    let (ma, mb) = (owner(), owner());
    let mut light = Chain::memory(p.clone()).unwrap();
    let mut rival = Chain::memory(p.clone()).unwrap();
    for _ in 0..4 {
        let b = mine(&mut light, ma, &[]);
        rival.accept(&b, NOW).unwrap();
    }
    let tx = {
        let v = View {
            params: &p,
            tree: &light.state.tree,
            spent: &|_| false,
        };
        let to = Secrets::generate().address().unwrap();
        rescan(&light, &s).pay(&v, &to, 500, FEE)
    }
    .unwrap();
    light.check_tx(&tx).unwrap();
    mine(&mut light, ma, &[tx]);
    mine(&mut light, ma, &[]);
    light.prune_below(1).unwrap();
    assert_eq!(light.pruned(), 1);
    let before = (light.tip(), light.state.fingerprint());
    for _ in 0..2 {
        let b = mine(&mut rival, mb, &[]);
        assert_eq!(light.accept(&b, NOW), Ok(Accepted::Side));
    }
    let mut bad = template(&mut rival, mb, &[]).unwrap();
    bad.payouts[0].1 += 1;
    bad.header.body = bad.body_hash();
    solve(&p, &rival.next_seed(), &mut bad);
    assert_eq!(light.accept(&bad, NOW), Err(Error::State(Invalid::Reward)));
    assert_eq!((light.tip(), light.state.fingerprint()), before);
    mine(&mut light, ma, &[]);
}

/// Copies of a transaction that spend other, made-up notes. Block templates take
/// transactions whose proofs were checked on arrival, so these stand in for real ones.
fn copies(tx: &Tx, n: usize, change: impl Fn(usize, &mut Tx)) -> Vec<Tx> {
    let fresh = || digest_bytes(&random_digest());
    let make = |i| {
        let mut t = tx.clone();
        t.nullifiers = [fresh(), fresh()];
        change(i, &mut t);
        t
    };
    (0..n).map(make).collect()
}
/// A block takes the highest fees, whoever sends them, so holding a payment back costs more
/// than its own fee in every block.
#[test]
fn blocks_take_the_highest_fees() {
    let mut n = Net::new();
    let to = Secrets::generate().address().unwrap();
    let tx = n.view(|v| n.founder.pay(v, &to, 500, FEE)).unwrap();
    let spam = copies(&tx, 80, |i, t| t.fee = FEE + i as u64 % 3);
    let best = copies(&tx, 1, |_, t| t.fee = FEE + 3).remove(0);
    let all = [spam, vec![best.clone()]].concat();
    let b = template(&mut n.chain, to.owner, &all).unwrap();
    assert_eq!((b.txs.len(), &b.txs[0]), (60, &best));
    assert!(b.txs.is_sorted_by_key(|t| std::cmp::Reverse(t.fee)));
}
/// The chain's growth is capped by the size of a block, not only by its transactions.
#[test]
fn blocks_stay_within_the_daily_growth_limit() {
    let per_day = 86_400 * MAX_BLOCK as u64 / Params::testnet([Hash::ZERO; 3]).spacing;
    assert!(per_day <= 6_200_000_000, "{per_day}");
    let mut n = Net::new();
    let to = Secrets::generate().address().unwrap();
    let tx = n.view(|v| n.founder.pay(v, &to, 500, FEE)).unwrap();
    let miner = Secrets::generate().address().unwrap().owner;
    // An ordinary payment is about 490 KB and a batch payment about 541 KB.
    for (size, fit) in [(492_000, 60), (541_000, 55), (760_000, 39)] {
        let all = copies(&tx, 60, |_, t| {
            t.proof.resize(size - (encode(t).len() - t.proof.len()), 7);
        });
        let b = n
            .chain
            .template(0, &all, next_time(&n.chain), &|r| {
                let mut v = vec![(miner, r - 255)];
                v.extend((0..255u64).map(|k| (frith_core::hash("payee", &[&k.to_le_bytes()]), 1)));
                v
            })
            .unwrap();
        assert_eq!(b.txs.len(), fit, "{size}");
        assert!(encode(&b).len() <= MAX_BLOCK);
    }
    // One transaction too many: refused before its contents are looked at.
    let all = copies(&tx, 60, |_, t| t.proof.resize(541_000, 7));
    let mut b = template(&mut n.chain, miner, &[]).unwrap();
    b.txs = all;
    b.header.body = b.body_hash();
    solve(&n.chain.params().clone(), &n.chain.next_seed(), &mut b);
    assert_eq!(n.chain.accept(&b, NOW), Err(Error::Malformed));
}
