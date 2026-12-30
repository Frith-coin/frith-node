//! Hashing, the pool worker and the non-custodial pool protocol.
//!
//! A pool cannot hold or redirect a miner's money: the block itself pays every worker,
//! and a worker checks the fee and its own payout in each job before hashing it. Anyone
//! may host a pool that speaks this protocol; see docs/POOL_PROTOCOL.md.
use crate::{
    channel,
    ledger::{Event, Handle},
    registry::{self, Change, SignedPolicy},
    transport::{PeerAddr, Stream, Transport},
};
use frith_core::{
    Hash, Target, decode, encode,
    params::{LANES, MAX_PAYOUTS, Pow},
    pow::{Hasher, autolykos_message, ease, share_part, weight},
    tx::{Header, body_hash},
};
#[cfg(windows)]
pub use frith_randomx::large_pages;
use frith_randomx::{Dataset, Vm};
use serde::{Deserialize, Serialize};
use std::{
    io::{Error, ErrorKind, Result},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};

/// Most servers one pool identity may name.
pub const MAX_SERVERS: usize = 16;
/// Whether `servers` is a usable list of addresses for the pool with identity `pool`.
pub fn servers_ok(pool: &Hash, servers: &[PeerAddr]) -> bool {
    let host_ok = |h: &str| {
        (1..=255).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_graphic() && b != b'@')
    };
    let distinct = servers
        .iter()
        .enumerate()
        .all(|(i, s)| !servers[..i].contains(s));
    servers.len() <= MAX_SERVERS
        && distinct
        && servers
            .iter()
            .all(|s| s.id == *pool && s.port != 0 && host_ok(&s.host))
}
/// Large RandomX table shared by this process's mining threads (about 2 GiB).
type Table = Arc<Dataset>;
/// The graphics-card lane.
pub const CARD_LANE: u8 = 2;
/// Nonces per graphics-card search, a few tens of milliseconds on a current card.
const CARD_STEP: u32 = 1 << 22;
pub type Card = Arc<Mutex<CardSlot>>;
/// The graphics card, empty while its driver has failed.
pub struct CardSlot {
    name: String,
    /// What `frith_gpu::Gpu::choose` was given; empty for the fastest card.
    choice: String,
    gpu: Option<frith_gpu::Gpu>,
}
impl CardSlot {
    /// The open card. After a failure the same card is opened again, once per call.
    fn open(&mut self) -> std::result::Result<&mut frith_gpu::Gpu, String> {
        if self.gpu.is_none() {
            let gpu = open(&self.choice)?;
            if gpu.name() != self.name {
                return Err(format!("{} is not available", self.name));
            }
            self.gpu = Some(gpu);
        }
        self.gpu.as_mut().ok_or_else(|| "no graphics card".into())
    }
    /// Closes the card after `error` and waits a little, so that the driver can restart.
    fn failed(&mut self, error: &str) -> String {
        self.gpu = None;
        std::thread::sleep(Duration::from_secs(5));
        format!("graphics card failed and is being opened again: {error}")
    }
}
fn open(choice: &str) -> std::result::Result<frith_gpu::Gpu, String> {
    match choice {
        "" => frith_gpu::Gpu::new(),
        _ => frith_gpu::Gpu::choose(choice),
    }
}
/// Opens the graphics card for lane 2: the fastest, or the first whose name contains
/// `choice`.
pub fn card(choice: &str) -> std::result::Result<(Card, String), String> {
    let gpu = open(choice)?;
    let name = gpu.name().to_owned();
    let slot = CardSlot {
        name: name.clone(),
        choice: choice.to_owned(),
        gpu: Some(gpu),
    };
    Ok((Arc::new(Mutex::new(slot)), name))
}
fn tip_moved(events: &mut tokio::sync::broadcast::Receiver<Event>, prev: Hash) -> bool {
    std::iter::from_fn(|| events.try_recv().ok()).any(|e| match e {
        Event::Tip(id) => id != prev,
        Event::Public(_) => false,
    })
}
#[derive(Clone, Default)]
pub struct Memory {
    table: Arc<Mutex<Option<(Hash, Table)>>>,
    /// Checks found shares without the table, as the pool does (about 256 MiB).
    checker: Arc<Mutex<Option<Hasher>>>,
    full: bool,
}
impl Memory {
    pub fn new(full: bool) -> Self {
        Self {
            full,
            ..Self::default()
        }
    }
    fn tabled(&self, pow: Pow, lane: u8) -> bool {
        self.full && lane == 0 && pow != Pow::Test
    }
    /// Hashes a header again. Work done with the table is checked without it, since a
    /// wrong table entry would give the same wrong hash twice.
    fn recheck(
        &self,
        pow: Pow,
        hasher: &mut Hasher,
        lane: u8,
        seed: &Hash,
        header: &[u8],
    ) -> std::result::Result<Target, String> {
        if !self.tabled(pow, lane) {
            return hasher.hash(lane, seed, header);
        }
        let mut slot = self.checker.lock().map_err(|e| e.to_string())?;
        slot.get_or_insert_with(|| Hasher::new(pow, false))
            .hash(lane, seed, header)
    }
    /// Hasher prepared for this key. Every thread shares one table.
    fn hasher(&self, pow: Pow, lane: u8, seed: &Hash) -> std::result::Result<Hasher, String> {
        if !self.tabled(pow, lane) {
            return Ok(Hasher::new(pow, false));
        }
        let mut slot = self.table.lock().map_err(|e| e.to_string())?;
        if slot.as_ref().is_none_or(|(s, _)| s != seed) {
            *slot = None;
            let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
            let data = Dataset::new(&frith_core::pow::cache(seed), threads);
            *slot = Some((*seed, Arc::new(data)));
        }
        let (_, table) = slot.as_ref().expect("filled above");
        let vm = Vm::new(frith_randomx::Memory::Full(table.clone()));
        Ok(Hasher::with_vm(pow, *seed, vm))
    }
}
fn batch(pow: Pow, lane: u8) -> u32 {
    match (pow, lane) {
        (Pow::Test, _) => 64,
        (_, 0) => 32,
        (_, 1) => 2,
        _ => 16,
    }
}
/// Share of the time mining threads and the graphics card work, in percent; the rest they
/// sleep, which lowers heat, power and noise in proportion. Temperatures are not read.
static INTENSITY: AtomicU8 = AtomicU8::new(100);
pub fn set_intensity(percent: u8) {
    INTENSITY.store(percent.clamp(10, 100), Relaxed);
}
pub fn intensity() -> u8 {
    INTENSITY.load(Relaxed)
}
static PAUSED: AtomicBool = AtomicBool::new(false);
/// Stops or restarts every mining thread and card between batches.
pub fn pause(on: bool) {
    PAUSED.store(on, Relaxed);
}
pub fn paused() -> bool {
    PAUSED.load(Relaxed)
}
static THREADS: [AtomicU16; LANES] = [const { AtomicU16::new(1) }; LANES];
/// Processor threads that mine `lane`, at least 1.
pub fn set_threads(lane: u8, n: u16) {
    THREADS[usize::from(lane)].store(n.max(1), Relaxed);
}
/// Hashes tried in each lane by [`hash`], for this process's rate.
pub static HASHES: [AtomicU64; LANES] = [const { AtomicU64::new(0) }; LANES];
/// After `worked` of mining, sleeps so that mining takes the set share of the time,
/// and while mining is paused.
fn rest(worked: Duration) {
    let i = u32::from(intensity());
    if i < 100 {
        std::thread::sleep(worked * (100 - i) / i);
    }
    while paused() {
        std::thread::sleep(Duration::from_millis(100));
    }
}
/// The hottest processor sensor the operating system reports, in degrees Celsius.
/// Linux only: elsewhere sensors need drivers or administrator rights, so none is read.
pub fn temperature() -> Option<f64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let zones = std::fs::read_dir("/sys/class/thermal").ok()?;
    zones
        .filter_map(|z| std::fs::read_to_string(z.ok()?.path().join("temp")).ok())
        .filter_map(|t| t.trim().parse::<f64>().ok())
        .map(|milli| milli / 1000.0)
        .filter(|c| (1.0..150.0).contains(c))
        .reduce(f64::max)
}
/// The intensity to use at `celsius` under a limit of `max`: the set intensity below
/// the limit, less a tenth for each degree above it, and never below a tenth.
pub fn cooled(set: u8, celsius: f64, max: f64) -> u8 {
    let over = (celsius - max).max(0.0).ceil();
    let cut = (over * 10.0).min(f64::from(set)) as u8;
    set.saturating_sub(cut).max(10)
}
/// Every few seconds, lowers the intensity while the processor is hotter than `max`
/// degrees and restores it once it cools.
pub fn hold_temperature(max: f64) {
    let set = intensity();
    std::thread::spawn(move || {
        loop {
            if let Some(c) = temperature() {
                set_intensity(cooled(set, c, max));
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}
/// A random 64-bit value from the operating system.
pub fn random() -> u64 {
    let mut b = [0; 8];
    getrandom::fill(&mut b).expect("operating system randomness");
    u64::from_le_bytes(b)
}

pub struct Miner {
    stop: Arc<AtomicBool>,
    pub hashes: Arc<AtomicU64>,
    pub blocks: Arc<AtomicU64>,
    threads: Vec<std::thread::JoinHandle<()>>,
}
impl Drop for Miner {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}
impl Miner {
    /// One thread for each entry of `lanes`, paying `owner`.
    pub fn start(ledger: &Handle, pow: Pow, owner: Hash, lanes: &[u8], memory: Memory) -> Self {
        let mut miner = Self {
            stop: Arc::default(),
            hashes: Arc::default(),
            blocks: Arc::default(),
            threads: vec![],
        };
        for &lane in lanes {
            let (ledger, memory) = (ledger.clone(), memory.clone());
            let (stop, hashes, blocks) = (
                miner.stop.clone(),
                miner.hashes.clone(),
                miner.blocks.clone(),
            );
            miner.threads.push(std::thread::spawn(move || {
                let mut events = ledger.events();
                let mut current: Option<(Hash, Hasher)> = None;
                while !stop.load(Relaxed) {
                    let job =
                        ledger.call_blocking(move |l| l.template(lane, &|r| vec![(owner, r)]));
                    let Some(Ok((mut block, seed))) = job else {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    };
                    if current.as_ref().is_none_or(|(s, _)| *s != seed) {
                        drop(current.take());
                        match memory.hasher(pow, lane, &seed) {
                            Ok(h) => current = Some((seed, h)),
                            Err(_) => {
                                std::thread::sleep(Duration::from_secs(5));
                                continue;
                            }
                        }
                    }
                    let (_, hasher) = current.as_mut().expect("set above");
                    block.header.nonce = random();
                    let began = Instant::now();
                    let found = 'job: loop {
                        let worked = Instant::now();
                        for _ in 0..batch(pow, lane) {
                            block.header.nonce = block.header.nonce.wrapping_add(1);
                            hashes.fetch_add(1, Relaxed);
                            match hasher.hash(lane, &seed, &encode(&block.header)) {
                                Ok(h) if h <= block.header.target => break 'job true,
                                Ok(_) => {}
                                Err(_) => break 'job false,
                            }
                        }
                        rest(worked.elapsed());
                        if tip_moved(&mut events, block.header.prev)
                            || stop.load(Relaxed)
                            || began.elapsed().as_secs() > 20
                        {
                            break false;
                        }
                    };
                    if found
                        && let Some(Ok(_)) = ledger.call_blocking(move |l| l.submit_block(&block))
                    {
                        blocks.fetch_add(1, Relaxed);
                    }
                }
            }));
        }
        miner
    }
}

/// How a pool pays for shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scheme {
    /// Each block's whole reward is divided over the last `window` shares.
    Pplns,
    /// Pay per share plus: every accepted share earns its expected part of the block
    /// subsidy at once, found or not, so the pool carries the luck; transaction fees are
    /// divided over the last `window` shares. Earnings are paid from the pool's blocks.
    PpsPlus,
    /// Each block's whole reward goes to the miner who found it. Shares only show progress.
    Solo,
}
/// Fixed for the whole connection; changing them requires a new one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Terms {
    pub operator: Hash,
    /// Operator fee in parts per million, of block rewards (PPLNS, solo) or of each share's
    /// earnings and of fees (PPS+).
    pub fee_ppm: u32,
    /// Number of recent shares that divide a block reward, or its fees under PPS+.
    pub window: u32,
    /// Shares are this many doublings easier than a block.
    pub ease: u32,
    pub scheme: Scheme,
}
impl Terms {
    pub fn valid(&self) -> bool {
        self.fee_ppm <= 1_000_000 && (1..=1_000_000).contains(&self.window) && self.ease <= 64
    }
    fn fee(&self, reward: u64) -> u64 {
        (u128::from(reward) * u128::from(self.fee_ppm) / 1_000_000) as u64
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    pub number: u64,
    pub seed: Hash,
    pub header: Header,
    pub share: Target,
    pub payouts: Vec<(Hash, u64)>,
    pub txs: Vec<Hash>,
    /// Weight of each owner's shares in the window, as used for `payouts`; none when solo.
    pub weights: Vec<(Hash, u128)>,
    /// PPS+ only: each owner's earned and unpaid balance, paid by this block.
    pub owed: Vec<(Hash, u64)>,
    /// PPS+ only: each owner's earnings ever credited; with `owed`, shows what the pool
    /// counts as already paid.
    pub credited: Vec<(Hash, u64)>,
    /// PPS+ only: number of the last pool block payment these balances include.
    pub settled: u64,
    /// The pool's current block target in every lane, this job's own among them.
    pub targets: Vec<Target>,
}
/// Messages on a pool connection, after the encrypted handshake with the pool identity.
#[derive(Debug, Serialize, Deserialize)]
pub enum Message {
    /// Worker: pay my shares to `owner`; send jobs for `lane`.
    /// `seen` is the last PPS+ payment already proved to the worker, if any: later ones
    /// to its owner are proved again after the first job.
    Join {
        owner: Hash,
        lane: u8,
        seen: Option<u64>,
    },
    /// Pool: the signed fee policy, the nonce prefix (see [`nonce_at`]), and every
    /// server that answers for this pool's identity.
    Welcome {
        policy: Box<SignedPolicy>,
        prefix: u32,
        servers: Vec<PeerAddr>,
    },
    Job(Box<Job>),
    /// Worker: every [`beat`], whatever was found since the last one, as job and nonce.
    Shares(Vec<(u64, u64)>),
    /// Pool: at once after every `Shares`, the shares counted since its last answer.
    Accepted(Vec<Credit>),
    /// Pool, PPS+: one of its blocks entered the chain, solved by `nonce` on `job`. Proof
    /// for the balance it then lowers.
    Found {
        job: Box<Job>,
        nonce: u64,
        /// The payment's number, matched against `Job::settled`.
        seq: u64,
    },
}
/// One counted share; `block` if it was a block that joined the best chain. Under PPS+, `credited` is the
/// owner's total earnings so far, including this share.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Credit {
    pub job: u64,
    pub block: bool,
    pub credited: u64,
}
/// Most shares in one message; more wait for the next beat.
pub const MAX_SHARES: usize = 64;
/// Time between a worker's messages. They are sent steadily and at one size whether or not
/// there are shares, so someone watching the connection cannot tell how fast it mines.
pub fn beat(pow: Pow) -> Duration {
    match pow {
        Pow::Test => Duration::from_millis(10),
        _ => Duration::from_secs(2),
    }
}
/// Size on the wire of a `Shares` or `Accepted` message: one step, or more only for a
/// worker that finds over a dozen shares a beat. A step fits one Tor cell.
pub fn beat_size(message: &[u8]) -> usize {
    const STEP: usize = 400;
    message.len().div_ceil(STEP).max(1) * STEP
}
fn refuse(reason: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, reason)
}

/// Splits a reward by share weight. What rounding leaves over, less than one unit for each
/// owner, goes to the largest payout, the last among equals.
pub fn split(terms: &Terms, weights: &[(Hash, u128)], reward: u64) -> Vec<(Hash, u64)> {
    let total: u128 = weights.iter().map(|(_, w)| w).sum();
    let fee = terms.fee(reward);
    let rest = reward - fee;
    let mut out: Vec<(Hash, u64)> = weights
        .iter()
        .map(|(o, w)| (*o, (u128::from(rest) * w / total.max(1)) as u64))
        .collect();
    let paid: u64 = out.iter().map(|(_, v)| v).sum();
    if let Some(top) = out.iter_mut().max_by_key(|(_, v)| *v) {
        top.1 += rest - paid;
    }
    out.push((terms.operator, fee));
    out.retain(|(_, v)| *v > 0);
    out
}
/// What a block weighs in shares: small enough that a full window fits 64 bits.
const BLOCK_WEIGHT: u64 = 1 << 43;
/// The weight of one accepted share of `job` in the window: its chance to be a block. A lane
/// whose hashes are cheap needs more of them for a share, so counting hashes would pay the
/// lanes unevenly.
pub fn share_weight(job: &Job) -> u128 {
    share_part(BLOCK_WEIGHT, &job.header.target, &job.share)
        .max(1)
        .into()
}
/// [`share_weight`] of a share `ease` doublings easier than its block.
pub fn weight_at(ease: u32) -> u128 {
    (BLOCK_WEIGHT >> ease.min(43)).into()
}
/// PPS+ earnings for one accepted share of `job`, after the fee.
pub fn pps_credit(terms: &Terms, subsidy: u64, job: &Job) -> u64 {
    let part = share_part(subsidy, &job.header.target, &job.share);
    part - terms.fee(part)
}
/// The PPS+ part of a block's payouts: balances in full when the subsidy covers them,
/// otherwise in proportion, the remainder carried to later blocks. Leftover subsidy is
/// the operator's, as the pool carries the luck.
pub fn pps_paid(owed: &[(Hash, u64)], subsidy: u64) -> Vec<(Hash, u64)> {
    let total: u128 = owed.iter().map(|(_, v)| u128::from(*v)).sum();
    if total <= u128::from(subsidy) {
        return owed.to_vec();
    }
    owed.iter()
        .map(|(o, v)| (*o, (u128::from(*v) * u128::from(subsidy) / total) as u64))
        .collect()
}
/// Every payout of a PPS+ block, one per owner, ordered by owner.
pub fn split_pps(
    terms: &Terms,
    owed: &[(Hash, u64)],
    weights: &[(Hash, u128)],
    subsidy: u64,
    reward: u64,
) -> Vec<(Hash, u64)> {
    let mut sum: std::collections::BTreeMap<Hash, u64> = Default::default();
    let paid = pps_paid(owed, subsidy);
    for (o, v) in &paid {
        *sum.entry(*o).or_default() += v;
    }
    let spent: u64 = paid.iter().map(|(_, v)| v).sum();
    *sum.entry(terms.operator).or_default() += subsidy - spent;
    let fees = reward.saturating_sub(subsidy);
    if fees > 0 {
        for (o, v) in split(terms, weights, fees) {
            *sum.entry(o).or_default() += v;
        }
    }
    sum.into_iter().filter(|(_, v)| *v > 0).collect()
}
fn amount_of<T: Copy + Default>(list: &[(Hash, T)], who: &Hash) -> T {
    list.iter()
        .find(|(o, _)| o == who)
        .map_or_else(T::default, |e| e.1)
}
/// What a worker requires of every job before spending electricity on it.
pub fn check_job(
    job: &Job,
    terms: &Terms,
    chain: &Hash,
    subsidy: u64,
    me: &Hash,
    earned: bool,
) -> std::result::Result<(), &'static str> {
    if job.header.chain != *chain {
        return Err("job is for another network");
    }
    if body_hash(&job.payouts, &job.txs) != job.header.body {
        return Err("payouts are not committed by the block");
    }
    if job.share != ease(&job.header.target, terms.ease) {
        return Err("share difficulty differs from the terms");
    }
    let lane = usize::from(job.header.lane);
    if job.targets.len() != frith_core::params::LANES
        || job.targets.get(lane) != Some(&job.header.target)
    {
        return Err("job states the lanes' targets wrongly");
    }
    let reward = job
        .payouts
        .iter()
        .try_fold(0u64, |s, (_, v)| s.checked_add(*v))
        .ok_or("payout overflow")?;
    let safe = job.weights.iter().all(|(_, w)| *w < 1 << 64)
        && job.weights.len() < MAX_PAYOUTS
        && job.owed.len() < MAX_PAYOUTS
        && job.credited.len() <= 2 * MAX_PAYOUTS;
    if !safe {
        return Err("payouts do not follow the terms");
    }
    match terms.scheme {
        Scheme::Solo => {
            if reward < subsidy || split(terms, &[(*me, 1)], reward) != job.payouts {
                return Err("payouts do not follow the terms");
            }
        }
        Scheme::Pplns => {
            if reward < subsidy || split(terms, &job.weights, reward) != job.payouts {
                return Err("payouts do not follow the terms");
            }
            if earned && !job.weights.iter().any(|(o, _)| o == me) {
                return Err("own shares are missing");
            }
        }
        Scheme::PpsPlus => {
            if subsidy > 0 && share_part(subsidy, &job.header.target, &job.share) == 0 {
                return Err("a share is too easy to earn anything");
            }
            if reward < subsidy
                || split_pps(terms, &job.owed, &job.weights, subsidy, reward) != job.payouts
            {
                return Err("payouts do not follow the terms");
            }
            if job
                .owed
                .iter()
                .any(|(o, v)| *v > amount_of(&job.credited, o))
            {
                return Err("a balance exceeds its earnings");
            }
        }
    }
    Ok(())
}

/// Stops a task when dropped.
pub struct AbortOnDrop(pub tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Default)]
pub struct WorkerStats {
    pub accepted: Arc<AtomicU64>,
    pub blocks: Arc<AtomicU64>,
    /// Highest fee policy version seen from the pool; an older one is refused.
    pub policy_version: Arc<AtomicU64>,
    /// PPS+ accounts as this worker computes them, kept across reconnections.
    pub pps: Arc<Mutex<Earnings>>,
    /// Connections the pool welcomed.
    pub welcomed: Arc<AtomicU64>,
    /// The servers the pool last named for its identity.
    pub servers: Arc<Mutex<Vec<PeerAddr>>>,
    /// The terms this worker's owner last accepted from this pool, if any. A pool that
    /// changes its operator or payout scheme is refused until they are accepted anew;
    /// other changes within the maximum fee are taken and reported in `notices`.
    pub terms: Arc<Mutex<Option<Terms>>>,
    /// Terms in force earlier in this run: blocks found under them still count.
    pub former: Arc<Mutex<Vec<Terms>>>,
    /// The change the pool last announced.
    pub announced: Arc<Mutex<Option<Change>>>,
    pub notices: Arc<Mutex<Vec<String>>>,
}
/// What changed between two sets of pool terms, for the miner to read.
pub fn term_changes(old: &Terms, new: &Terms) -> Vec<String> {
    let mut out = vec![];
    if old.fee_ppm != new.fee_ppm {
        let pct = |p: u32| format!("{:.4}%", f64::from(p) / 10_000.0);
        out.push(format!("fee {} -> {}", pct(old.fee_ppm), pct(new.fee_ppm)));
    }
    if old.scheme != new.scheme {
        out.push(format!(
            "payout scheme {:?} -> {:?}",
            old.scheme, new.scheme
        ));
    }
    if old.operator != new.operator {
        out.push("fee recipient changed".into());
    }
    if old.window != new.window {
        out.push(format!("share window {} -> {}", old.window, new.window));
    }
    if old.ease != new.ease {
        out.push(format!(
            "share difficulty {} -> {} doublings easier",
            old.ease, new.ease
        ));
    }
    out
}
/// A PPS+ worker's own count of what it earned and what it saw paid.
#[derive(Clone, Debug, Default)]
pub struct Earnings {
    /// The pool's last stated total earnings for this owner.
    pub credited: Option<u64>,
    /// Earnings this worker computed for its own accepted shares.
    pub earned: u64,
    /// What the pool had counted as paid when this worker first saw it, and the number
    /// of the last payment that figure included.
    pub start: Option<(u64, u64)>,
    /// Payments proved by found blocks since then, by number.
    pub proved: std::collections::BTreeMap<u64, u64>,
    /// Jobs in a row that showed more paid than proved.
    pub short: u32,
}
impl Earnings {
    /// Paid to this owner as proved, counting payments up to number `upto`.
    pub fn paid(&self, upto: u64) -> u64 {
        let (base, _) = self.start.unwrap_or_default();
        let proved = self.proved.range(..=upto).map(|(_, v)| *v);
        proved.fold(base, u64::saturating_add)
    }
}
/// How long a pool may take to welcome a worker, to take a message, or to say nothing at
/// all, before the worker tries another server. A pool answers every message.
const PATIENCE: Duration = match cfg!(feature = "local-test") {
    true => Duration::from_secs(10),
    false => Duration::from_secs(90),
};
/// Ends `wait` with an error once [`PATIENCE`] runs out.
async fn patiently<T>(what: &str, wait: impl Future<Output = Result<T>>) -> Result<T> {
    let end = tokio::time::timeout(PATIENCE, wait).await;
    end.unwrap_or_else(|_| {
        let text = format!("the pool server {what} for {} s", PATIENCE.as_secs());
        Err(Error::new(ErrorKind::TimedOut, text))
    })
}
/// Jobs in a row a PPS+ pool may show a balance below what this worker proved, while a
/// found-block proof is still on its way, before the worker stops.
const SHORT_JOBS: u32 = 3;
pub struct Worker {
    pub chain: Hash,
    pub params: frith_core::params::Params,
    pub pow: Pow,
    pub pool: Hash,
    pub owner: Hash,
    pub lane: u8,
    pub max_fee_ppm: u32,
    pub memory: Memory,
    /// Mines lane 2 on this graphics card instead of the processor.
    pub card: Option<Card>,
    pub stats: WorkerStats,
}
impl Worker {
    /// Mines for a pool through any server that proves its identity. A server that cannot
    /// be reached or does not prove it is skipped for the next; each list the pool names is
    /// added to `given` and passed to `keep`. Ends only when the pool breaks the terms.
    pub async fn mine_for(
        &self,
        transport: &Transport,
        given: Vec<PeerAddr>,
        pause: Duration,
        mut keep: impl FnMut(&[PeerAddr]),
        mut report: impl FnMut(&PeerAddr, &Error),
    ) -> Error {
        let mut servers = given.clone();
        // The pool's named servers after the given ones, saved whenever the list changes.
        let mut learn = |servers: &mut Vec<PeerAddr>| {
            let named = self.stats.servers.lock().expect("servers").clone();
            let mut next = given.clone();
            next.extend(named.into_iter().filter(|s| !given.contains(s)));
            if next != *servers {
                *servers = next;
                keep(servers);
            }
        };
        let (mut at, mut failed) = (0, 0);
        loop {
            let server = servers[at % servers.len()].clone();
            let welcomed = self.stats.welcomed.load(Relaxed);
            let call = transport.reach(&server.host, server.port);
            let end = match patiently("did not answer", call).await {
                Ok(s) => {
                    let run = self.run(s);
                    tokio::pin!(run);
                    let mut tick = tokio::time::interval(Duration::from_millis(250));
                    loop {
                        tokio::select! {
                            r = &mut run => break r,
                            _ = tick.tick() => learn(&mut servers),
                        }
                    }
                }
                Err(e) => Err(e),
            };
            let e = end
                .err()
                .unwrap_or_else(|| ErrorKind::ConnectionAborted.into());
            report(&server, &e);
            if e.kind() == ErrorKind::InvalidData {
                return e;
            }
            if self.stats.welcomed.load(Relaxed) != welcomed {
                // Served: come back to this server.
                learn(&mut servers);
                failed = 0;
                at = servers.iter().position(|s| *s == server).unwrap_or(0);
                tokio::time::sleep(pause).await;
            } else {
                at += 1;
                failed += 1;
                if failed % servers.len() == 0 {
                    tokio::time::sleep(pause).await;
                }
            }
        }
    }
    /// Mines for a pool until the connection ends or a job breaks the agreed terms.
    pub async fn run(&self, stream: Stream) -> Result<()> {
        // A server that cannot prove the pool's identity is passed over, not accused.
        let connect = channel::connect(stream, &self.chain, &self.pool, None);
        let (mut rx, mut tx) = patiently("did not finish the handshake", connect)
            .await
            .map_err(|e| Error::new(ErrorKind::ConnectionRefused, format!("handshake: {e}")))?;
        let seen = {
            let e = self.stats.pps.lock().expect("earnings");
            let last = e.proved.last_key_value().map_or(0, |(seq, _)| *seq);
            e.start.map(|(_, from)| last.max(from))
        };
        let join = Message::Join {
            owner: self.owner,
            lane: self.lane,
            seen,
        };
        tx.send(&encode(&join)).await?;
        let Some(Message::Welcome {
            policy,
            prefix,
            servers,
        }) = decode(&patiently("sent no welcome", rx.receive()).await?)
        else {
            return Err(refuse("expected welcome"));
        };
        // Named over a channel the pool's identity opened, so the list is the pool's own.
        if !servers_ok(&self.pool, &servers) {
            return Err(refuse("pool named unusable servers"));
        }
        let policy = policy
            .check(&self.chain, &self.pool, registry::now())
            .map_err(refuse)?
            .clone();
        let seen = self.stats.policy_version.load(Relaxed);
        if u64::from(policy.version) < seen {
            return Err(refuse("pool sent an older fee policy than before"));
        }
        self.stats
            .policy_version
            .store(policy.version.into(), Relaxed);
        let terms = policy.terms;
        if terms.fee_ppm > self.max_fee_ppm {
            return Err(refuse("pool fee is above the accepted maximum"));
        }
        {
            let mut known = self.stats.terms.lock().expect("terms");
            if let Some(old) = known.as_ref().filter(|old| **old != terms) {
                if old.operator != terms.operator || old.scheme != terms.scheme {
                    return Err(refuse(
                        "pool changed who is paid or how; review its terms and accept them anew",
                    ));
                }
                let changes = term_changes(old, &terms).join(", ");
                let mut announced = self.stats.announced.lock().expect("announced");
                let how = match announced.take_if(|c| c.terms == terms) {
                    Some(_) => "as announced",
                    None => "with no notice seen by this worker",
                };
                self.notice(format!("pool terms changed {how}: {changes}"));
                let mut former = self.stats.former.lock().expect("former terms");
                former.push(old.clone());
                if former.len() > 8 {
                    former.remove(0);
                }
            }
            *known = Some(terms.clone());
        }
        {
            let mut announced = self.stats.announced.lock().expect("announced");
            if let Some(c) = policy
                .next
                .as_ref()
                .filter(|c| announced.as_ref() != Some(*c))
            {
                let hours = c.from.saturating_sub(registry::now()).div_ceil(3600);
                let mut text = format!(
                    "pool will change its terms in about {hours} hours: {}",
                    term_changes(&terms, &c.terms).join(", ")
                );
                if c.terms.fee_ppm > self.max_fee_ppm {
                    text += "; that is above your maximum fee, so mining will stop then";
                }
                self.notice(text);
            }
            announced.clone_from(&policy.next);
        }
        *self.stats.servers.lock().expect("servers") = servers;
        self.stats.welcomed.fetch_add(1, Relaxed);
        // Terms hold only while the signed policy does; reconnecting fetches the current one.
        // Clocks differ a little, so a policy just past its end is not asked for in a loop.
        let left = policy.until.saturating_sub(registry::now()).max(20);
        let expiry = tokio::time::sleep(Duration::from_secs(left));
        tokio::pin!(expiry);
        let (jobs, watch) = watch::channel::<Option<Job>>(None);
        let (found, mut shares) = mpsc::channel::<(u64, u64)>(64);
        let (pow, lane, memory) = (self.pow, self.lane, self.memory.clone());
        let notices = self.stats.notices.clone();
        let card = self.card.clone();
        hash(pow, lane, memory, card, prefix, watch, found, notices);
        let (feed, mut inbox) = mpsc::channel(8);
        let reader = tokio::spawn(async move {
            loop {
                let m = patiently("said nothing", rx.receive()).await;
                let ended = m.is_err();
                if feed.send(m).await.is_err() || ended {
                    break;
                }
            }
        });
        let _guard = AbortOnDrop(reader);
        let mut earned = false;
        let mut ready: Vec<(u64, u64)> = vec![];
        let mut beat = tokio::time::interval(beat(self.pow));
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut recent: std::collections::VecDeque<Job> = Default::default();
        let mut verifier: Option<Hasher> = None;
        let mut early: Vec<(Box<Job>, u64, u64)> = vec![];
        loop {
            tokio::select! {
                () = &mut expiry => return Err(ErrorKind::TimedOut.into()),
                m = inbox.recv() => match decode(&m.ok_or(ErrorKind::UnexpectedEof)??) {
                    Some(Message::Job(job)) => {
                        let subsidy = self.params.subsidy(job.header.height);
                        check_job(&job, &terms, &self.chain, subsidy, &self.owner, earned)
                            .map_err(refuse)?;
                        if job.header.lane != self.lane {
                            return Err(refuse("job is for another lane"));
                        }
                        if terms.scheme == Scheme::PpsPlus {
                            self.check_balance(&job)?;
                        }
                        // Shares for a block already found would only hold up new ones.
                        if recent.back().is_some_and(|j| j.header.prev != job.header.prev) {
                            ready.clear();
                            while shares.try_recv().is_ok() {}
                        }
                        recent.push_back((*job).clone());
                        if recent.len() > 32 {
                            recent.pop_front();
                        }
                        jobs.send_replace(Some(*job));
                        // Proofs that came before any job can be judged now.
                        for (job, nonce, seq) in std::mem::take(&mut early) {
                            let lane = usize::from(job.header.lane);
                            let current = recent.iter().filter_map(|j| j.targets.get(lane)).max().copied();
                            let hasher = verifier.get_or_insert_with(|| Hasher::new(self.pow, false));
                            self.prove_found(&job, nonce, seq, &terms, current, hasher)?;
                        }
                    }
                    Some(Message::Accepted(credits)) => for Credit { job, block, credited } in credits {
                        earned = true;
                        self.stats.accepted.fetch_add(1, Relaxed);
                        self.stats.blocks.fetch_add(block.into(), Relaxed);
                        if block && terms.scheme == Scheme::Solo {
                            let of = recent.iter().find(|j| j.number == job);
                            let of = of.ok_or_else(|| refuse("credit for an unknown job"))?;
                            self.notice(format!(
                                "block found at height {}; it pays this wallet {}",
                                of.header.height,
                                crate::cli::coins(amount_of(&of.payouts, &self.owner))
                            ));
                        }
                        if terms.scheme == Scheme::PpsPlus {
                            let job = recent.iter().find(|j| j.number == job);
                            let job = job.ok_or_else(|| refuse("credit for an unknown job"))?;
                            let subsidy = self.params.subsidy(job.header.height);
                            let credit = pps_credit(&terms, subsidy, job);
                            let mut e = self.stats.pps.lock().expect("earnings");
                            // Several workers may share an owner, so the total can rise faster.
                            let floor = e.credited.unwrap_or(credited - credit.min(credited));
                            if credited < floor.saturating_add(credit) {
                                return Err(refuse("pool credited less than a share earns"));
                            }
                            e.credited = Some(credited);
                            e.earned = e.earned.saturating_add(credit);
                        }
                    }
                    Some(Message::Found { job, nonce, seq })
                        if terms.scheme == Scheme::PpsPlus && recent.is_empty() =>
                    {
                        if early.len() >= 64 {
                            return Err(refuse("pool sent found blocks but no job"));
                        }
                        early.push((job, nonce, seq));
                    }
                    Some(Message::Found { job, nonce, seq }) if terms.scheme == Scheme::PpsPlus => {
                        // The easiest target the pool recently stated for the block's lane.
                        let lane = usize::from(job.header.lane);
                        let current = recent.iter().filter_map(|j| j.targets.get(lane)).max().copied();
                        let hasher = verifier.get_or_insert_with(|| Hasher::new(self.pow, false));
                        self.prove_found(&job, nonce, seq, &terms, current, hasher)?;
                    }
                    _ => return Err(refuse("unexpected pool message")),
                },
                s = shares.recv(), if ready.len() < MAX_SHARES => {
                    ready.push(s.ok_or_else(|| Error::other("hashing stopped"))?);
                }
                _ = beat.tick() => {
                    // Shares of an earlier job too: the pool still counts them.
                    let m = encode(&Message::Shares(std::mem::take(&mut ready)));
                    patiently("took no messages", tx.send_sized(&m, beat_size(&m))).await?;
                }
            }
        }
    }
}
impl Worker {
    fn notice(&self, text: String) {
        self.stats.notices.lock().expect("notices").push(text);
    }
    /// A PPS+ job may not count as paid more than found blocks have proved.
    fn check_balance(&self, job: &Job) -> Result<()> {
        let me = &self.owner;
        let shown = amount_of(&job.credited, me) - amount_of(&job.owed, me);
        let mut e = self.stats.pps.lock().expect("earnings");
        // History from before this worker started is taken as the pool states it.
        if e.start.is_none() {
            e.start = Some((shown, job.settled));
            e.proved.retain(|seq, _| *seq > job.settled);
        }
        let proved = e.paid(job.settled);
        e.short = if shown > proved { e.short + 1 } else { 0 };
        if e.short >= SHORT_JOBS {
            return Err(refuse("pool counts payments that no found block proves"));
        }
        Ok(())
    }
    /// Checks a found block's proof, then counts this owner's PPS+ payment in it.
    fn prove_found(
        &self,
        job: &Job,
        nonce: u64,
        seq: u64,
        terms: &Terms,
        current: Option<Target>,
        hasher: &mut Hasher,
    ) -> Result<()> {
        {
            let e = self.stats.pps.lock().expect("earnings");
            if e.start.is_some_and(|(_, from)| seq <= from) || e.proved.contains_key(&seq) {
                return Ok(());
            }
        }
        let subsidy = self.params.subsidy(job.header.height);
        let follows = |t: &Terms| check_job(job, t, &self.chain, subsidy, &self.owner, false);
        if let Err(e) = follows(terms) {
            let former = self.stats.former.lock().expect("former terms");
            if !former.iter().any(|t| follows(t).is_ok()) {
                return Err(refuse(e));
            }
        }
        let mut header = job.header.clone();
        header.nonce = nonce;
        // Not far easier than the pool's own current jobs: a made-up easy block proves nothing.
        if !current.is_some_and(|c| weight(&header.target) >= weight(&c) / 64) {
            return Err(refuse("found block far easier than the pool's jobs"));
        }
        let digest = hasher.hash(header.lane, &job.seed, &encode(&header));
        if !digest.is_ok_and(|d| d <= header.target) {
            return Err(refuse("found block does not meet its target"));
        }
        let mut e = self.stats.pps.lock().expect("earnings");
        if e.start.is_none_or(|(_, from)| seq > from) {
            let part = amount_of(&pps_paid(&job.owed, subsidy), &self.owner);
            e.proved.insert(seq, part);
        }
        Ok(())
    }
}
/// The latest job, or `Err` once the connection task has ended.
fn latest(jobs: &mut watch::Receiver<Option<Job>>) -> std::result::Result<Option<Job>, ()> {
    let changed = jobs.has_changed().map_err(|_| ())?;
    Ok(if changed {
        jobs.borrow_and_update().clone()
    } else {
        jobs.borrow().clone()
    })
}
/// Nonce bits a worker chooses; a connection's prefix fixes the 24 above them.
pub const FREE_BITS: u32 = 40;
/// The worker's nonce number `counter` under `prefix`, whose low 8 bits are not used.
fn nonce_at(prefix: u32, counter: u64) -> u64 {
    u64::from(prefix >> 8) << FREE_BITS | (counter & ((1 << FREE_BITS) - 1))
}
/// Whether a worker given `prefix` may use `nonce`.
pub fn in_range(prefix: u32, nonce: u64) -> bool {
    nonce >> FREE_BITS == u64::from(prefix >> 8)
}
pub(crate) type Notices = Mutex<Vec<String>>;
/// Adds a notice for the owner unless it is already waiting to be shown.
fn notify(notices: &Notices, text: String) {
    let mut notices = notices.lock().expect("notices");
    if !notices.contains(&text) {
        notices.push(text);
    }
}
/// Computes a found share again with `hash`. Faulty or overheated hardware can give a
/// wrong result, and a pool closes the connection of a worker that sends one.
fn confirm(
    hash: impl FnOnce(&[u8]) -> std::result::Result<Target, String>,
    job: &Job,
    nonce: u64,
    notices: &Notices,
) -> bool {
    let mut header = job.header.clone();
    header.nonce = nonce;
    let good = hash(&encode(&header)).is_ok_and(|h| h <= job.share);
    if !good {
        let text = "discarded a wrong result: this computer's hardware may be faulty or too hot";
        notify(notices, text.into());
    }
    good
}
/// Starts the threads that work on the latest job in `jobs` and send what they find, as job
/// number and nonce. They end once `jobs` has no sender.
#[allow(clippy::too_many_arguments)]
pub(crate) fn hash(
    pow: Pow,
    lane: u8,
    memory: Memory,
    card: Option<Card>,
    prefix: u32,
    jobs: watch::Receiver<Option<Job>>,
    found: mpsc::Sender<(u64, u64)>,
    notices: Arc<Notices>,
) {
    if let (Some(card), CARD_LANE) = (card, lane) {
        std::thread::spawn(move || grind_card(&card, prefix, jobs, &found, &notices));
        return;
    }
    // Each thread takes its own part of the nonces it may use.
    let n = u64::from(THREADS[usize::from(lane)].load(Relaxed));
    for t in 0..n {
        let (memory, jobs) = (memory.clone(), jobs.clone());
        let (found, notices) = (found.clone(), notices.clone());
        let start = t * ((1 << FREE_BITS) / n);
        std::thread::spawn(move || {
            grind(pow, lane, prefix, start, &memory, jobs, &found, &notices)
        });
    }
}
fn grind_card(
    card: &Card,
    prefix: u32,
    mut jobs: watch::Receiver<Option<Job>>,
    found: &mpsc::Sender<(u64, u64)>,
    notices: &Notices,
) {
    let mut checker = Hasher::new(Pow::Real, false);
    let Ok(mut card) = card.lock() else {
        return;
    };
    let (mut counter, mut current) = (0u64, (0u64, 0u64));
    loop {
        let Ok(job) = latest(&mut jobs) else {
            return;
        };
        let Some(job) = job else {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        };
        if current.0 != job.number {
            current = (job.number, counter);
        }
        // A job's nonces are used up: wait for the next job rather than repeat shares.
        if counter - current.1 > (1 << FREE_BITS) - u64::from(CARD_STEP) {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let Ok(height) = u32::try_from(job.header.height) else {
            return;
        };
        let gpu = match card.open().and_then(|g| g.table(height, rest).map(|()| g)) {
            Ok(g) => g,
            Err(e) => {
                notify(notices, card.failed(&e));
                continue;
            }
        };
        let msg = autolykos_message(&job.header);
        let worked = Instant::now();
        let first = nonce_at(prefix, counter);
        let (high, low) = ((first >> 32) as u32, first as u32);
        let hits = match gpu.search(&msg, &job.share, high, low, CARD_STEP) {
            Ok(hits) => hits,
            Err(e) => {
                notify(notices, card.failed(&e));
                continue;
            }
        };
        rest(worked.elapsed());
        if hits.len() == frith_gpu::MAX_HITS {
            let text = "shares are so easy now that a graphics card finds more than it can report";
            notify(notices, text.into());
        }
        HASHES[usize::from(CARD_LANE)].fetch_add(CARD_STEP.into(), Relaxed);
        counter += u64::from(CARD_STEP);
        for nonce in hits {
            let check = |h: &[u8]| checker.hash(CARD_LANE, &job.seed, h);
            if confirm(check, &job, nonce, notices)
                && found.blocking_send((job.number, nonce)).is_err()
            {
                return;
            }
        }
    }
}
#[allow(clippy::too_many_arguments)]
fn grind(
    pow: Pow,
    lane: u8,
    prefix: u32,
    start: u64,
    memory: &Memory,
    mut jobs: watch::Receiver<Option<Job>>,
    found: &mpsc::Sender<(u64, u64)>,
    notices: &Notices,
) {
    let mut current: Option<(Hash, Hasher)> = None;
    let mut counter = start;
    loop {
        let Ok(job) = latest(&mut jobs) else {
            return;
        };
        let Some(job) = job else {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        };
        if current.as_ref().is_none_or(|(s, _)| *s != job.seed) {
            // Free the old table before building the next one.
            drop(current.take());
            let Ok(h) = memory.hasher(pow, lane, &job.seed) else {
                return;
            };
            current = Some((job.seed, h));
        }
        let (_, hasher) = current.as_mut().expect("set above");
        let mut header = job.header.clone();
        let worked = Instant::now();
        for _ in 0..batch(pow, lane) {
            counter = counter.wrapping_add(1);
            header.nonce = nonce_at(prefix, counter);
            let Ok(h) = hasher.hash(lane, &job.seed, &encode(&header)) else {
                return;
            };
            let check = |h: &[u8]| memory.recheck(pow, hasher, lane, &job.seed, h);
            if h <= job.share
                && confirm(check, &job, header.nonce, notices)
                && found.blocking_send((job.number, header.nonce)).is_err()
            {
                return;
            }
        }
        HASHES[usize::from(lane)].fetch_add(batch(pow, lane).into(), Relaxed);
        rest(worked.elapsed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_stay_in_the_assigned_range() {
        let prefix = 0xabcd_ef00;
        for counter in [0, 1, u64::from(u32::MAX) + 1, (1 << FREE_BITS) - 1] {
            assert!(in_range(prefix, nonce_at(prefix, counter)));
            assert!(!in_range(0xabcd_ee00, nonce_at(prefix, counter)));
        }
        assert_ne!(nonce_at(prefix, 0), nonce_at(prefix, 1 << 32));
        assert_eq!((1u64 << 32) % u64::from(CARD_STEP), 0, "a step never wraps");
    }
    #[test]
    fn wrong_results_are_discarded_and_reported() {
        let hash = |b: &[u8]| frith_core::hash("test", &[b]);
        let header = Header {
            version: 1,
            chain: hash(b"c"),
            prev: hash(b"p"),
            height: 1,
            lane: 0,
            time: 1,
            target: [0; 32],
            body: hash(b"b"),
            notes: hash(b"n"),
            nonce: 0,
        };
        let mut job = Job {
            number: 1,
            seed: hash(b"s"),
            share: [0xff; 32],
            header,
            payouts: vec![],
            txs: vec![],
            weights: Default::default(),
            owed: Default::default(),
            credited: Default::default(),
            settled: 0,
            targets: vec![],
        };
        let (seed, notices) = (job.seed, Notices::default());
        let check = |h: &[u8]| Hasher::new(Pow::Test, false).hash(0, &seed, h);
        assert!(confirm(check, &job, 5, &notices));
        assert!(notices.lock().unwrap().is_empty());
        job.share = [0; 32];
        assert!(!confirm(check, &job, 5, &notices));
        assert!(!confirm(check, &job, 6, &notices));
        assert_eq!(
            notices.lock().unwrap().len(),
            1,
            "one notice, not one per result"
        );
    }
    /// The sizes the pool guide states.
    #[test]
    fn a_full_message_of_shares_takes_four_steps() {
        let shares = |n| encode(&Message::Shares(vec![(u64::MAX, u64::MAX); n]));
        assert_eq!(shares(MAX_SHARES).len(), 1_282);
        assert_eq!(beat_size(&shares(MAX_SHARES)), 1_600);
        assert_eq!((beat_size(&shares(0)), beat_size(&shares(19))), (400, 400));
    }
    #[test]
    fn work_done_with_the_table_is_checked_without_it() {
        let seed = frith_core::hash("test", &[b"seed"]);
        let memory = Memory::new(true);
        // Stands in for a hasher whose table is wrong.
        let mut faulty = Hasher::new(Pow::Test, false);
        let got = memory.recheck(Pow::Real, &mut faulty, 0, &seed, b"header");
        let right = Hasher::new(Pow::Real, false).hash(0, &seed, b"header");
        assert_eq!(got, right);
        assert_ne!(got, faulty.hash(0, &seed, b"header"));
        assert!(memory.table.lock().unwrap().is_none(), "no table was built");
    }
    #[test]
    fn heat_lowers_the_intensity_in_steps() {
        assert_eq!(cooled(100, 70.0, 80.0), 100);
        assert_eq!(cooled(100, 80.5, 80.0), 90);
        assert_eq!(cooled(100, 83.0, 80.0), 70);
        assert_eq!(cooled(50, 99.0, 80.0), 10, "never stops mining entirely");
        if cfg!(target_os = "linux") {
            // WSL and containers may expose no sensor; a reading, when present, is sane.
            assert!(temperature().is_none_or(|c| (1.0..150.0).contains(&c)));
        } else {
            assert_eq!(temperature(), None);
        }
    }
    #[test]
    fn intensity_sleeps_its_share_of_the_time() {
        set_intensity(5);
        assert_eq!(intensity(), 10, "never below a tenth");
        set_intensity(50);
        let began = Instant::now();
        rest(Duration::from_millis(40));
        let slept = began.elapsed();
        set_intensity(100);
        assert!(slept >= Duration::from_millis(40), "{slept:?}");
        let began = Instant::now();
        rest(Duration::from_millis(40));
        assert!(
            began.elapsed() < Duration::from_millis(5),
            "full time does not sleep"
        );
    }
}
