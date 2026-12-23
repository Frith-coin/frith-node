//! One thread owns the chain, mempool and wallet; everything else sends it closures.
use frith_core::{
    Hash,
    chain::{Accepted, Chain, Error},
    origin::{self, Recorded},
    params::MAX_TXS,
    state::Invalid,
    tx::{Block, Header, Tx},
    wallet::{self, Address, Movement, Origin, Owned, Request, Secrets, Sent, View, Wallet},
};
use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{broadcast, mpsc};

/// Period over which [`Ledger::cut_off`] compares blocks seen with blocks expected.
pub const CUT_OFF_WINDOW: u64 = 6 * 3600;
/// Fewest blocks a payment should be under before it is treated as final.
pub const MIN_DEPTH: u64 = 10;
/// Blocks in about two weeks at seven minutes: the window for a block's usual work.
pub const NORMAL_WINDOW: u64 = 2_880;
/// Recent blocks whose work is compared with the usual level.
const RECENT: u64 = 10;
/// A competing branch this long is treated as a possible attack.
pub const RIVAL_BLOCKS: u64 = 3;
/// How long after a competing branch was last seen payments above its fork stay unfinal.
pub const RIVAL_HOLD: u64 = 6 * 3600;
/// A payment received and how deep it is.
pub struct Receipt {
    pub height: u64,
    pub value: u64,
    /// Blocks from its block to the tip, both counted.
    pub depth: u64,
    /// Depth at which it became final, or at which it should at today's mining rate.
    pub advised: u64,
    /// Final: the blocks above it carry work that cost miners about twice its value.
    pub secured: bool,
    /// Kept from being final by a competing branch forked below it.
    pub held: bool,
    pub origin: Origin,
    pub spent: bool,
}
impl Receipt {
    pub fn settled(&self) -> bool {
        self.secured && !self.held
    }
}
/// A branch that competed with the best chain: forked above `fork`, `length` blocks long.
#[derive(Clone, Copy, Debug)]
pub struct Rival {
    pub fork: u64,
    pub length: u64,
    pub seen: u64,
}
/// Mining compared with its usual level, which sets how fast payments become final.
pub struct Pace {
    /// Usual work of one block: the higher of the medians of the last two windows.
    normal: f64,
    /// Work of recent blocks as a share of the usual level, at most 1.
    pub recent: f64,
}
fn as_f64(x: &num_bigint::BigUint) -> f64 {
    let shift = x.bits().saturating_sub(63);
    let top = (x >> shift).to_u64_digits().first().copied().unwrap_or(0);
    top as f64 * 2f64.powi(i32::try_from(shift).unwrap_or(i32::MAX))
}
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v.get(v.len() / 2).copied().unwrap_or(0.0)
}
/// This wallet's spendable notes, read in one step with the tip they belong to.
pub struct Account {
    pub address: String,
    pub height: u64,
    pub tip: Hash,
    pub notes: Vec<(u32, u64, Origin)>,
}
pub struct CutOff {
    pub seen: u64,
    pub expected: u64,
    pub from: u64,
    pub at_risk: u64,
}
/// Transactions kept for coming blocks; a full pool keeps the highest fees.
pub const MAX_POOL: usize = 300;
/// Blocks for which a node keeps a waiting transaction, and a plan its notes: about eight
/// hours. A choice of this node, not a rule: the transaction itself stays valid.
pub const WAIT: u64 = 72;
/// A transaction replaces waiting ones that spend the same notes only for this many times
/// their fees. Few steps fit below any sum, so replacing is no way to flood the network.
pub const REPLACE: u64 = 2;
/// Most that a wallet offers by itself to get ahead of others, in minimum fees.
pub const MAX_FEE_STEPS: u64 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Tip(Hash),
    /// A transaction that may be announced to every peer.
    Public(Hash),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// The sender should have known better.
    Invalid(Invalid),
    /// Honest timing differences, conflicts or a full pool.
    Unwanted,
}
struct Pooled {
    tx: Tx,
    /// Hidden while it is still travelling the private relay path.
    public: bool,
    /// Last height at which it is kept.
    until: u64,
}
pub struct Ledger {
    pub chain: Chain,
    pool: HashMap<Hash, Pooled>,
    wallet: Option<Wallet>,
    events: broadcast::Sender<Event>,
    rival: Option<Rival>,
    /// Notes planned into payments signed elsewhere, by nullifier, with the last
    /// height at which they are kept for it.
    reserved: HashMap<Hash, u64>,
    /// The wallet as it stood at recent blocks, oldest first, so a reorganization scans
    /// only from the last one still on the best chain.
    marks: Vec<(Hash, Wallet)>,
}
/// Blocks between two marks; the newest two are kept.
const MARK: u64 = 100;
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
type Job = Box<dyn FnOnce(&mut Ledger) + Send>;
#[derive(Clone)]
pub struct Handle {
    jobs: mpsc::Sender<Job>,
    events: broadcast::Sender<Event>,
}
impl Handle {
    /// The chain is opened on its own thread because the hashing library is not `Send`.
    pub fn start(
        open: impl FnOnce() -> Result<Chain, Error> + Send + 'static,
    ) -> Result<Self, Error> {
        let (jobs, mut queue) = mpsc::channel::<Job>(256);
        let events = broadcast::channel(256).0;
        let (ready, started) = std::sync::mpsc::channel();
        let sender = events.clone();
        std::thread::spawn(move || {
            let chain = match open() {
                Ok(c) => c,
                Err(e) => {
                    let _ = ready.send(Err(e));
                    return;
                }
            };
            let mut ledger = Ledger {
                chain,
                pool: HashMap::new(),
                wallet: None,
                events: sender,
                rival: None,
                reserved: HashMap::new(),
                marks: vec![],
            };
            let _ = ready.send(Ok(()));
            while let Some(job) = queue.blocking_recv() {
                job(&mut ledger);
            }
        });
        started
            .recv()
            .unwrap_or_else(|_| Err(Error::Storage("ledger thread stopped".into())))?;
        Ok(Self { jobs, events })
    }
    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }
    pub async fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Ledger) -> R + Send + 'static,
    ) -> std::io::Result<R> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let gone = || std::io::Error::other("ledger stopped");
        let job: Job = Box::new(move |l| {
            let _ = tx.send(f(l));
        });
        self.jobs.send(job).await.map_err(|_| gone())?;
        rx.await.map_err(|_| gone())
    }
    pub fn call_blocking<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Ledger) -> R + Send + 'static,
    ) -> Option<R> {
        let (tx, rx) = std::sync::mpsc::channel();
        let job: Job = Box::new(move |l| {
            let _ = tx.send(f(l));
        });
        self.jobs.blocking_send(job).ok()?;
        rx.recv().ok()
    }
}

impl Ledger {
    pub fn submit_block(&mut self, block: &Block) -> Result<Accepted, Error> {
        let before = self.chain.tip();
        let result = self.chain.accept(block, now())?;
        // A branch off the best chain, or the blocks a reorganization replaced.
        match &result {
            Accepted::Side => self.watch(block.header.id()),
            Accepted::Best {
                reorganized: true, ..
            } => self.watch(before),
            _ => {}
        }
        if let Accepted::Best {
            returned,
            reorganized,
        } = &result
        {
            let old = std::mem::take(&mut self.pool);
            for (id, p) in old {
                self.keep(id, p);
            }
            for tx in returned {
                let p = Pooled {
                    tx: tx.clone(),
                    public: true,
                    until: self.chain.height() + WAIT,
                };
                self.keep(tx.id(self.chain.chain_id()), p);
            }
            match *reorganized {
                true => self.catch_up(),
                false => self.scan(block),
            }
            let _ = self.events.send(Event::Tip(self.chain.tip()));
        }
        Ok(result)
    }
    /// Re-admits a transaction whose proof was already checked by this node.
    fn keep(&mut self, id: Hash, p: Pooled) {
        if p.until >= self.chain.height()
            && self.chain.state.admissible(&p.tx, 0).is_ok()
            && self.conflicts(&p.tx).is_empty()
        {
            self.pool.insert(id, p);
        }
    }
    /// Waiting transactions that spend a note `tx` spends, with their fees.
    fn conflicts(&self, tx: &Tx) -> Vec<(Hash, u64)> {
        let shares = |p: &Pooled| p.tx.nullifiers.iter().any(|n| tx.nullifiers.contains(n));
        self.pool
            .iter()
            .filter(|(_, p)| shares(p))
            .map(|(id, p)| (*id, p.tx.fee))
            .collect()
    }
    /// The fee that puts a payment in the next block if nobody offers more meanwhile: the
    /// minimum unless a whole block of payments is already waiting, and never more than
    /// [`MAX_FEE_STEPS`] times the minimum.
    pub fn suggested_fee(&self) -> u64 {
        let min = self.chain.params().min_fee;
        let public = self.pool.values().filter(|p| p.public);
        let mut fees: Vec<u64> = public.map(|p| p.tx.fee).collect();
        fees.sort_unstable_by_key(|f| std::cmp::Reverse(*f));
        let beat = fees.get(MAX_TXS - 1).map_or(min, |f| f.saturating_add(min));
        beat.min(min.saturating_mul(MAX_FEE_STEPS))
    }
    /// Whether there is room for `tx` among the waiting transactions: none if not,
    /// otherwise those that must leave for it, if any.
    fn room(&self, tx: &Tx) -> Option<Vec<Hash>> {
        let rivals = self.conflicts(tx);
        if !rivals.is_empty() {
            let fees = rivals.iter().fold(0u64, |s, (_, f)| s.saturating_add(*f));
            let outbids = tx.fee >= fees.saturating_mul(REPLACE);
            return outbids.then(|| rivals.into_iter().map(|(id, _)| id).collect());
        }
        if self.pool.len() < MAX_POOL {
            return Some(vec![]);
        }
        // Each step up pays a minimum fee more, so pushing others out is not free.
        let low = self.pool.iter().min_by_key(|(id, p)| (p.tx.fee, **id));
        let (id, low) = low.expect("a full pool");
        let enough = low.tx.fee.saturating_add(self.chain.params().min_fee);
        (tx.fee >= enough).then(|| vec![*id])
    }
    /// Whether `tx` would be taken in if its proof and signature are right; false for one
    /// that waits here already. Cheap, so it comes before the proof is checked.
    pub fn wants(&self, tx: &Tx) -> bool {
        !self.pool.contains_key(&tx.id(self.chain.chain_id()))
            && self.room(tx).is_some()
            && self.chain.state.admissible(tx, 0).is_ok()
    }
    /// Applies every admission rule; returns the waiting transactions that must leave.
    /// `proven` when [`Tx::check`] passed already.
    fn admit(&mut self, tx: &Tx, proven: bool) -> Result<Vec<Hash>, Rejected> {
        let leaves = self.room(tx).ok_or(Rejected::Unwanted)?;
        let checked = match proven {
            true => self.chain.check_proven_tx(tx),
            false => self.chain.check_tx(tx),
        };
        checked.map_err(|e| match e {
            Invalid::Tx(..) => Rejected::Invalid(e),
            _ => Rejected::Unwanted,
        })?;
        Ok(leaves)
    }
    pub fn submit_tx(&mut self, tx: Tx, public: bool) -> Result<Hash, Rejected> {
        self.submit(tx, public, false)
    }
    /// [`Self::submit_tx`], with `proven` when [`Tx::check`] passed already.
    pub fn submit(&mut self, tx: Tx, public: bool, proven: bool) -> Result<Hash, Rejected> {
        let id = tx.id(self.chain.chain_id());
        if self.pool.contains_key(&id) {
            if public {
                self.publish(&id);
            }
            return Ok(id);
        }
        for v in self.admit(&tx, proven)? {
            self.pool.remove(&v);
        }
        let until = self.chain.height() + WAIT;
        self.pool.insert(id, Pooled { tx, public, until });
        if public {
            let _ = self.events.send(Event::Public(id));
        }
        Ok(id)
    }
    /// Every admission rule a node applies, without keeping the transaction.
    pub fn trial(&mut self, tx: &Tx) -> Result<(), Rejected> {
        self.admit(tx, false).map(|_| ())
    }
    /// Key for this wallet's local records, so they open only with the wallet's secrets.
    pub fn record_key(&self) -> Option<frith_core::crypto::Key> {
        self.wallet.as_ref().map(|w| w.secrets.record_key())
    }
    pub fn publish(&mut self, id: &Hash) {
        if let Some(p) = self.pool.get_mut(id)
            && !p.public
        {
            p.public = true;
            let _ = self.events.send(Event::Public(*id));
        }
    }
    pub fn public_tx(&self, id: &Hash) -> Option<Tx> {
        self.pool.get(id).filter(|p| p.public).map(|p| p.tx.clone())
    }
    pub fn public_ids(&self) -> Vec<Hash> {
        let public = self.pool.iter().filter(|(_, p)| p.public);
        public.map(|(id, _)| *id).collect()
    }
    pub fn has_tx(&self, id: &Hash) -> bool {
        self.pool.contains_key(id)
    }
    /// Whether it waits here and is past its private path.
    pub fn is_public(&self, id: &Hash) -> bool {
        self.pool.get(id).is_some_and(|p| p.public)
    }
    pub fn template(
        &mut self,
        lane: u8,
        payouts: &dyn Fn(u64) -> Vec<(Hash, u64)>,
    ) -> Result<(Block, Hash), Error> {
        let txs: Vec<Tx> = self.pool.values().map(|p| p.tx.clone()).collect();
        let block = self.chain.template(lane, &txs, now(), payouts)?;
        Ok((block, self.chain.next_seed()))
    }

    pub fn open_wallet(&mut self, secrets: Secrets) -> Result<Address, wallet::Error> {
        let address = secrets.address()?;
        self.wallet = Some(Wallet::new(secrets, self.chain.params())?);
        self.rescan();
        Ok(address)
    }
    /// Uses receiving addresses `0..count`; `rescan` finds what was already paid to them,
    /// for example after restoring a wallet. Returns how many are in use.
    pub fn use_addresses(&mut self, count: u32, rescan: bool) -> Result<u32, wallet::Error> {
        let w = self.wallet.as_mut().ok_or(wallet::Error::KeyMissing)?;
        let before = w.addresses_in_use();
        w.use_addresses(count)?;
        let after = w.addresses_in_use();
        if rescan && after > before {
            self.rescan();
        }
        Ok(after)
    }
    pub fn address_count(&self) -> u32 {
        self.wallet.as_ref().map_or(0, |w| w.addresses_in_use())
    }
    /// Receiving address `index`, if it is in use.
    pub fn address_at(&self, index: u32) -> Option<Address> {
        let w = self.wallet.as_ref()?;
        (index < w.addresses_in_use())
            .then(|| w.secrets.address_at(index).ok())
            .flatten()
    }
    fn rescan(&mut self) {
        self.marks.clear();
        self.catch_up();
    }
    /// Brings the wallet to the tip from the last mark on the best chain, or from the start.
    fn catch_up(&mut self) {
        let Some(old) = &self.wallet else {
            return;
        };
        let chain = &self.chain;
        self.marks
            .retain(|(id, w)| chain.at(w.height()) == Some(*id));
        let start = match self.marks.last() {
            Some((_, w)) => Ok(w.clone()),
            None => Wallet::new(old.secrets.clone(), chain.params()),
        };
        let in_use = old.addresses_in_use();
        let start = start.and_then(|mut w| w.use_addresses(in_use).map(|()| w));
        let Ok(start) = start else {
            return;
        };
        let from = start.height() + 1;
        self.wallet = Some(start);
        for h in from..=self.chain.height() {
            let id = self.chain.at(h).expect("active height");
            match self.chain.block(&id) {
                Ok(Some(b)) => self.scan(&b),
                _ => eprintln!("block {h} is unreadable: the balance lacks its payments"),
            }
        }
    }
    /// Scans the next block of the best chain.
    fn scan(&mut self, block: &Block) {
        let Some(w) = &mut self.wallet else {
            return;
        };
        let height = block.header.height;
        let added = self.chain.leaves_added(height);
        w.scan(self.chain.params(), block, &self.chain.state.tree, added);
        if height.is_multiple_of(MARK) && height + 2 * MARK > self.chain.height() {
            self.marks.push((block.header.id(), w.clone()));
            if self.marks.len() > 2 {
                self.marks.remove(0);
            }
        }
    }
    /// Whether this node seems cut off from most of the mining: over the last
    /// [`CUT_OFF_WINDOW`] seconds its chain has gained under a quarter of the blocks the
    /// target spacing gives. A small side of a split network sees exactly this, and its
    /// recent blocks are replaced once the sides meet. Returns the blocks seen, the blocks
    /// expected, the first height in the window and the wallet's unspent value received
    /// from that height on, which could be reversed.
    pub fn cut_off(&self, now: u64) -> Option<CutOff> {
        let p = self.chain.params();
        let start = now.saturating_sub(CUT_OFF_WINDOW).max(p.genesis_time);
        let expected = now.saturating_sub(start) / p.spacing.max(1);
        let mut seen = 0;
        let mut height = self.chain.height();
        while height > 0 {
            let time = self.chain.at(height).and_then(|id| self.chain.header(&id));
            if time.is_none_or(|h| h.time <= start) {
                break;
            }
            seen += 1;
            height -= 1;
        }
        if expected < 12 || seen * 4 >= expected {
            return None;
        }
        let from = height + 1;
        let spent = |n: &Hash| self.chain.state.is_spent(n);
        let at_risk = self.wallet.as_ref().map_or(0, |w| {
            let recent = w.unspent(&spent).into_iter().filter(|o| o.height >= from);
            recent.map(|o| o.note.value).sum()
        });
        Some(CutOff {
            seen,
            expected,
            from,
            at_risk,
        })
    }
    /// [`Chain::accept_headers`], noting a competing branch they show even when its blocks
    /// are not wanted.
    pub fn accept_headers(&mut self, headers: &[Header], at: u64) -> Result<bool, Error> {
        let fetch = self.chain.accept_headers(headers, at)?;
        if let Some(last) = headers.last() {
            self.watch(last.id());
        }
        Ok(fetch)
    }
    /// Records the branch ending at `id` if it competes with the best chain. Headers that
    /// only extend the tip are blocks still to come, not a rival.
    fn watch(&mut self, id: Hash) {
        if let Some((fork, length)) = self.branch(id)
            && length >= RIVAL_BLOCKS
            && fork < self.chain.height()
        {
            let deeper = self
                .rival
                .is_none_or(|r| fork <= r.fork || now() > r.seen + RIVAL_HOLD);
            if deeper {
                self.rival = Some(Rival {
                    fork,
                    length,
                    seen: now(),
                });
            }
        }
    }
    /// The fork height and length of the branch ending at `id`, if it left the best chain.
    fn branch(&self, mut id: Hash) -> Option<(u64, u64)> {
        let top = self.chain.known_header(&id)?.height;
        loop {
            let h = self.chain.known_header(&id)?;
            if self.chain.at(h.height) == Some(id) {
                return (h.height < top).then_some((h.height, top - h.height));
            }
            id = h.prev;
        }
    }
    /// A competing branch seen within [`RIVAL_HOLD`].
    pub fn rival(&self) -> Option<Rival> {
        self.rival.filter(|r| now() <= r.seen + RIVAL_HOLD)
    }
    fn block_work(&self, height: u64) -> Option<f64> {
        let c = &self.chain;
        let here = c.work_at(&c.at(height)?)?;
        let below = c.work_at(&c.at(height.checked_sub(1)?)?)?;
        Some(as_f64(&(here - below)))
    }
    pub fn pace(&self) -> Pace {
        let tip = self.chain.height();
        let window = |end: u64| -> Vec<f64> {
            (end.saturating_sub(NORMAL_WINDOW - 1).max(1)..=end)
                .filter_map(|h| self.block_work(h))
                .collect()
        };
        let older = tip
            .checked_sub(NORMAL_WINDOW)
            .map_or(0.0, |end| median(window(end)));
        let normal = median(window(tip)).max(older);
        let recent = (tip.saturating_sub(RECENT - 1).max(1)..=tip)
            .filter_map(|h| self.block_work(h))
            .collect();
        let recent = match normal > 0.0 {
            true => (median(recent) / normal).clamp(0.0, 1.0),
            false => 1.0,
        };
        Pace { normal, recent }
    }
    /// How final each payment is. Reversing a payment means redoing the work of every
    /// block above it, which costs about what miners earn for that work while mining is
    /// competitive. Each block counts its reward scaled by its work against the usual
    /// level, so when mining slows, its blocks count for less and payments wait for more
    /// of them. A payment is final once the blocks above it count for twice its value,
    /// with at least [`MIN_DEPTH`] blocks, and no competing branch forked below it was seen
    /// within [`RIVAL_HOLD`]. Hardware built for another coin's algorithm can be turned on
    /// this chain for less, so a young network should wait longer than advised.
    fn receipts_of<'a>(&self, notes: impl Iterator<Item = &'a Owned>) -> Vec<Receipt> {
        let notes: Vec<&Owned> = notes.collect();
        let c = &self.chain;
        let (tip, p) = (c.height(), c.params());
        let pace = self.pace();
        let need = notes
            .iter()
            .map(|o| 2.0 * o.note.value as f64)
            .fold(0.0, f64::max);
        let oldest = notes.iter().map(|o| o.height).min().unwrap_or(tip);
        // counted[d] is what the d + 1 blocks from the tip down count for.
        let mut counted = vec![];
        let mut total = 0.0;
        for h in (oldest.max(1)..=tip).rev() {
            if total >= need && tip - h >= MIN_DEPTH {
                break;
            }
            let share = match pace.normal > 0.0 {
                true => self
                    .block_work(h)
                    .map_or(0.0, |w| (w / pace.normal).min(1.0)),
                false => 1.0,
            };
            total += p.subsidy(h) as f64 * share;
            counted.push(total);
        }
        let rate = (p.subsidy(tip + 1) as f64 * pace.recent).max(1.0);
        let rival = self.rival();
        let spent = |n: &Hash| c.state.is_spent(n);
        notes
            .into_iter()
            .map(|o| {
                let depth = tip.saturating_sub(o.height) + 1;
                let goal = 2.0 * o.note.value as f64;
                // Past the walk, everything above counts at least its last total.
                let have = counted
                    .get(usize::try_from(depth - 1).unwrap_or(usize::MAX))
                    .or(counted.last())
                    .copied()
                    .unwrap_or(0.0);
                let reached = counted
                    .iter()
                    .position(|&x| x >= goal)
                    .map(|d| d as u64 + 1);
                let secured = have >= goal && depth >= MIN_DEPTH;
                let advised = match reached.filter(|d| *d <= depth) {
                    Some(d) => d.max(MIN_DEPTH),
                    None => depth + ((goal - have).max(0.0) / rate).ceil() as u64,
                };
                Receipt {
                    height: o.height,
                    value: o.note.value,
                    depth,
                    advised: advised.max(MIN_DEPTH),
                    secured,
                    held: rival.is_some_and(|r| o.height > r.fork),
                    origin: o.origin,
                    spent: spent(&o.nullifier),
                }
            })
            .collect()
    }
    /// Every note this wallet received from `from` on, spent or not, oldest first: what an
    /// exchange reads to credit deposits.
    pub fn received(&self, from: u64) -> Vec<Receipt> {
        let Some(w) = &self.wallet else {
            return vec![];
        };
        let mut out = self.receipts_of(w.notes.iter().filter(|o| o.height >= from));
        out.sort_by_key(|r| (r.height, r.origin.tx, r.origin.index));
        out
    }
    /// Transactions waiting for a block.
    pub fn pool_len(&self) -> usize {
        self.pool.len()
    }
    /// Payments this wallet made that the chain recorded from `from` on, oldest first.
    pub fn sent(&self, from: u64) -> Vec<Sent> {
        let sent = self.wallet.iter().flat_map(|w| &w.sent);
        sent.filter(|s| s.height >= from).copied().collect()
    }
    fn moving_notes(&self) -> std::collections::HashSet<Hash> {
        self.pool.values().flat_map(|p| p.tx.nullifiers).collect()
    }
    /// Spendable and not-yet-mature amounts. Notes in a payment that waits for a block are
    /// not spendable: see [`Self::moving`].
    pub fn balance(&self) -> (u64, u64) {
        let used = self.moving_notes();
        let spent = |n: &Hash| self.chain.state.is_spent(n) || used.contains(n);
        self.wallet
            .as_ref()
            .map_or((0, 0), |w| (w.balance(&spent), w.waiting()))
    }
    /// Value of this wallet's notes in payments that wait for a block. What they do not pay
    /// away comes back as change when one takes them.
    pub fn moving(&self) -> u64 {
        let used = self.moving_notes();
        let free = |n: &Hash| self.chain.state.is_spent(n) || !used.contains(n);
        self.wallet.as_ref().map_or(0, |w| w.balance(&free))
    }
    fn with_wallet<T>(
        &self,
        f: impl FnOnce(&Wallet, &View) -> Result<T, wallet::Error>,
    ) -> Result<T, wallet::Error> {
        let wallet = self.wallet.as_ref().ok_or(wallet::Error::KeyMissing)?;
        let used = self.moving_notes();
        let height = self.chain.height();
        let planned = |n: &Hash| self.reserved.get(n).is_some_and(|e| *e >= height);
        let spent = |n: &Hash| self.chain.state.is_spent(n) || used.contains(n) || planned(n);
        f(
            wallet,
            &View {
                params: self.chain.params(),
                tree: &self.chain.state.tree,
                spent: &spent,
            },
        )
    }
    /// [`Wallet::movements`] of this wallet in `block`, which must be on the best chain.
    pub fn movements(&self, block: &Block) -> Vec<Movement> {
        let chain = self.chain.chain_id();
        self.wallet
            .as_ref()
            .map_or(vec![], |w| w.movements(chain, block))
    }
    /// The best chain's block at `height` with the note tree leaves it added.
    pub fn recorded(&self, height: u64) -> Option<Recorded> {
        let block = self.chain.block(&self.chain.at(height)?).ok()??;
        let added = self.chain.leaves_added(height);
        Some(Recorded {
            block,
            first: added.start,
            leaves: self.chain.state.tree.leaves().get(added)?.to_vec(),
        })
    }
    /// Follows a payment recorded at `height` back through this wallet.
    pub fn origins(&self, tx: Hash, height: u64) -> Result<origin::Plan, wallet::Error> {
        let w = self.wallet.as_ref().ok_or(wallet::Error::KeyMissing)?;
        let chain = *self.chain.chain_id();
        w.origins(chain, tx, height, &|h, id| {
            let block = self.chain.block(&self.chain.at(h)?).ok()??;
            block.txs.into_iter().find(|t| t.id(&chain) == *id)
        })
    }
    /// This wallet's secrets, for a program in this process that reads what customers
    /// sealed to it.
    pub fn secrets(&self) -> Option<&Secrets> {
        self.wallet.as_ref().map(|w| &w.secrets)
    }
    pub fn account(&self) -> Option<Account> {
        let w = self.wallet.as_ref()?;
        let spent = |n: &Hash| self.chain.state.is_spent(n);
        Some(Account {
            address: w.secrets.address().ok()?.to_string(),
            height: self.chain.height(),
            tip: self.chain.tip(),
            notes: w
                .unspent(&spent)
                .iter()
                .map(|o| (o.position, o.note.value, o.origin))
                .collect(),
        })
    }
    /// Transactions waiting for a block that may be shown to anyone.
    pub fn public_pool(&self) -> Vec<Hash> {
        let mut ids = self.public_ids();
        ids.sort_unstable();
        ids
    }
    /// Whether this node's wallet can pay by itself. A watch-only wallet only plans.
    pub fn can_sign(&self) -> bool {
        self.wallet
            .as_ref()
            .is_some_and(|w| w.secrets.spend.is_some())
    }
    /// Plans a payment for a signer elsewhere keeping its notes out of
    /// other plans for [`WAIT`] blocks or until [`Ledger::release`].
    pub fn plan(&mut self, to: &[(Address, u64)], fee: u64) -> Result<Request, wallet::Error> {
        let request = self.with_wallet(|w, v| w.pay_request(v, to, fee))?;
        self.reserve(&request);
        Ok(request)
    }
    /// Plans publishing this wallet's address, for a signer elsewhere.
    pub fn plan_publish(&mut self, fee: u64) -> Result<Request, wallet::Error> {
        let request = self.with_wallet(|w, v| w.publish_request(v, fee))?;
        self.reserve(&request);
        Ok(request)
    }
    fn reserve(&mut self, request: &Request) {
        let height = self.chain.height();
        self.reserved.retain(|_, until| *until >= height);
        if let Some(w) = &self.wallet {
            for p in &request.inputs {
                if let Some(o) = w.notes.iter().find(|o| o.position == p.position) {
                    self.reserved.insert(o.nullifier, height + WAIT);
                }
            }
        }
    }
    /// The full address published under a short address's directory key.
    pub fn lookup(&self, id: &[u8; 32]) -> Option<Vec<u8>> {
        self.chain.state.published(id).map(<[u8]>::to_vec)
    }
    /// Publishes this wallet's address, so payers can use its short form.
    pub fn create_publish(&self, fee: u64) -> Result<Tx, wallet::Error> {
        self.with_wallet(|w, v| w.publish(v, fee))
    }
    /// Frees the notes of every plan not yet signed and sent.
    pub fn release(&mut self) -> usize {
        std::mem::take(&mut self.reserved).len()
    }
    /// One transaction paying up to fifteen recipients.
    pub fn create_many(&self, to: &[(Address, u64)], fee: u64) -> Result<Tx, wallet::Error> {
        self.with_wallet(|w, v| w.pay_many(v, to, fee))
    }
    pub fn create(&self, to: &Address, amount: u64, fee: u64) -> Result<Tx, wallet::Error> {
        self.with_wallet(|w, v| w.pay(v, to, amount, fee))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use frith_core::{
        params::{LANES, Params},
        pow::Hasher,
    };

    /// A ledger whose wallet can pay, and one payment from it.
    fn ledger() -> (Ledger, Tx) {
        let me = Secrets::generate();
        let other = || Secrets::generate().address().unwrap().owner;
        let p = Params::test([me.address().unwrap().owner, other(), other()]);
        let mut l = Ledger {
            chain: Chain::memory(p.clone()).unwrap(),
            pool: HashMap::new(),
            wallet: None,
            events: broadcast::channel(16).0,
            rival: None,
            reserved: HashMap::new(),
            marks: vec![],
        };
        let mut h = Hasher::new(p.pow, false);
        for i in 0..4u64 {
            let miner = other();
            let time = p.genesis_time + (i + 1) * p.spacing;
            let lane = (i % LANES as u64) as u8;
            let mut b = l
                .chain
                .template(lane, &[], time, &|r| vec![(miner, r)])
                .unwrap();
            let seed = l.chain.next_seed();
            while h.hash(lane, &seed, &frith_core::encode(&b.header)).unwrap() > b.header.target {
                b.header.nonce += 1;
            }
            l.submit_block(&b).unwrap();
        }
        l.open_wallet(me).unwrap();
        let to = Secrets::generate().address().unwrap();
        let tx = l.create(&to, 500, 10).unwrap();
        (l, tx)
    }
    /// Stands in for checked transactions: other notes, another fee, the same proof.
    fn fill(l: &mut Ledger, tx: &Tx, count: usize, fee: impl Fn(usize) -> u64) {
        for i in 0..count {
            let mut t = tx.clone();
            let fresh = || frith_core::digest_bytes(&frith_shield::hash::random_digest());
            (t.fee, t.nullifiers) = (fee(i), [fresh(), fresh()]);
            let id = t.id(l.chain.chain_id());
            l.pool.insert(
                id,
                Pooled {
                    tx: t,
                    public: true,
                    until: u64::MAX,
                },
            );
        }
    }

    #[test]
    fn a_full_pool_takes_payments_that_offer_more() {
        let (mut l, tx) = ledger();
        fill(&mut l, &tx, MAX_POOL, |i| 10 + i as u64);
        // The same fee as the lowest, or just above it, is not worth a place.
        assert_eq!(l.submit_tx(tx.clone(), true), Err(Rejected::Unwanted));
        assert_eq!(l.trial(&tx), Err(Rejected::Unwanted));
        let to = Secrets::generate().address().unwrap();
        let better = l.create(&to, 500, 20).unwrap();
        let id = l.submit_tx(better, true).unwrap();
        assert_eq!(l.pool.len(), MAX_POOL);
        assert!(l.pool.contains_key(&id));
        assert_eq!(l.pool.values().filter(|p| p.tx.fee == 10).count(), 0);
    }
    /// Solves and adds a block paying `miner`.
    fn mine(l: &mut Ledger, miner: Hash) -> Block {
        let p = l.chain.params().clone();
        let height = l.chain.height();
        let time = p.genesis_time + (height + 1) * p.spacing;
        let lane = (height % LANES as u64) as u8;
        let payouts = |r| vec![(miner, r)];
        let mut b = l.chain.template(lane, &[], time, &payouts).unwrap();
        let (mut h, seed) = (Hasher::new(p.pow, false), l.chain.next_seed());
        while h.hash(lane, &seed, &frith_core::encode(&b.header)).unwrap() > b.header.target {
            b.header.nonce += 1;
        }
        l.submit_block(&b).unwrap();
        b
    }
    /// After a reorganization the wallet goes on from its last mark, and knows exactly what
    /// a scan from the first block would.
    #[test]
    fn a_reorganization_is_scanned_from_the_last_mark() {
        let (mut l, _) = ledger();
        let (mut rival, _) = ledger();
        let secrets = l.wallet.as_ref().unwrap().secrets.clone();
        let me = secrets.address().unwrap().owner;
        rival.chain = Chain::memory(l.chain.params().clone()).unwrap();
        rival.wallet = None;
        while l.chain.height() < MARK + 5 {
            mine(&mut l, me);
        }
        for h in 1..=MARK + 3 {
            let b = l.chain.block(&l.chain.at(h).unwrap()).unwrap().unwrap();
            rival.submit_block(&b).unwrap();
        }
        let stranger = Secrets::generate().address().unwrap().owner;
        let before = l.balance();
        for _ in 0..4 {
            let b = mine(&mut rival, stranger);
            l.submit_block(&b).unwrap();
        }
        assert_eq!(l.chain.tip(), rival.chain.tip());
        assert_eq!(l.marks.len(), 1);
        assert_eq!(l.marks[0].1.height(), MARK);
        let seen = |l: &Ledger| {
            let notes = l.wallet.as_ref().unwrap().notes.iter();
            let notes: Vec<_> = notes.map(|o| (o.position, o.nullifier)).collect();
            (l.balance(), notes)
        };
        let after = seen(&l);
        assert_ne!(after.0, before);
        l.rescan();
        assert_eq!(seen(&l), after);
    }
    /// Spending the same note again takes twice the fee of what already waits.
    #[test]
    fn doubling_the_fee_replaces_a_waiting_transaction() {
        let (mut l, tx) = ledger();
        let first = l.submit_tx(tx.clone(), true).unwrap();
        let v = frith_core::wallet::View {
            params: l.chain.params(),
            tree: &l.chain.state.tree,
            spent: &|_| false,
        };
        let to = Secrets::generate().address().unwrap();
        let pay = |fee| l.wallet.as_ref().unwrap().pay(&v, &to, 400, fee).unwrap();
        let (close, double) = (pay(19), pay(20));
        assert_eq!(l.submit_tx(close.clone(), true), Err(Rejected::Unwanted));
        assert_eq!(l.trial(&close), Err(Rejected::Unwanted));
        let second = l.submit_tx(double, true).unwrap();
        assert!(!l.has_tx(&first) && l.has_tx(&second));
        assert_eq!(l.submit_tx(tx, true), Err(Rejected::Unwanted));
        assert_eq!(l.pool_len(), 1);
        // A replacement that fails its checks removes nothing.
        let mut forged = close;
        forged.fee = 1_000;
        assert!(matches!(
            l.submit_tx(forged, true),
            Err(Rejected::Invalid(_))
        ));
        assert!(l.has_tx(&second));
    }
    /// A payment that no block takes is dropped, which frees its notes; so does a plan that
    /// nobody signs. Both outlast the same number of blocks.
    #[test]
    fn a_payment_that_waits_too_long_frees_its_notes() {
        let (mut l, tx) = ledger();
        let to = Secrets::generate().address().unwrap();
        let miner = Secrets::generate().address().unwrap().owner;
        let id = l.submit_tx(tx, true).unwrap();
        for _ in 0..WAIT {
            mine(&mut l, miner);
        }
        assert!(l.has_tx(&id));
        mine(&mut l, miner);
        assert!(!l.has_tx(&id));
        l.release();
        while l.plan(&[(to.clone(), 500)], 10).is_ok() {}
        for _ in 0..=WAIT {
            assert!(l.plan(&[(to.clone(), 500)], 10).is_err());
            mine(&mut l, miner);
        }
        assert!(l.plan(&[(to, 500)], 10).is_ok());
    }

    /// Offers a stand-in for a checked payment, by the rules of [`Ledger::submit_tx`].
    fn offer(l: &mut Ledger, tx: &Tx, fee: u64) -> Option<Hash> {
        let mut t = tx.clone();
        let fresh = || frith_core::digest_bytes(&frith_shield::hash::random_digest());
        (t.fee, t.nullifiers) = (fee, [fresh(), fresh()]);
        for v in l.room(&t)? {
            l.pool.remove(&v);
        }
        let id = t.id(l.chain.chain_id());
        l.pool.insert(
            id,
            Pooled {
                tx: t,
                public: true,
                until: u64::MAX,
            },
        );
        Some(id)
    }
    /// Spam: someone refills the pool with payments at a chosen fee before every block,
    /// while others pay now and then. Paying a little more than the spammer is enough.
    #[test]
    fn spam_must_outbid_everyone_to_delay_anyone() {
        let (mut l, mut tx) = ledger();
        tx.proof.clear();
        println!("spam fee, honest fee (minimum fees), mined in the next block, refused");
        for (spam, honest) in [(1, 1), (1, 2), (5, 5), (5, 6), (20, 2)] {
            l.pool.clear();
            let (mut next, mut refused) = (0, 0);
            const BLOCKS: usize = 60;
            for _ in 0..BLOCKS {
                while offer(&mut l, &tx, spam * 10).is_some() && l.pool.len() < MAX_POOL {}
                let mine: Vec<Hash> = (0..5)
                    .filter_map(|_| offer(&mut l, &tx, honest * 10))
                    .collect();
                refused += 5 - mine.len();
                let all: Vec<Tx> = l.pool.values().map(|p| p.tx.clone()).collect();
                let order = frith_core::chain::queue(&all);
                let block: Vec<Hash> = order[..24]
                    .iter()
                    .map(|t| t.id(l.chain.chain_id()))
                    .collect();
                next += mine.iter().filter(|id| block.contains(id)).count();
                for id in block {
                    l.pool.remove(&id);
                }
            }
            let share = |n: usize| n * 100 / (BLOCKS * 5);
            println!(
                "{spam:>3} {honest:>3}  {:>3}%  {:>3}%",
                share(next),
                share(refused)
            );
            if honest > spam {
                assert_eq!((share(next), refused), (100, 0));
            }
        }
        // A wallet finds that fee by itself, and pays the minimum when nobody is waiting.
        l.pool.clear();
        assert_eq!(l.suggested_fee(), 10);
        fill(&mut l, &tx, MAX_TXS - 1, |_| 70);
        assert_eq!(l.suggested_fee(), 10);
        fill(&mut l, &tx, MAX_POOL - MAX_TXS + 1, |_| 70);
        assert_eq!(l.suggested_fee(), 80);
        let fee = l.suggested_fee();
        assert!(offer(&mut l, &tx, fee).is_some());
        fill(&mut l, &tx, MAX_TXS, |_| 1_000_000);
        assert_eq!(l.suggested_fee(), 10 * MAX_FEE_STEPS);
        let p = Params::testnet([Hash::ZERO; 3]);
        let coins = |fee: u64| fee as f64 / frith_core::params::COIN as f64;
        let per_day = 24 * 86_400 / p.spacing;
        println!(
            "filling every block at the minimum fee: {:.2} coins a day",
            coins(per_day * p.min_fee)
        );
    }
}
