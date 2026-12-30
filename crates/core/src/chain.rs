//! Block index, most-work selection, reorganization and durable storage.
use crate::{
    Hash, Target, decode, encode,
    params::{LANES, MAX_TXS, Params, VERSION},
    pow::{Hasher, Skew, WorkJob, next_skew, next_target, score, seed_height},
    state::{Invalid, State, Undo},
    tx::{Block, Header, Tx, body_hash},
};
use num_bigint::BigUint;
use redb::{
    CompactionMode, Database, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Old blocks of a light node as [`Pruned`], moved here from `BLOCKS`.
const PRUNED: TableDefinition<&[u8], &[u8]> = TableDefinition::new("pruned");
/// Memory for recently used pages of the database, whose own default is 1 GiB.
const CACHE_BYTES: usize = 128 << 20;
/// Blocks a light node keeps whole: about 33 hours at the target spacing.
pub const LIGHT_KEEP: u64 = 288;
/// A block without its transactions' proofs and signatures, and the hash of each
/// transaction as it was, so the header still commits to what is stored.
#[derive(Serialize, Deserialize)]
struct Pruned {
    block: Block,
    contents: Vec<Hash>,
}
/// The chain grows by at most 6.2 GB a day. At seven minutes a block this
/// is 6.17 GB, with room for 60 ordinary payments of about 490 KB or 55 batch payments.
pub const MAX_BLOCK: usize = 30_000_000;
/// Part of [`MAX_BLOCK`] set aside for the header and [`crate::params::MAX_PAYOUTS`] payouts.
const BLOCK_FRAME: usize = 20_000;
/// Side blocks within this many full-credit blocks of the tip are stored as they come.
/// A deeper branch is stored only once its headers show more work than the active chain:
/// a branch forked far back gets the easiest targets, so its blocks cost almost nothing.
const NEAR: u8 = 6;
/// Transactions of a replaced branch handed back to wait again: as many as a node keeps.
const RETURNED: usize = 300;
/// Headers kept for branches whose blocks have not arrived.
/// shortcut: cleared when full, so a flood of cheap headers restarts an honest header
/// download; keep the branches with the most work if that is ever seen.
const MAX_HEADERS: usize = if cfg!(test) { 20 } else { 100_000 };
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Chain,
    Orphan(Hash),
    Height,
    Lane,
    OldTime,
    /// Depends on the local clock, so it is never recorded as a permanent failure.
    FutureTime,
    Target,
    Work,
    Body,
    KnownInvalid,
    /// A side block far below the tip whose branch has not shown more work. Not stored.
    Unproven,
    State(Invalid),
    Storage(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Accepted {
    Duplicate,
    Side,
    /// New best chain, with the transactions that left the active chain.
    Best {
        returned: Vec<Tx>,
        reorganized: bool,
    },
}
#[derive(Clone)]
struct Entry {
    header: Header,
    /// Lane balance for the next block.
    skew: Skew,
    work: BigUint,
    invalid: bool,
}
/// The block database. After one failed write redb refuses every later one until it is
/// opened again, so this does that: a disk that was full or unplugged for a moment does not
/// stop the node.
struct Store {
    /// Absent only after it could not be opened again.
    db: Option<Database>,
    open: Box<dyn Fn() -> Result<Database, Error> + Send>,
    /// Keep what a start after a power cut needs with every commit. It costs a few
    /// milliseconds; without it that start reads the whole file.
    durable: bool,
    /// Why the last write failed, until one succeeds.
    trouble: Option<String>,
}
impl Store {
    fn new(
        durable: bool,
        open: impl Fn() -> Result<Database, Error> + Send + 'static,
    ) -> Result<Self, Error> {
        Ok(Self {
            db: Some(open()?),
            open: Box::new(open),
            durable,
            trouble: None,
        })
    }
    fn get(&self) -> Result<&Database, Error> {
        let closed = || Error::Storage("the chain file is closed".into());
        self.db.as_ref().ok_or_else(closed)
    }
    /// Commits what `change` does, opening the file again if it fails the first time.
    fn write(
        &mut self,
        change: impl Fn(&WriteTransaction) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let durable = self.durable;
        let commit = |db: &Database| {
            let mut txn = db.begin_write().map_err(storage)?;
            txn.set_quick_repair(durable);
            change(&txn)?;
            txn.commit().map_err(storage)
        };
        let mut done = self.get().and_then(commit);
        if done.is_err() {
            // Closed first: the file admits one user at a time.
            self.db = None;
            done = (self.open)().and_then(|db| {
                let done = commit(&db);
                self.db = Some(db);
                done
            });
        }
        self.trouble = done.as_ref().err().map(|e| format!("{e:?}"));
        done
    }
}
pub struct Chain {
    params: Params,
    id: Hash,
    store: Store,
    index: HashMap<Hash, Entry>,
    active: Vec<Hash>,
    undo: Vec<Undo>,
    pub state: State,
    hasher: Hasher,
    /// Headers whose work was already checked in parallel.
    proven: std::collections::HashSet<Hash>,
    /// Full-content hashes of transactions whose proofs this node has checked.
    verified: HashSet<Hash>,
    /// Blocks stored without proofs, which cannot be passed on.
    pruned: HashSet<Hash>,
    /// Drop proofs of blocks this far below the tip, if set.
    keep: Option<u64>,
    /// Active height up to which proofs have been dropped.
    cut: u64,
    /// Checked headers of blocks not stored yet.
    headers: HashMap<Hash, Entry>,
    /// Blocks of branches with more work, or supplied by the operator, that may be stored
    /// however far below the tip they fork.
    allowed: HashSet<Hash>,
}
fn storage(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}
/// Removes a chain file that a power cut left unfinished when it was being made. The
/// database writes its signature last, so a file that starts with zeros holds nothing.
fn discard_unfinished(path: &Path) -> std::io::Result<()> {
    use std::io::{ErrorKind, Read};
    let mut start = vec![];
    match std::fs::File::open(path) {
        Ok(f) => f.take(9).read_to_end(&mut start)?,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match unfinished(&start) {
        true => std::fs::remove_file(path),
        false => Ok(()),
    }
}
/// Drops the proofs and signatures: about 98% of a transaction, and nothing the state or a
/// wallet reads.
fn strip(block: &mut Block) {
    for tx in &mut block.txs {
        tx.proof = vec![];
        tx.signature = vec![];
    }
}
fn unfinished(start: &[u8]) -> bool {
    start.iter().all(|b| *b == 0)
}
/// Key under which a transaction whose proof was checked is remembered.
pub fn seen(tx: &Tx) -> Hash {
    crate::hash("frith/seen", &[&encode(tx)])
}

impl Chain {
    pub fn memory(params: Params) -> Result<Self, Error> {
        let open = || {
            let backend = redb::backends::InMemoryBackend::new();
            let db = Database::builder().create_with_backend(backend);
            db.map_err(storage)
        };
        Self::load(params, Store::new(false, open)?)
    }
    /// Stored blocks were fully validated before they were written. Reopening
    /// replays links, difficulty and state, but not work hashes or proofs.
    pub fn open(params: Params, path: &Path) -> Result<Self, Error> {
        discard_unfinished(path).map_err(storage)?;
        let path = path.to_path_buf();
        let open = move || {
            let mut db = Database::builder();
            db.set_cache_size(CACHE_BYTES);
            db.create(&path).map_err(storage)
        };
        Self::load(params, Store::new(true, open)?)
    }
    fn load(params: Params, store: Store) -> Result<Self, Error> {
        let state = State::genesis(&params).ok_or(Error::Malformed)?;
        let genesis = Block::genesis(&params, state.note_root());
        let id = genesis.header.id();
        let entry = Entry {
            header: genesis.header,
            skew: [0; LANES],
            work: BigUint::from(0u8),
            invalid: false,
        };
        let mut chain = Self {
            id: params.chain_id(),
            hasher: Hasher::new(params.pow, false),
            proven: Default::default(),
            params,
            store,
            index: HashMap::from([(id, entry)]),
            active: vec![id],
            undo: vec![],
            state,
            verified: HashSet::new(),
            pruned: HashSet::new(),
            keep: None,
            cut: 0,
            headers: HashMap::new(),
            allowed: HashSet::new(),
        };
        chain.store.write(|txn| {
            txn.open_table(PRUNED).map_err(storage)?;
            txn.open_table(BLOCKS).map_err(storage)?;
            let mut meta = txn.open_table(META).map_err(storage)?;
            let stored = meta
                .get("genesis")
                .map_err(storage)?
                .map(|v| v.value().to_vec());
            match stored {
                Some(g) if g != id.as_slice() => return Err(Error::Chain),
                Some(_) => {}
                None => {
                    meta.insert("genesis", id.as_slice()).map_err(storage)?;
                }
            }
            Ok(())
        })?;
        let read = chain.store.get()?.begin_read().map_err(storage)?;
        for entry in read
            .open_table(PRUNED)
            .map_err(storage)?
            .iter()
            .map_err(storage)?
        {
            let id = entry.map_err(storage)?.0.value().try_into();
            chain.pruned.insert(id.map_err(storage)?);
        }
        drop(read);
        for id in chain.stored_ids()? {
            let (block, body) = chain.stored_block(&id)?;
            chain.index_header(&block, body, None)?;
            let undo = chain
                .state
                .connect(&chain.params, &block, true, &|_| true)
                .map_err(Error::State)?;
            chain.undo.push(undo);
            chain.active.push(block.header.id());
        }
        Ok(chain)
    }
    /// Identities of the best chain in storage, oldest first.
    /// shortcut: opening reads every block twice, so that only one is in memory at a time;
    /// store the identities by height if starting becomes slow.
    fn stored_ids(&self) -> Result<Vec<Hash>, Error> {
        let read = self.store.get()?.begin_read().map_err(storage)?;
        let blocks = read.open_table(BLOCKS).map_err(storage)?;
        let pruned = read.open_table(PRUNED).map_err(storage)?;
        let meta = read.open_table(META).map_err(storage)?;
        let Some(tip) = meta.get("tip").map_err(storage)? else {
            return Ok(vec![]);
        };
        let mut at: Hash = tip.value().try_into().map_err(storage)?;
        let mut ids = vec![];
        while at != self.active[0] {
            let table = if self.pruned.contains(&at) {
                &pruned
            } else {
                &blocks
            };
            let bytes = table.get(at.as_slice()).map_err(storage)?;
            let bytes = bytes.ok_or(Error::Orphan(at))?;
            // Both forms of a stored block begin with its header.
            let (header, _): (Header, _) =
                postcard::take_from_bytes(bytes.value()).map_err(storage)?;
            ids.push(at);
            at = header.prev;
        }
        ids.reverse();
        Ok(ids)
    }
    /// A stored block with the hash of its full body.
    fn stored_block(&self, id: &Hash) -> Result<(Block, Hash), Error> {
        match self.pruned_block(id)? {
            Some(p) if p.contents.len() != p.block.txs.len() => Err(Error::Body),
            Some(p) => {
                let body = body_hash(&p.block.payouts, &p.contents);
                Ok((p.block, body))
            }
            None => {
                let block = self.whole_block(id)?.ok_or(Error::Orphan(*id))?;
                let body = block.body_hash();
                Ok((block, body))
            }
        }
    }
    pub fn params(&self) -> &Params {
        &self.params
    }
    pub fn chain_id(&self) -> &Hash {
        &self.id
    }
    pub fn height(&self) -> u64 {
        self.active.len() as u64 - 1
    }
    pub fn tip(&self) -> Hash {
        *self.active.last().expect("genesis is always present")
    }
    pub fn tip_work(&self) -> &BigUint {
        &self.index[&self.tip()].work
    }
    /// Where the leaves appended by the active block at `height` sit in the note tree.
    pub fn leaves_added(&self, height: u64) -> std::ops::Range<usize> {
        let at = |h: u64| match self.undo.get(h as usize) {
            Some(u) => u.leaves(),
            None => self.state.tree.len(),
        };
        match height {
            0 => 0..0,
            h => at(h - 1)..at(h),
        }
    }
    pub fn at(&self, height: u64) -> Option<Hash> {
        self.active.get(height as usize).copied()
    }
    pub fn contains(&self, id: &Hash) -> bool {
        self.index.contains_key(id)
    }
    /// Total work of the chain ending at `id`, if it is stored.
    pub fn work_at(&self, id: &Hash) -> Option<&BigUint> {
        self.index.get(id).map(|e| &e.work)
    }
    pub fn header(&self, id: &Hash) -> Option<&Header> {
        self.index.get(id).map(|e| &e.header)
    }
    /// The target the next block of each lane has to meet.
    pub fn next_targets(&self) -> [Target; LANES] {
        let e = &self.index[&self.tip()];
        let h = &e.header;
        std::array::from_fn(|l| next_target(&self.params, h.height, h.time, &e.skew, l as u8))
    }
    /// A stored block. On a light node the transactions of old blocks have no proof or
    /// signature; [`Chain::whole_block`] returns only blocks that can be passed on.
    pub fn block(&self, id: &Hash) -> Result<Option<Block>, Error> {
        match self.pruned_block(id)? {
            Some(p) => Ok(Some(p.block)),
            None => self.whole_block(id),
        }
    }
    pub fn whole_block(&self, id: &Hash) -> Result<Option<Block>, Error> {
        self.stored(BLOCKS, id)
    }
    fn pruned_block(&self, id: &Hash) -> Result<Option<Pruned>, Error> {
        match self.pruned.contains(id) {
            true => self.stored(PRUNED, id),
            false => Ok(None),
        }
    }
    fn stored<T: Serialize + DeserializeOwned>(
        &self,
        table: TableDefinition<&[u8], &[u8]>,
        id: &Hash,
    ) -> Result<Option<T>, Error> {
        let read = self.store.get()?.begin_read().map_err(storage)?;
        let table = read.open_table(table).map_err(storage)?;
        let bytes = table.get(id.as_slice()).map_err(storage)?;
        bytes
            .map(|b| decode(b.value()).ok_or(Error::Malformed))
            .transpose()
    }
    /// How many stored blocks have lost their proofs.
    pub fn pruned(&self) -> usize {
        self.pruned.len()
    }
    /// The work this node can show other nodes: none once it has dropped proofs, since
    /// a peer that claims work it cannot deliver is disconnected.
    pub fn offered_work(&self) -> BigUint {
        match self.pruned.is_empty() {
            true => self.tip_work().clone(),
            false => BigUint::ZERO,
        }
    }
    /// From now on drops the proofs and signatures of transactions more than `keep`
    /// blocks below the tip: about 98% of their size, and nothing the ledger or a wallet
    /// reads again. A chain already stored is pruned at once and its file made smaller.
    pub fn prune_below(&mut self, keep: u64) -> Result<(), Error> {
        self.keep = Some(keep);
        let before = self.pruned.len();
        self.prune()?;
        if self.pruned.len() > before
            && let Some(db) = &mut self.store.db
        {
            db.compact(CompactionMode::Balanced).map_err(storage)?;
        }
        Ok(())
    }
    fn prune(&mut self) -> Result<(), Error> {
        let Some(keep) = self.keep else {
            return Ok(());
        };
        let end = self.height().saturating_sub(keep);
        while self.cut < end {
            let to = end.min(self.cut + 32);
            let mut slim = vec![];
            for h in self.cut + 1..=to {
                let id = self.active[h as usize];
                if self.pruned.contains(&id) {
                    continue;
                }
                let mut block = self.whole_block(&id)?.ok_or(Error::Orphan(id))?;
                if block.txs.is_empty() {
                    continue;
                }
                let contents = block.txs.iter().map(Tx::content).collect();
                strip(&mut block);
                slim.push((id, encode(&Pruned { block, contents })));
            }
            if !slim.is_empty() {
                self.store.write(|txn| {
                    let mut blocks = txn.open_table(BLOCKS).map_err(storage)?;
                    let mut pruned = txn.open_table(PRUNED).map_err(storage)?;
                    for (id, bytes) in &slim {
                        blocks.remove(id.as_slice()).map_err(storage)?;
                        pruned
                            .insert(id.as_slice(), bytes.as_slice())
                            .map_err(storage)?;
                    }
                    Ok(())
                })?;
                self.pruned.extend(slim.iter().map(|(id, _)| *id));
            }
            self.cut = to;
        }
        Ok(())
    }
    /// Recent blocks, then exponentially older ones, ending at genesis.
    pub fn locator(&self) -> Vec<Hash> {
        let (mut out, mut h, mut step) = (vec![], self.active.len() - 1, 1);
        loop {
            out.push(self.active[h]);
            if h == 0 {
                return out;
            }
            if out.len() > 10 {
                step *= 2;
            }
            h = h.saturating_sub(step);
        }
    }
    /// Active blocks after the newest one in `locator`, up to the first this node can no
    /// longer pass on.
    pub fn after(&self, locator: &[Hash], max: usize) -> Vec<Hash> {
        let start = locator
            .iter()
            .find_map(|id| {
                let h = self.index.get(id)?.header.height as usize;
                (self.active.get(h) == Some(id)).then_some(h)
            })
            .unwrap_or(0);
        let next = self.active.iter().skip(start + 1);
        next.take(max)
            .take_while(|id| !self.pruned.contains(*id))
            .copied()
            .collect()
    }
    /// A stored block's entry, or a checked header's.
    fn entry(&self, id: &Hash) -> Option<&Entry> {
        self.index.get(id).or_else(|| self.headers.get(id))
    }
    fn ancestor(&self, mut id: Hash, height: u64) -> Hash {
        loop {
            let h = &self.entry(&id).expect("linked to genesis").header;
            if h.height <= height {
                return id;
            }
            if self.at(h.height) == Some(id) {
                return self.active[height as usize];
            }
            id = h.prev;
        }
    }
    fn median_time(&self, mut id: Hash) -> u64 {
        let mut times = vec![];
        for _ in 0..11 {
            let h = &self.entry(&id).expect("linked to genesis").header;
            times.push(h.time);
            if h.height == 0 {
                break;
            }
            id = h.prev;
        }
        times.sort_unstable();
        times[times.len() / 2]
    }
    /// Everything decidable without ledger state. `body` is the hash of the block's full
    /// body; `now` is absent for local storage.
    fn index_header(&mut self, block: &Block, body: Hash, now: Option<u64>) -> Result<(), Error> {
        let h = &block.header;
        let parent = self
            .index
            .get(&h.prev)
            .ok_or(Error::Orphan(h.prev))?
            .clone();
        let entry = self.check_header(h, &parent, now)?;
        if body != h.body {
            return Err(Error::Body);
        }
        let id = h.id();
        self.headers.remove(&id);
        self.index.insert(id, entry);
        Ok(())
    }
    /// Every rule a header must meet on top of `parent`; the work is checked when `now` is
    /// given, unless it already was.
    fn check_header(
        &mut self,
        h: &Header,
        parent: &Entry,
        now: Option<u64>,
    ) -> Result<Entry, Error> {
        if h.version != VERSION || h.chain != self.id {
            return Err(Error::Chain);
        }
        if parent.invalid {
            return Err(Error::KnownInvalid);
        }
        if h.height != parent.header.height + 1 {
            return Err(Error::Height);
        }
        if h.time <= self.median_time(h.prev) {
            return Err(Error::OldTime);
        }
        if usize::from(h.lane) >= LANES {
            return Err(Error::Lane);
        }
        let (p, ph) = (&self.params, &parent.header);
        if h.target != next_target(p, ph.height, ph.time, &parent.skew, h.lane) {
            return Err(Error::Target);
        }
        let total = &parent.work + score(p, ph.height, ph.time, &parent.skew, h.lane);
        let skew = next_skew(p, &parent.skew, h.lane);
        if let Some(now) = now {
            if h.time > now.saturating_add(self.params.max_future) {
                return Err(Error::FutureTime);
            }
            let id = h.id();
            if !self.proven.remove(&id) && !self.headers.contains_key(&id) {
                let seed = self.ancestor(h.prev, seed_height(h.height));
                let digest = self
                    .hasher
                    .hash(h.lane, &seed, &encode(h))
                    .map_err(Error::Storage)?;
                if digest > h.target {
                    return Err(Error::Work);
                }
            }
        }
        Ok(Entry {
            header: h.clone(),
            skew,
            work: total,
            invalid: false,
        })
    }
    /// Checks and keeps a linked run of headers whose first parent is known. Returns whether
    /// their blocks may be fetched: the run stays near the tip, or it ends on a branch with
    /// more work than the active chain, whose blocks are then all allowed.
    pub fn accept_headers(&mut self, headers: &[Header], now: u64) -> Result<bool, Error> {
        let Some(first) = headers.first() else {
            return Ok(false);
        };
        // Only between runs: dropping them inside one would cut it off from its parents.
        if self.headers.len() + headers.len() > MAX_HEADERS {
            self.headers.clear();
        }
        let mut last = first.prev;
        for h in headers {
            if h.prev != last {
                return Err(Error::Malformed);
            }
            last = h.id();
            if self.entry(&last).is_some() {
                continue;
            }
            let parent = self.entry(&h.prev).ok_or(Error::Orphan(h.prev))?.clone();
            let entry = self.check_header(h, &parent, Some(now))?;
            self.headers.insert(last, entry);
        }
        let work = |c: &Self, id: &Hash| c.entry(id).map(|e| e.work.clone());
        let end = work(self, &last).ok_or(Error::Orphan(last))?;
        if end > self.tip_work() + self.margin() {
            if self.allowed.len() >= MAX_HEADERS {
                self.allowed.clear();
            }
            let mut at = last;
            while let Some(e) = self.headers.get(&at) {
                self.allowed.insert(at);
                at = e.header.prev;
            }
            return Ok(true);
        }
        let start = work(self, &first.id()).ok_or(Error::Orphan(first.id()))?;
        Ok(start + self.near() >= *self.tip_work())
    }
    /// Lets a block the operator supplies join a branch however deep.
    pub fn allow(&mut self, id: Hash) {
        self.allowed.insert(id);
    }
    /// A stored block's header, or a checked header whose block is not stored.
    pub fn known_header(&self, id: &Hash) -> Option<&Header> {
        self.entry(id).map(|e| &e.header)
    }
    /// Total work at a stored block or a checked header.
    pub fn header_work(&self, id: &Hash) -> Option<&BigUint> {
        self.entry(id).map(|e| &e.work)
    }
    /// Work checks for a linked run of new headers whose first parent is stored, so
    /// they can run in parallel (see [`crate::pow::Checker`]) before the blocks arrive
    /// at [`Self::accept`] in order.
    pub fn work_jobs(&self, headers: &[Header]) -> Vec<WorkJob> {
        let Some(first) = headers.first() else {
            return vec![];
        };
        // Nothing about these headers has been checked yet. A wrong height is refused when
        // its block is added; until then nothing may be counted from it.
        let parent = self.entry(&first.prev);
        if parent.is_none_or(|p| first.height != p.header.height + 1) {
            return vec![];
        }
        let mut ids: Vec<Hash> = vec![];
        let mut jobs = vec![];
        for h in headers {
            let linked = ids.last().is_none_or(|p| *p == h.prev);
            if !linked || h.height != first.height + ids.len() as u64 {
                break;
            }
            let id = h.id();
            ids.push(id);
            if self.entry(&id).is_some() || usize::from(h.lane) >= LANES {
                continue;
            }
            let s = seed_height(h.height);
            let seed = match s.checked_sub(first.height) {
                Some(k) => ids[k as usize],
                None => self.ancestor(first.prev, s),
            };
            let header = encode(h);
            let (lane, target) = (h.lane, h.target);
            jobs.push(WorkJob {
                id,
                lane,
                seed,
                header,
                target,
            });
        }
        jobs
    }
    /// Whether the transaction with this [`seen`] key passed its checks here before.
    pub fn is_verified(&self, key: &Hash) -> bool {
        self.verified.contains(key)
    }
    /// Records transactions whose proofs passed a check made outside the chain, by
    /// [`seen`] key, so adding their blocks does not check them again.
    pub fn mark_verified(&mut self, keys: Vec<Hash>) {
        if self.verified.len() > 20_000 {
            self.verified.clear();
        }
        self.verified.extend(keys);
    }
    /// Records headers that passed a parallel work check.
    pub fn mark_proven(&mut self, ids: Vec<Hash>) {
        if self.proven.len() > 4096 {
            self.proven.clear();
        }
        self.proven.extend(ids);
    }
    /// RandomX key for the block after the current tip.
    pub fn next_seed(&self) -> Hash {
        self.active[seed_height(self.height() + 1) as usize]
    }
    pub fn accept_bytes(&mut self, bytes: &[u8], now: u64) -> Result<Accepted, Error> {
        if bytes.len() > MAX_BLOCK {
            return Err(Error::Malformed);
        }
        self.accept(&decode(bytes).ok_or(Error::Malformed)?, now)
    }
    pub fn accept(&mut self, block: &Block, now: u64) -> Result<Accepted, Error> {
        let id = block.header.id();
        if let Some(e) = self.index.get(&id) {
            return if e.invalid {
                Err(Error::KnownInvalid)
            } else {
                Ok(Accepted::Duplicate)
            };
        }
        let bytes = encode(block);
        if bytes.len() > MAX_BLOCK || block.txs.len() > MAX_TXS {
            return Err(Error::Malformed);
        }
        let listed = self.headers.contains_key(&id);
        self.index_header(block, block.body_hash(), Some(now))?;
        let allowed = self.allowed.remove(&id);
        let side = block.header.prev != self.tip();
        if side && !allowed && self.index[&id].work.clone() + self.near() < *self.tip_work() {
            self.unstore(&id, listed);
            return Err(Error::Unproven);
        }
        let stored = self.store.write(|txn| {
            let mut blocks = txn.open_table(BLOCKS).map_err(storage)?;
            let old = blocks.insert(id.as_slice(), &bytes[..]);
            old.map(|_| ()).map_err(storage)
        });
        if let Err(e) = stored {
            // Not stored, so it must not count as known when it is sent again.
            self.unstore(&id, listed);
            if allowed {
                self.allowed.insert(id);
            }
            return Err(e);
        }
        // No depth limit: every node follows the valid chain with the most work, so any
        // split ends once the sides reach each other.
        if block.header.prev != self.tip()
            && self.index[&id].work <= self.tip_work() + self.margin()
        {
            return Ok(Accepted::Side);
        }
        let reorganized = block.header.prev != self.tip();
        let returned = self.switch(id)?;
        // The block is in force now, whatever the disk does. A tip that was not saved only
        // makes the next start fetch the last blocks again; see `trouble`.
        let saved = self.store.write(|txn| {
            let mut meta = txn.open_table(META).map_err(storage)?;
            let old = meta.insert("tip", id.as_slice());
            old.map(|_| ()).map_err(storage)
        });
        if saved.is_ok() {
            let _ = self.prune();
        }
        Ok(Accepted::Best {
            returned,
            reorganized,
        })
    }
    /// Forgets a block that was not stored. If its header was `listed`, it stays known,
    /// since headers kept after it build on it.
    fn unstore(&mut self, id: &Hash, listed: bool) {
        if let Some(e) = self.index.remove(id)
            && listed
        {
            self.headers.insert(*id, e);
        }
    }
    /// Why the disk refused the last write, until one succeeds.
    pub fn trouble(&self) -> Option<&str> {
        self.store.trouble.as_deref()
    }
    /// Lead a rival branch needs before this node leaves its own: a quarter of one
    /// full-credit block. Credit varies slightly with timestamps and lanes; without a
    /// margin, a withheld branch would win every near tie instead of losing to the
    /// block seen first.
    fn margin(&self) -> BigUint {
        self.credit() / 4u8
    }
    /// Credit of one full block on the tip.
    fn credit(&self) -> BigUint {
        let e = &self.index[&self.tip()];
        let credit = |l| score(&self.params, e.header.height, e.header.time, &e.skew, l);
        (0..LANES as u8).map(credit).max().unwrap_or_default()
    }
    /// How far below the tip's work a side block may be and still be stored unasked.
    fn near(&self) -> BigUint {
        self.credit() * NEAR
    }
    /// Moves to `target`, or restores the previous chain exactly if any block fails.
    fn switch(&mut self, target: Hash) -> Result<Vec<Tx>, Error> {
        let mut attach = vec![];
        let mut at = target;
        while self.at(self.index[&at].header.height) != Some(at) {
            attach.push(at);
            at = self.index[&at].header.prev;
        }
        attach.reverse();
        let fork = self.index[&at].header.height as usize;
        let detach: Vec<Hash> = self.active[fork + 1..].to_vec();
        let load = |c: &Self, id: &Hash| c.block(id)?.ok_or(Error::Orphan(*id));
        // Both branches of a long split may be full, so one whole block at a time is in
        // memory. The old branch is held without its proofs, which were checked, so going
        // back never needs the disk.
        let mut old = vec![];
        for id in &detach {
            let mut block = load(self, id)?;
            strip(&mut block);
            old.push(block);
        }
        self.unwind(fork);
        let mut kept = HashSet::new();
        for (i, id) in attach.iter().enumerate() {
            // A pruned block was checked when it first arrived.
            let checked = self.pruned.contains(id);
            let added = load(self, id).and_then(|block| {
                kept.extend(block.txs.iter().map(|t| t.id(&self.id)));
                self.extend(&block, checked).map_err(Error::State)
            });
            if let Err(e) = added {
                if matches!(e, Error::State(_)) {
                    for id in &attach[i..] {
                        self.index.get_mut(id).expect("indexed").invalid = true;
                    }
                }
                self.unwind(fork);
                for block in &old {
                    self.extend(block, true)
                        .expect("previously connected chain");
                }
                return Err(e);
            }
        }
        self.cut = self.cut.min(fork as u64);
        // Without its proof a transaction cannot be mined again.
        let lost = |t: &Tx| !kept.contains(&t.id(&self.id));
        let mut returned = vec![];
        for (id, block) in detach.iter().zip(&old) {
            if returned.len() < RETURNED && block.txs.iter().any(lost) {
                let whole = self.whole_block(id).ok().flatten();
                let txs = whole.into_iter().flat_map(|b| b.txs);
                returned.extend(txs.filter(lost).take(RETURNED - returned.len()));
            }
        }
        Ok(returned)
    }
    fn extend(&mut self, block: &Block, checked: bool) -> Result<(), Invalid> {
        let verified = &self.verified;
        let undo = self.state.connect(&self.params, block, true, &|tx| {
            checked || verified.contains(&seen(tx))
        })?;
        self.undo.push(undo);
        self.active.push(block.header.id());
        // Never remember a transaction without its proof, or a block holding it in that
        // form would pass here and nowhere else.
        if !checked {
            for tx in &block.txs {
                self.remember(tx);
            }
        }
        Ok(())
    }
    fn unwind(&mut self, height: usize) {
        while self.active.len() > height + 1 {
            self.active.pop();
            let undo = self.undo.pop().expect("one record per block");
            self.state.disconnect(undo);
        }
    }
    fn remember(&mut self, tx: &Tx) {
        if self.verified.len() > 20_000 {
            self.verified.clear();
        }
        self.verified.insert(seen(tx));
    }
    /// Full admission check for a relayed transaction.
    pub fn check_tx(&mut self, tx: &Tx) -> Result<(), Invalid> {
        self.state.admissible(tx, 0)?;
        tx.check(&self.params, &self.id)
            .map_err(|e| Invalid::Tx(0, e))?;
        self.remember(tx);
        Ok(())
    }
    /// [`Self::check_tx`] for a transaction that already passed [`Tx::check`] elsewhere.
    pub fn check_proven_tx(&mut self, tx: &Tx) -> Result<(), Invalid> {
        self.state.admissible(tx, 0)?;
        self.remember(tx);
        Ok(())
    }
    /// Unsolved block on the current tip. Every candidate must already have passed
    /// `check_tx`; those that no longer apply are skipped. The highest fees go first.
    pub fn template(
        &mut self,
        lane: u8,
        candidates: &[Tx],
        now: u64,
        payouts: &dyn Fn(u64) -> Vec<(Hash, u64)>,
    ) -> Result<Block, Error> {
        let skew = self.index[&self.tip()].skew;
        let parent = self.index[&self.tip()].header.clone();
        let height = parent.height + 1;
        let mut block = Block {
            header: Header {
                version: VERSION,
                chain: self.id,
                prev: self.tip(),
                height,
                lane,
                time: now.max(self.median_time(self.tip()) + 1),
                target: next_target(&self.params, parent.height, parent.time, &skew, lane),
                body: Hash::ZERO,
                notes: Hash::ZERO,
                nonce: 0,
            },
            payouts: vec![],
            txs: vec![],
        };
        let mut reward = self.params.subsidy(height);
        let (mut used, mut bytes) = (HashSet::new(), BLOCK_FRAME);
        for tx in queue(candidates) {
            if block.txs.len() >= MAX_TXS
                || bytes + encode(tx).len() > MAX_BLOCK
                || self.state.admissible(tx, 0).is_err()
                || tx.nullifiers.iter().any(|n| used.contains(n))
            {
                continue;
            }
            used.extend(tx.nullifiers);
            bytes += encode(tx).len();
            reward += tx.fee;
            block.txs.push(tx.clone());
        }
        if reward > 0 {
            block.payouts = payouts(reward);
        }
        let undo = self
            .state
            .connect(&self.params, &block, false, &|_| true)
            .map_err(Error::State)?;
        block.header.notes = self.state.note_root();
        self.state.disconnect(undo);
        block.header.body = block.body_hash();
        Ok(block)
    }
}
/// The order in which a block takes waiting transactions: the highest fees first.
pub fn queue(candidates: &[Tx]) -> Vec<&Tx> {
    let mut order: Vec<&Tx> = candidates.iter().collect();
    order.sort_by_key(|t| std::cmp::Reverse(t.fee));
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{params::Pow, wallet::Secrets};

    /// A full header store is emptied between runs, never under the run being added.
    #[test]
    fn a_full_header_store_never_cuts_a_branch_in_two() {
        let owner = || Secrets::generate().address().unwrap().owner;
        let params = Params {
            pow: Pow::Test,
            ..Params::test([owner(), owner(), owner()])
        };
        let mut other = Chain::memory(params.clone()).unwrap();
        let mut headers = vec![];
        for _ in 0..40 {
            let t = other.header(&other.tip()).unwrap().time + params.spacing;
            let mut b = other
                .template(0, &[], t, &|r| vec![(Hash([7; 48]), r)])
                .unwrap();
            while other.accept(&b, t).is_err() {
                b.header.nonce += 1;
            }
            headers.push(b.header);
        }
        let now = headers[39].time;
        let mut c = Chain::memory(params).unwrap();
        assert_eq!(c.accept_headers(&headers[..15], now), Ok(true));
        let lost = c.accept_headers(&headers[15..30], now);
        assert_eq!(lost, Err(Error::Orphan(headers[14].id())));
        assert_eq!(c.accept_headers(&headers[..15], now), Ok(true));
    }

    /// A disk that keeps what was written since the last sync apart, as a real one may
    /// lose it, and that fails from one chosen operation on.
    #[derive(Debug, Default)]
    struct Disk {
        now: Vec<u8>,
        synced: Vec<u8>,
        unsynced: Vec<(u64, Vec<u8>)>,
        /// Writes and syncs until the failure, then how many fail.
        until: usize,
        fail: usize,
    }
    #[derive(Clone, Debug, Default)]
    struct Shared(std::sync::Arc<std::sync::Mutex<Disk>>);
    impl Shared {
        fn step(&self) -> Result<std::sync::MutexGuard<'_, Disk>, redb::BackendError> {
            let mut d = self.0.lock().unwrap();
            if d.until > 0 {
                d.until -= 1;
            } else if d.fail > 0 {
                d.fail -= 1;
                return Err(std::io::Error::other("the disk failed").into());
            }
            Ok(d)
        }
        /// What a power cut leaves: everything synced, and any part of the rest.
        fn after_power_cut(&self, mut keep: impl FnMut() -> bool) -> Self {
            let d = self.0.lock().unwrap();
            let mut left = d.synced.clone();
            for (at, bytes) in d.unsynced.iter().filter(|_| keep()) {
                let at = *at as usize;
                left.resize(left.len().max(at + bytes.len()), 0);
                left[at..at + bytes.len()].copy_from_slice(bytes);
            }
            if unfinished(&left[..left.len().min(9)]) {
                left.clear();
            }
            Self(std::sync::Arc::new(std::sync::Mutex::new(Disk {
                now: left.clone(),
                synced: left,
                until: usize::MAX,
                ..Disk::default()
            })))
        }
    }
    impl redb::StorageBackend for Shared {
        fn len(&self) -> Result<u64, redb::BackendError> {
            Ok(self.0.lock().unwrap().now.len() as u64)
        }
        fn read(&self, at: u64, out: &mut [u8]) -> Result<(), redb::BackendError> {
            let (d, at) = (self.0.lock().unwrap(), at as usize);
            let from = d.now.get(at..at + out.len());
            let from = from.ok_or(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
            out.copy_from_slice(from);
            Ok(())
        }
        fn set_len(&self, len: u64) -> Result<(), redb::BackendError> {
            let mut d = self.step()?;
            d.now.resize(len as usize, 0);
            Ok(())
        }
        fn sync_data(&self) -> Result<(), redb::BackendError> {
            let mut d = self.step()?;
            d.synced = d.now.clone();
            d.unsynced.clear();
            Ok(())
        }
        fn write(&self, at: u64, data: &[u8]) -> Result<(), redb::BackendError> {
            let mut d = self.step()?;
            d.now[at as usize..at as usize + data.len()].copy_from_slice(data);
            d.unsynced.push((at, data.to_vec()));
            Ok(())
        }
    }
    /// Three blocks, a fourth and fifth on them, and a longer branch that replaces those.
    fn story(params: &Params) -> (Vec<Block>, u64) {
        let mut chain = Chain::memory(params.clone()).unwrap();
        let mine = |c: &mut Chain, miner: u8| {
            let t = c.header(&c.tip()).unwrap().time + params.spacing;
            let mut b = c
                .template(0, &[], t, &|r| vec![(Hash([miner; 48]), r)])
                .unwrap();
            while c.accept(&b, t).is_err() {
                b.header.nonce += 1;
            }
            b
        };
        let mut blocks: Vec<Block> = (0..3).map(|_| mine(&mut chain, 1)).collect();
        let mut rival = Chain::memory(params.clone()).unwrap();
        for b in &blocks {
            rival.accept(b, b.header.time).unwrap();
        }
        blocks.extend([mine(&mut chain, 1), mine(&mut chain, 1)]);
        blocks.extend((0..4).map(|_| mine(&mut rival, 2)));
        let now = blocks[8].header.time;
        (blocks, now)
    }
    fn on(disk: &Shared, params: &Params) -> Result<Chain, Error> {
        let disk = disk.clone();
        let open = move || {
            let db = Database::builder().create_with_backend(disk.clone());
            db.map_err(storage)
        };
        Chain::load(params.clone(), Store::new(true, open)?)
    }
    fn story_params() -> Params {
        let owner = || Secrets::generate().address().unwrap().owner;
        Params {
            pow: Pow::Test,
            ..Params::test([owner(), owner(), owner()])
        }
    }

    /// Whatever step of writing the power fails at, and whatever part of the last writes
    /// reached the disk, the chain opens again and goes on to the same state.
    #[test]
    fn a_power_cut_at_any_write_loses_nothing_but_the_last_blocks() {
        let params = story_params();
        let (blocks, now) = story(&params);
        let whole = Shared::default();
        whole.0.lock().unwrap().until = usize::MAX;
        let mut c = on(&whole, &params).unwrap();
        for b in &blocks {
            c.accept(b, now).unwrap();
        }
        let end = (c.tip(), c.state.fingerprint());
        let steps = usize::MAX - whole.0.lock().unwrap().until;
        drop(c);
        assert!(steps > 40, "{steps}");
        let mut seed = 1u64;
        for cut in 0..steps {
            let disk = Shared::default();
            (disk.0.lock().unwrap().until, disk.0.lock().unwrap().fail) = (cut, usize::MAX);
            let mut told = 0;
            if let Ok(mut c) = on(&disk, &params) {
                let taken = blocks.iter().take_while(|b| c.accept(b, now).is_ok());
                told = taken.count();
            }
            for _ in 0..4 {
                let left = disk.after_power_cut(|| {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    seed >> 63 == 1
                });
                let mut c = on(&left, &params).unwrap_or_else(|e| panic!("cut {cut}: {e:?}"));
                // The block being written when the power failed may be missing.
                let least = told.min(3).saturating_sub(1) as u64;
                assert!(c.height() >= least, "cut {cut}: {} of {told}", c.height());
                for b in &blocks {
                    c.accept(b, now)
                        .unwrap_or_else(|e| panic!("cut {cut}: {e:?}"));
                }
                assert_eq!((c.tip(), c.state.fingerprint()), end, "cut {cut}");
            }
        }
    }

    /// A disk that fails for a moment, as a full one does until room is made, costs the
    /// node nothing: it takes the same blocks once the disk works again.
    #[test]
    fn a_disk_that_works_again_is_used_again() {
        let params = story_params();
        let (blocks, now) = story(&params);
        for at in 0..60 {
            let disk = Shared::default();
            disk.0.lock().unwrap().until = usize::MAX;
            let mut c = on(&disk, &params).unwrap();
            (disk.0.lock().unwrap().until, disk.0.lock().unwrap().fail) = (at, 1);
            for b in &blocks {
                let _ = c.accept(b, now);
            }
            for b in &blocks {
                c.accept(b, now)
                    .unwrap_or_else(|e| panic!("step {at}: {e:?}"));
            }
            assert_eq!(c.tip(), blocks[8].header.id(), "step {at}");
            drop(c);
            assert_eq!(on(&disk, &params).unwrap().tip(), blocks[8].header.id());
        }
        // While it fails the chain keeps its place and says why.
        let disk = Shared::default();
        disk.0.lock().unwrap().until = usize::MAX;
        let mut c = on(&disk, &params).unwrap();
        c.accept(&blocks[0], now).unwrap();
        (disk.0.lock().unwrap().until, disk.0.lock().unwrap().fail) = (0, usize::MAX);
        for _ in 0..3 {
            assert!(matches!(c.accept(&blocks[1], now), Err(Error::Storage(_))));
        }
        assert!(c.height() == 1 && c.trouble().is_some());
        disk.0.lock().unwrap().fail = 0;
        c.accept(&blocks[1], now).unwrap();
        assert!(c.height() == 2 && c.trouble().is_none());
    }

    #[test]
    fn a_chain_file_never_finished_is_started_again() {
        let path = std::env::temp_dir().join(format!("frith-new-{}.redb", std::process::id()));
        let params = story_params();
        for left in [0, 5, 4096] {
            std::fs::write(&path, vec![0u8; left]).unwrap();
            assert_eq!(Chain::open(params.clone(), &path).unwrap().height(), 0);
        }
        // Any other file is left alone.
        std::fs::write(&path, b"someone's notes").unwrap();
        assert!(Chain::open(params, &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"someone's notes");
        std::fs::remove_file(&path).unwrap();
    }
}
