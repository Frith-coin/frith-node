//! Peer discovery, block synchronization and transaction relay.
use crate::{
    channel::{self, Identity},
    ledger::{Event, Handle, MAX_POOL, Rejected},
    mining::AbortOnDrop,
    registry::{self, Advert, Listing, Refused, Registry, Status},
    transport::{Listener, MEETING_PERIOD, MEETING_SLOTS, PeerAddr, Stream, Transport},
};
use frith_core::{
    Hash,
    chain::{Accepted, Error as ChainError},
    decode, encode,
    params::MAX_TXS,
    state::Invalid,
    tx::{Block, Header, Tx, body_hash},
};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{Error, ErrorKind, Result},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Semaphore, broadcast, mpsc, watch},
    time::timeout,
};

const MAX_IDS: usize = 500;
/// Blocks requested from one peer and not yet received. Requests go out in batches of
/// [`BATCH`], so a download costs one round trip per window, not one per block.
const WINDOW: usize = 256;
const BATCH: usize = 32;
/// Blocks received are checked together once this many (or 32 MiB) are waiting, or
/// when none are left in flight.
const SETTLE: usize = 16;
/// Memory for blocks that arrived before their parent, across all links.
const PARKED_BYTES: usize = 256 << 20;
/// After this, a block requested from one link may be requested from another.
const STALE_CLAIM: Duration = Duration::from_secs(120);
/// The longest one message may take. A full block passes in this time at about 67 KB/s, so
/// slow Tor routes and bridges can still keep up.
const SLOWEST: Duration = Duration::from_secs(450);
/// The longest message taken from a peer that was not asked for blocks. Anyone can open a
/// link, so without this each could make the node hold 30 MB.
const MAX_UNASKED: usize = 2 << 20;
/// Every this many ticks, an idle link lists the blocks its peer has beyond ours.
const RELIST: u64 = 4;
/// How long a dialed peer that misbehaved is left alone.
const BAN: Duration = Duration::from_secs(24 * 3600);
const MAX_SHARED: usize = 32;
/// Addresses remembered in total, and from any single source.
const MAX_BOOK: usize = 1024;
const MAX_PER_SOURCE: usize = 32;
/// Longest-reached addresses that a full book keeps and half of outbound links go to.
const SETTLED: usize = 64;
/// Failures in a row after which a reached address no longer counts as settled.
const UNSETTLED_AFTER: u32 = 10;
/// Settled addresses that any one source may supply.
const SETTLED_PER_SOURCE: usize = 8;
/// Outbound links kept to seeds during a node's first day. One honest link is enough to
/// follow the real chain; after a day the seeds are left to newer nodes.
const SEED_LINKS: usize = 2;
const SEED_PERIOD: u64 = 86_400;
/// Addresses kept because the peer itself announced them on an inbound link.
const MAX_ANNOUNCED: usize = 256;
const MAX_INBOUND: usize = 64;
/// Inbound peers that most recently brought a new block or transaction, kept when the
/// slots are full and a newcomer arrives.
const PROTECTED: usize = 8;
/// Connections that have not yet answered the challenge, kept apart from peer slots.
const LOBBY: usize = 256;
/// Challenges change this often (seconds); tickets for the previous one still count.
const ROUND: u64 = 300;
/// Work asked once inbound slots are nearly full; each doubling of recent evictions adds a
/// bit, up to the configured limit.
const BASE_BITS: u8 = 8;
/// How long an eviction counts towards the work asked.
const PRESSURE: Duration = Duration::from_secs(300);
/// Tickets solved in advance, per peer we dial.
const MAX_TICKETS: usize = 64;
/// Addresses announced by inbound peers that are being checked at once.
const FEELERS: usize = 2;
/// Meeting points each listening node hosts per period.
const MEETINGS_HOSTED: usize = 2;
const MAX_INTRODUCTION: usize = 16 * 1024;

/// What a meeting point tells a visitor: the host's own address and peers it has reached.
#[derive(Serialize, Deserialize)]
struct Introduction {
    chain: Hash,
    peers: Vec<PeerAddr>,
}
fn period() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs()) / MEETING_PERIOD
}

#[derive(Debug, Serialize, Deserialize)]
enum Message {
    Hello {
        work: Vec<u8>,
        listen: Option<PeerAddr>,
    },
    GetBlocks(Vec<Hash>),
    /// Headers of the blocks after a locator, so a deep branch shows its work first.
    Headers(Vec<Header>),
    Tip(Hash),
    GetBlock(Hash),
    Block(Vec<u8>),
    NoBlock(Hash),
    HaveTx(Hash),
    GetTx(Hash),
    Tx(Vec<u8>),
    /// Private relay phase: passed along a single path before it becomes public.
    Stem(Vec<u8>),
    GetPeers,
    Peers(Vec<PeerAddr>),
    Ping,
    Pong,
    GetAdverts,
    Adverts(Vec<Vec<u8>>),
    /// A new or renewed pool advertisement, passed on to every other peer.
    Advert(Vec<u8>),
    /// Up to [`BATCH`] blocks, answered in order with `Block` or `NoBlock` each.
    GetBatch(Vec<Hash>),
    /// A new block as a [`Compact`]; replaces `Tip` between upgraded nodes.
    Compact(Vec<u8>),
    /// Transactions of a block by position, for a `Compact` the pool could not complete.
    GetBlockTxs(Hash, Vec<u16>),
    BlockTxs(Hash, Vec<Vec<u8>>),
    /// Decoy that looks like a `Stem` on the wire; the receiver drops it.
    Noise,
}
/// Size on the wire of every `Stem` and `Noise`; every transaction a wallet makes fits.
pub const STEM_SIZE: usize = 576 << 10;
fn wire_size(message: &[u8]) -> usize {
    let kind = |m: &Message| encode(m).first() == message.first();
    match kind(&Message::Noise) || kind(&Message::Stem(vec![])) {
        true => STEM_SIZE,
        false => 0,
    }
}
/// A new block as its header, payouts and the [`Tx::content`] of its transactions. Peers
/// already hold most of them, so a full block of 30 MB crosses a link in under 20 KB.
/// Identities would not do: they leave out the signature, so a payer could give two parts
/// of the network different copies of one payment.
#[derive(Serialize, Deserialize)]
struct Compact {
    header: Header,
    payouts: Vec<(Hash, u64)>,
    txs: Vec<Hash>,
}
/// A block received from a link, with where it came from.
struct Arrival {
    block: Block,
    link: u64,
    peer: Option<Hash>,
    bytes: usize,
}
/// Blocks that arrived before their parent, keyed by parent.
#[derive(Default)]
struct Parked {
    by_prev: HashMap<Hash, Arrival>,
    ids: HashSet<Hash>,
    bytes: usize,
}
enum Claim {
    /// This link should fetch it.
    Taken,
    /// Another link is fetching it.
    Elsewhere,
    /// It has arrived and waits for its parent.
    Parked,
}
fn unix_time() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs())
}
fn misbehaved(reason: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, reason)
}
fn random(below: u64) -> u64 {
    let mut b = [0; 8];
    getrandom::fill(&mut b).expect("operating system randomness");
    u64::from_le_bytes(b) % below.max(1)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Known {
    addr: PeerAddr,
    source: Hash,
    /// When this node first reached the address itself (Unix seconds), or 0 if never.
    /// Only reached addresses are shared with others.
    since: u64,
    failures: u32,
}
impl Known {
    fn reached(&self) -> bool {
        self.since != 0
    }
    /// Whether this peer may be entered anew at another address where it answered. Anyone
    /// can claim to be a peer and pass its traffic on, so one that still answers here, or
    /// a seed not tried enough, stays.
    fn gives_way(&self) -> bool {
        self.failures >= UNSETTLED_AFTER || (!self.reached() && self.source != Hash::ZERO)
    }
}
/// Persistent address book, so a node can rejoin after its bootstrap peers disappear.
///
/// The 64 addresses this node has reached longest ago, and still reaches, are "settled":
/// a full book never drops them, and half of all outbound links go to them. A full book
/// otherwise drops its newest entries first. Someone who later brings many reachable nodes
/// of their own can fill free space, but cannot push out the peers this node has relied on
/// longest, nor hold more than half of its outbound links while those peers last.
///
/// Seeds from the network file or a signed manifest count as settled from the start, and
/// for its first day a node keeps two links to them while they answer, so one that joins
/// during an attack is not left with the attacker's nodes alone.
///
/// Anyone can open inbound links and announce any number of nodes, so addresses learned
/// that way never settle, fill at most a quarter of the book, and weigh as much as one
/// other source when a peer is chosen.
#[derive(Default)]
struct Book {
    peers: HashMap<Hash, Known>,
    file: Option<PathBuf>,
}
impl Book {
    fn load(file: Option<PathBuf>) -> Self {
        let read = file.as_ref().and_then(|f| std::fs::read(f).ok());
        let list: Option<Vec<Known>> = read.as_deref().and_then(decode);
        let now = unix_time();
        let entries = list.into_iter().flatten().take(MAX_BOOK).map(|mut k| {
            // Books saved before reach times were kept hold a yes there, which reads as 1.
            if k.since == 1 {
                k.since = now;
            }
            (k.addr.id, k)
        });
        Self {
            peers: entries.collect(),
            file,
        }
    }
    fn save(&self) {
        let Some(file) = &self.file else { return };
        let list: Vec<&Known> = self.peers.values().collect();
        let temporary = file.with_extension("tmp");
        if std::fs::write(&temporary, encode(&list)).is_ok() {
            let _ = std::fs::rename(&temporary, file);
        }
    }
    fn settled(&self) -> HashSet<Hash> {
        let mut reached: Vec<&Known> = self
            .peers
            .values()
            .filter(|k| k.reached() || k.source == Hash::ZERO)
            .filter(|k| k.failures < UNSETTLED_AFTER && k.source != announced())
            .collect();
        reached.sort_by_key(|k| (k.since, k.addr.id));
        let mut from: HashMap<Hash, usize> = HashMap::new();
        reached.retain(|k| {
            let n = from.entry(k.source).or_default();
            *n += 1;
            // Seeds from the network file were chosen by the person running this node.
            *n <= SETTLED_PER_SOURCE || k.source == Hash::ZERO
        });
        reached.iter().take(SETTLED).map(|k| k.addr.id).collect()
    }
    /// Makes room for one more self-announced address, dropping the one that has failed
    /// most, newest first.
    fn trim_announced(&mut self) {
        let all = self.peers.values().filter(|k| k.source == announced());
        if all.clone().count() >= MAX_ANNOUNCED
            && let Some(k) = all.max_by_key(|k| (k.failures, k.since, k.addr.id))
        {
            let id = k.addr.id;
            self.peers.remove(&id);
        }
    }
    /// Makes room in a full book: an unconfirmed address if any; otherwise, when
    /// `confirmed` allows it, the unsettled reached address that has failed most, newest
    /// first. False if nothing may go.
    fn make_room(&mut self, confirmed: bool) -> bool {
        if self.peers.len() < MAX_BOOK {
            return true;
        }
        let unconfirmed: Vec<Hash> = self
            .peers
            .values()
            .filter(|k| !k.reached())
            .map(|k| k.addr.id)
            .collect();
        let victim = if !unconfirmed.is_empty() {
            Some(unconfirmed[random(unconfirmed.len() as u64) as usize])
        } else if confirmed {
            let settled = self.settled();
            let open = self
                .peers
                .values()
                .filter(|k| !settled.contains(&k.addr.id));
            open.max_by_key(|k| (k.failures, k.since, k.addr.id))
                .map(|k| k.addr.id)
        } else {
            None
        };
        victim.is_some_and(|v| self.peers.remove(&v).is_some())
    }
    fn add(&mut self, addr: PeerAddr, source: Hash) {
        let from_source = |k: &&Known| k.source == source && !k.reached();
        let quota = self.peers.values().filter(from_source).count() >= MAX_PER_SOURCE;
        if quota || self.peers.contains_key(&addr.id) || !self.make_room(false) {
            return;
        }
        let known = Known {
            addr,
            source,
            since: 0,
            failures: 0,
        };
        self.peers.insert(known.addr.id, known);
        self.save();
    }
    /// Notes how dialing `addr` ended. Another address of a known peer says nothing about
    /// the one kept here.
    fn result(&mut self, addr: &PeerAddr, ok: bool, now: u64) {
        let known = self.peers.get_mut(&addr.id);
        if let Some(k) = known.filter(|k| k.addr == *addr) {
            if ok {
                k.failures = 0;
                if !k.reached() {
                    k.since = now.max(1);
                }
            } else {
                k.failures = k.failures.saturating_add(1);
                if !k.reached() && k.failures > 5 {
                    self.peers.remove(&addr.id);
                }
            }
            self.save();
        }
    }
    /// Records an address this node has just reached itself.
    fn confirm(&mut self, addr: PeerAddr, source: Hash, now: u64) {
        match self.peers.get(&addr.id) {
            Some(k) if k.addr == addr => return self.result(&addr, true, now),
            Some(k) if !k.gives_way() => return,
            _ => self.peers.remove(&addr.id),
        };
        if source == announced() {
            self.trim_announced();
        }
        if !self.make_room(true) {
            return;
        }
        let known = Known {
            addr,
            source,
            since: now.max(1),
            failures: 0,
        };
        self.peers.insert(known.addr.id, known);
        self.save();
    }
    /// An address to dial that is not `busy`: settled when `settled` is asked and one is
    /// free, otherwise any. The best of three random draws, by fewest failures; each draw
    /// takes a random source first, so a source gains nothing by naming more addresses.
    fn choose(&self, busy: &HashSet<Hash>, settled: bool) -> Option<PeerAddr> {
        let old = self.settled();
        let free = |k: &&Known| !busy.contains(&k.addr.id);
        let mut pool: Vec<&Known> = match settled {
            true => self
                .peers
                .values()
                .filter(free)
                .filter(|k| old.contains(&k.addr.id))
                .collect(),
            false => vec![],
        };
        if pool.is_empty() {
            pool = self.peers.values().filter(free).collect();
        }
        let mut sources: HashMap<Hash, Vec<&Known>> = HashMap::new();
        for k in pool {
            sources.entry(k.source).or_default().push(k);
        }
        let sources: Vec<Vec<&Known>> = sources.into_values().collect();
        let any = || {
            let from = sources.get(random(sources.len() as u64) as usize)?;
            from.get(random(from.len() as u64) as usize).copied()
        };
        let best = [any()?, any()?, any()?];
        let best = best.into_iter().min_by_key(|k| k.failures)?;
        // After a long absence most settled peers may be gone. Those that did not answer
        // last time get only every other turn, so the others are tried meanwhile.
        if settled && best.failures > 0 && random(2) == 0 {
            return self.choose(busy, false);
        }
        Some(best.addr.clone())
    }
    /// The next peer to dial, given the peers linked now and others not to dial: a seed
    /// while the node is new, then settled addresses for half of the links.
    fn next(
        &self,
        linked: &HashSet<Hash>,
        avoid: &HashSet<Hash>,
        outbound: usize,
        now: u64,
    ) -> Option<PeerAddr> {
        let busy: HashSet<Hash> = linked.union(avoid).copied().collect();
        let first = self.peers.values().filter(|k| k.reached()).map(|k| k.since);
        let new = first.min().is_none_or(|t| now < t + SEED_PERIOD);
        let seed = |k: &&Known| k.source == Hash::ZERO && k.failures < UNSETTLED_AFTER;
        let seeds = self.peers.values().filter(seed);
        let held = seeds.clone().filter(|k| linked.contains(&k.addr.id));
        if new && held.count() < SEED_LINKS {
            let free: Vec<&Known> = seeds.filter(|k| !busy.contains(&k.addr.id)).collect();
            // Seeds that did not answer last time get only every other turn.
            if let Some(k) = free.get(random(free.len() as u64) as usize)
                && (k.failures == 0 || random(2) == 0)
            {
                return Some(k.addr.clone());
            }
        }
        let old = self.settled();
        let settled = linked.iter().filter(|id| old.contains(*id)).count();
        self.choose(&busy, settled < outbound.div_ceil(2))
    }
    /// An address for [`probe`]: not `busy`, and from a source that none of the busy ones
    /// came from, if there is one.
    fn elsewhere(&self, busy: &HashSet<Hash>) -> Option<PeerAddr> {
        let source = |id: &Hash| self.peers.get(id).map(|k| k.source);
        let used: HashSet<Hash> = busy.iter().filter_map(source).collect();
        let free = self.peers.values().filter(|k| !busy.contains(&k.addr.id));
        let (fresh, rest): (Vec<&Known>, Vec<&Known>) =
            free.partition(|k| !used.contains(&k.source));
        let from = if fresh.is_empty() { rest } else { fresh };
        let pick = from.get(random(from.len() as u64) as usize)?;
        Some(pick.addr.clone())
    }
    /// Reached addresses to share. Self-announced ones are at most a quarter, which is
    /// enough for a new node to become known.
    fn sample(&self) -> Vec<PeerAddr> {
        let some = |own: bool, most: usize| {
            let of = |k: &&Known| k.reached() && (k.source == announced()) == own;
            let mut v: Vec<&Known> = self.peers.values().filter(of).collect();
            while v.len() > most {
                v.swap_remove(random(v.len() as u64) as usize);
            }
            v
        };
        let mut v = some(true, MAX_SHARED / 4);
        v.extend(some(false, MAX_SHARED - v.len()));
        v.into_iter().map(|k| k.addr.clone()).collect()
    }
}
/// The source of every address that its own node announced on an inbound link.
fn announced() -> Hash {
    frith_core::hash("inbound", &[])
}

#[derive(Clone)]
pub struct Config {
    /// Distinct peers to dial.
    pub outbound: usize,
    /// Independent connections to each dialed peer, each over its own Tor circuits, so
    /// messages still flow when one route fails or stalls.
    pub routes: usize,
    /// Pause between connection attempts.
    pub interval: Duration,
    pub handshake: Duration,
    /// Upper bound on how long a transaction stays on its private path.
    pub embargo: Duration,
    pub book: Option<PathBuf>,
    pub bootstrap: Vec<PeerAddr>,
    /// Host and visit public meeting points.
    pub meetings: bool,
    /// Work the real chain is known to have had, from the network file.
    pub min_work: BigUint,
    /// A tip older than this means the node may be cut off from new blocks.
    pub fresh: Duration,
    /// How often a node that is alone or not synced visits meeting points.
    pub search: Duration,
    /// Cache of public pool advertisements.
    pub registry: Option<PathBuf>,
    /// Stamp strength required of advertisements.
    pub stamp_bits: u32,
    /// Most work asked of a new inbound connection under a flood, in bits.
    pub puzzle_bits: u8,
    /// How often to open one extra outbound link to an address not otherwise in use, from
    /// a source none of the current outbound peers came from; zero turns this off. The
    /// link stays while the chain keeps advancing, so a node whose usual peers all belong
    /// to one attacker still meets the real chain. Every sixth time the node also visits
    /// meeting points, even when it looks synced.
    pub probe: Duration,
    /// Average time between decoys sent to a random outbound peer, at random moments;
    /// zero turns them off. Someone watching this computer's connection sees a payment
    /// leave as one more upload of the same size.
    pub cover: Duration,
    /// Light node: the zero-knowledge proofs of transactions in blocks are trusted to the
    /// work built on them and not checked; every other rule still is. Transactions
    /// relayed outside blocks are checked in full. Its ledger may also drop old proofs
    /// ([`frith_core::chain::Chain::prune_below`]).
    pub light: bool,
}
impl Config {
    pub fn tor(book: PathBuf, bootstrap: Vec<PeerAddr>) -> Self {
        let registry = book.parent().map(|d| d.join("pools.bin"));
        Self {
            outbound: 8,
            routes: 2,
            interval: Duration::from_secs(10),
            handshake: Duration::from_secs(60),
            embargo: Duration::from_secs(60),
            book: Some(book),
            bootstrap,
            meetings: true,
            min_work: BigUint::ZERO,
            fresh: Duration::from_secs(30 * 60),
            search: Duration::from_secs(120),
            registry,
            stamp_bits: registry::STAMP_BITS,
            puzzle_bits: 22,
            probe: Duration::from_secs(10 * 60),
            cover: Duration::from_secs(5 * 60),
            light: false,
        }
    }
}
/// What waits to be written to a link. Blocks are read only when their turn comes, so a
/// peer that asks for many and reads slowly costs no memory.
enum Outgoing {
    Ready(Arc<Vec<u8>>),
    Block(Hash),
    BlockTxs(Hash, Vec<u16>),
}
impl Outgoing {
    async fn bytes(self, ledger: &Handle) -> Result<Arc<Vec<u8>>> {
        let (id, positions) = match self {
            Self::Ready(m) => return Ok(m),
            Self::Block(id) => (id, None),
            Self::BlockTxs(id, positions) => (id, Some(positions)),
        };
        let block = ledger.call(move |l| l.chain.whole_block(&id).ok().flatten());
        let block = block.await?;
        let reply = match (positions, block) {
            (None, Some(b)) => Message::Block(encode(&b)),
            (None, None) => Message::NoBlock(id),
            (Some(positions), block) => {
                let txs = block.and_then(|b| {
                    let pick = |i: &u16| b.txs.get(usize::from(*i)).map(encode);
                    positions.iter().map(pick).collect::<Option<Vec<_>>>()
                });
                Message::BlockTxs(id, txs.unwrap_or_default())
            }
        };
        Ok(Arc::new(encode(&reply)))
    }
}
struct Link {
    out: mpsc::Sender<Outgoing>,
    /// Identity we dialed, or none for an inbound peer.
    dialed: Option<Hash>,
    /// Work the peer said it has and this node still fetches: none before its greeting,
    /// zero once fetched.
    ahead: Option<BigUint>,
}
/// An inbound connection, for choosing which one to drop when every slot is taken.
struct Slot {
    since: Instant,
    established: bool,
    /// Last time the peer brought a new best block or a new transaction.
    useful: Option<Instant>,
    task: tokio::task::AbortHandle,
}
/// What the node asks of new inbound connections.
struct Admission {
    secret: [u8; 32],
    /// Tickets already used, by round.
    used: HashMap<u64, HashSet<Hash>>,
    evictions: VecDeque<Instant>,
}
struct Shared {
    ledger: Handle,
    chain: Hash,
    transport: Transport,
    config: Config,
    me: Identity,
    listen: Mutex<Option<PeerAddr>>,
    book: Mutex<Book>,
    registry: Mutex<Registry>,
    links: Mutex<HashMap<u64, Link>>,
    /// Peers that misbehaved, and when; see [`BAN`].
    banned: Mutex<HashMap<Hash, Instant>>,
    /// Routes being opened, per peer.
    dialing: Mutex<HashMap<Hash, usize>>,
    inbound: Arc<Semaphore>,
    feelers: Arc<Semaphore>,
    slots: Mutex<HashMap<u64, Slot>>,
    lobby: Mutex<HashMap<u64, tokio::task::AbortHandle>>,
    admission: Mutex<Admission>,
    tickets: Mutex<HashMap<Hash, channel::Ticket>>,
    /// Address of the extra link opened by [`probe`], while it lasts.
    probing: Mutex<Option<Hash>>,
    checker: Arc<Mutex<frith_core::pow::Checker>>,
    /// Blocks requested from some link and not yet added, so each link fetches different
    /// ones: (link, when requested).
    claims: Mutex<HashMap<Hash, (u64, Instant)>>,
    parked: Mutex<Parked>,
    /// Links that sent an invalid block another link was holding.
    condemned: Mutex<HashSet<u64>>,
    /// The newest tip as a [`Compact`], built once for every link.
    compact: Mutex<Option<(Hash, Arc<Vec<u8>>)>>,
    /// When each wanted transaction was last asked for.
    asked: Mutex<HashMap<Hash, Instant>>,
    /// Becomes true once, when the node shuts down.
    stopped: watch::Sender<bool>,
    /// Set once peers have come from a meeting point.
    met: AtomicBool,
}
impl Shared {
    fn ban(&self, id: Hash) {
        let mut banned = self.banned.lock().expect("banned");
        banned.insert(id, Instant::now());
    }
    fn banned(&self) -> HashSet<Hash> {
        let mut banned = self.banned.lock().expect("banned");
        banned.retain(|_, at| at.elapsed() < BAN);
        banned.keys().copied().collect()
    }
    fn claim(&self, id: Hash, link: u64) -> Claim {
        if self.parked.lock().expect("parked").ids.contains(&id) {
            return Claim::Parked;
        }
        let mut claims = self.claims.lock().expect("claims");
        match claims.get(&id) {
            Some((l, at)) if *l != link && at.elapsed() < STALE_CLAIM => Claim::Elsewhere,
            _ => {
                claims.insert(id, (link, Instant::now()));
                Claim::Taken
            }
        }
    }
    /// Whether a block is on its way: requested from a link, or parked.
    fn expected(&self, id: &Hash) -> bool {
        self.claims.lock().expect("claims").contains_key(id)
            || self.parked.lock().expect("parked").ids.contains(id)
    }
    /// Whether other links still have blocks requested.
    fn others_fetching(&self, link: u64) -> bool {
        let claims = self.claims.lock().expect("claims");
        claims.values().any(|(l, _)| *l != link)
    }
    fn park(&self, a: Arrival) {
        let mut p = self.parked.lock().expect("parked");
        let (id, prev) = (a.block.header.id(), a.block.header.prev);
        // Over the limit a block is dropped; it is requested again later.
        if p.bytes + a.bytes > PARKED_BYTES || p.by_prev.contains_key(&prev) {
            return;
        }
        p.bytes += a.bytes;
        p.ids.insert(id);
        p.by_prev.insert(prev, a);
    }
    /// The parked blocks descending from `id`, in order.
    fn unpark(&self, mut id: Hash) -> Vec<Arrival> {
        let mut p = self.parked.lock().expect("parked");
        let mut run = vec![];
        while let Some(a) = p.by_prev.remove(&id) {
            p.bytes -= a.bytes;
            id = a.block.header.id();
            p.ids.remove(&id);
            run.push(a);
        }
        run
    }
}
/// A running node. Dropping it closes its listener, links and dialer.
pub struct Node {
    shared: Arc<Shared>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl Drop for Node {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        self.shared.stopped.send_replace(true);
    }
}
impl Node {
    pub async fn start(
        ledger: Handle,
        transport: Transport,
        me: Identity,
        listener: Option<Listener>,
        config: Config,
    ) -> Result<Self> {
        let chain = ledger.call(|l| *l.chain.chain_id()).await?;
        let shared = Arc::new(Shared {
            ledger,
            chain,
            listen: Mutex::new(listener.as_ref().map(|l| PeerAddr {
                host: l.host.clone(),
                port: l.port,
                id: me.id(),
            })),
            me,
            transport,
            book: Mutex::new(Book::load(config.book.clone())),
            registry: Mutex::new(Registry::load(
                chain,
                config.stamp_bits,
                config.registry.clone(),
            )),
            config,
            links: Mutex::new(HashMap::new()),
            banned: Mutex::new(HashMap::new()),
            dialing: Mutex::new(HashMap::new()),
            inbound: Arc::new(Semaphore::new(MAX_INBOUND)),
            feelers: Arc::new(Semaphore::new(FEELERS)),
            slots: Mutex::new(HashMap::new()),
            lobby: Mutex::new(HashMap::new()),
            admission: Mutex::new(Admission {
                secret: std::array::from_fn(|_| random(256) as u8),
                used: HashMap::new(),
                evictions: VecDeque::new(),
            }),
            tickets: Mutex::new(HashMap::new()),
            probing: Mutex::new(None),
            checker: Default::default(),
            claims: Default::default(),
            parked: Default::default(),
            condemned: Default::default(),
            compact: Default::default(),
            asked: Default::default(),
            stopped: watch::channel(false).0,
            met: AtomicBool::new(false),
        });
        for p in shared.config.bootstrap.clone() {
            shared.learn(p, Hash::ZERO);
        }
        let mut tasks = vec![tokio::spawn(dialer(shared.clone()))];
        if !shared.config.cover.is_zero() {
            tasks.push(tokio::spawn(cover(shared.clone())));
        }
        if let Some(l) = listener {
            tasks.push(tokio::spawn(acceptor(shared.clone(), l)));
            if shared.config.meetings {
                tasks.push(tokio::spawn(host_meetings(shared.clone())));
            }
        }
        Ok(Self { shared, tasks })
    }
    pub fn address(&self) -> Option<PeerAddr> {
        self.shared.listen.lock().expect("address").clone()
    }
    /// Open connections, counting each route separately.
    pub fn connections(&self) -> usize {
        self.shared.links.lock().expect("links").len()
    }
    /// Open routes to one dialed peer.
    pub fn routes_to(&self, id: &Hash) -> usize {
        let links = self.shared.links.lock().expect("links");
        links.values().filter(|l| l.dialed == Some(*id)).count()
    }
    /// Distinct peers: each dialed identity once, plus inbound connections.
    pub fn peers(&self) -> usize {
        let links = self.shared.links.lock().expect("links");
        let dialed: HashSet<Hash> = links.values().filter_map(|l| l.dialed).collect();
        dialed.len() + links.values().filter(|l| l.dialed.is_none()).count()
    }
    /// Addresses to hand newcomers: this node's own, then peers it has reached itself,
    /// longest-known first, up to `n`.
    pub fn seeds(&self, n: usize) -> Vec<PeerAddr> {
        let mut out: Vec<PeerAddr> = self.address().into_iter().collect();
        let book = self.shared.book.lock().expect("book");
        let mut reached: Vec<&Known> = book
            .peers
            .values()
            .filter(|k| k.reached() && k.failures < UNSETTLED_AFTER)
            .collect();
        reached.sort_by_key(|k| (k.since, k.addr.id));
        out.extend(reached.iter().map(|k| k.addr.clone()));
        out.truncate(n);
        out
    }
    pub fn light(&self) -> bool {
        self.shared.config.light
    }
    pub fn known_peers(&self) -> usize {
        self.shared.book.lock().expect("book").peers.len()
    }
    pub fn knows(&self, id: &Hash) -> bool {
        self.shared
            .book
            .lock()
            .expect("book")
            .peers
            .contains_key(id)
    }
    /// Whether peers were found through public meeting points.
    pub fn met_publicly(&self) -> bool {
        self.shared.met.load(Ordering::Relaxed)
    }
    /// Caught up: a recent tip with enough work, confirmed by another node. Alone, a node
    /// cannot tell whether it missed newer blocks. Only peers this node chose can say that
    /// it is behind, so strangers connecting to it cannot.
    pub async fn synced(&self) -> bool {
        let work = self.shared.tip_work().await;
        let caught_up = {
            let links = self.shared.links.lock().expect("links");
            let behind =
                |l: &Link| l.dialed.is_some() && l.ahead.as_ref().is_some_and(|w| *w > work);
            links.values().any(|l| l.ahead.is_some()) && !links.values().any(behind)
        };
        caught_up && self.shared.synced().await
    }
    pub fn add_peer(&self, peer: PeerAddr) {
        self.shared.learn(peer, Hash::ZERO);
    }
    /// Adds this node's own pool advertisement and passes it to every peer.
    pub fn advertise(&self, advert: Advert) -> std::result::Result<(), Refused> {
        let bytes = encode(&advert);
        self.shared
            .registry
            .lock()
            .expect("registry")
            .insert(advert, registry::now())?;
        self.shared.flood(&bytes, None);
        Ok(())
    }
    /// Stamp strength that gets pool `id` a place in this node's registry now.
    pub fn listing_bits(&self, id: &Hash) -> u32 {
        self.shared.registry.lock().expect("registry").bits_for(id)
    }
    /// Known public pools with their status.
    pub fn pools(&self) -> Vec<(Status, Listing)> {
        let mut r = self.shared.registry.lock().expect("registry");
        r.prune(registry::now());
        r.list(registry::now())
    }
    /// Sends a transaction along one random outbound path before it is announced.
    pub async fn submit(&self, tx: Tx) -> Result<std::result::Result<Hash, Rejected>> {
        self.shared.stem(tx, None).await
    }
}

impl Shared {
    /// The next route to open: a random new peer, usually one that has not been failing,
    /// until half the places are taken; then missing routes to connected peers first.
    fn pick(&self) -> Option<PeerAddr> {
        let links = self.links.lock().expect("links");
        let mut dialing = self.dialing.lock().expect("dialing");
        let mut routes: HashMap<Hash, usize> = dialing.clone();
        for id in links.values().filter_map(|l| l.dialed) {
            *routes.entry(id).or_default() += 1;
        }
        // The probe's link neither counts as an outbound peer nor gets more routes.
        let probing = *self.probing.lock().expect("probing");
        if let Some(id) = &probing {
            routes.remove(id);
        }
        let banned = self.banned();
        let book = self.book.lock().expect("book");
        let short = routes.iter().find_map(|(id, n)| {
            let missing = *n < self.config.routes && !banned.contains(id);
            missing.then(|| book.peers.get(id))?.map(|k| k.addr.clone())
        });
        let (peers, outbound) = (routes.len(), self.config.outbound);
        let linked: HashSet<Hash> = routes.into_keys().collect();
        let avoid: HashSet<Hash> = banned.iter().chain(&probing).copied().collect();
        let fresh = || match peers < outbound {
            true => book.next(&linked, &avoid, outbound, unix_time()),
            false => None,
        };
        // A second route to one peer waits until there are a few peers.
        let pick = match peers < outbound.div_ceil(2) {
            true => fresh().or(short),
            false => short.or_else(fresh),
        }?;
        *dialing.entry(pick.id).or_default() += 1;
        Some(pick)
    }
    /// Whether fewer than half the outbound places are linked or being dialed.
    fn few(&self) -> bool {
        let links = self.links.lock().expect("links");
        let mut peers: HashSet<Hash> = links.values().filter_map(|l| l.dialed).collect();
        drop(links);
        peers.extend(self.dialing.lock().expect("dialing").keys());
        peers.len() < self.config.outbound.div_ceil(2)
    }
    /// An address for [`probe`]: not linked, dialed or banned; see [`Book::elsewhere`].
    fn probe_pick(&self) -> Option<PeerAddr> {
        let links = self.links.lock().expect("links");
        let mut busy: HashSet<Hash> = links.values().filter_map(|l| l.dialed).collect();
        drop(links);
        busy.extend(self.dialing.lock().expect("dialing").keys());
        busy.extend(self.banned());
        busy.insert(self.me.id());
        self.book.lock().expect("book").elsewhere(&busy)
    }
    async fn tip_work(&self) -> BigUint {
        let work = self.ledger.call(|l| l.chain.tip_work().clone()).await;
        work.unwrap_or_default()
    }
    async fn synced(&self) -> bool {
        let (min, fresh) = (self.config.min_work.clone(), self.config.fresh.as_secs());
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |d| d.as_secs());
        let check = self.ledger.call(move |l| {
            let c = &l.chain;
            let time = c.header(&c.tip()).map_or(0, |h| h.time);
            *c.tip_work() >= min && now.saturating_sub(time) <= fresh
        });
        check.await.unwrap_or(false)
    }
    /// Passes an advertisement to every link but the one it came from.
    fn flood(&self, advert: &[u8], except: Option<u64>) {
        let m = Arc::new(encode(&Message::Advert(advert.to_vec())));
        let links = self.links.lock().expect("links");
        for (_, l) in links.iter().filter(|(n, _)| Some(**n) != except) {
            let _ = l.out.try_send(Outgoing::Ready(m.clone()));
        }
    }
    /// Takes in an advertisement from a peer; only a malformed or forged one is its fault.
    fn receive_advert(&self, bytes: &[u8], from: u64) -> Result<()> {
        let advert: Advert = decode(bytes).ok_or_else(|| misbehaved("advertisement encoding"))?;
        let host_ok = self.transport.allows(&advert.listing.pool.host);
        if !host_ok {
            return Err(misbehaved("advertisement address"));
        }
        let added = self
            .registry
            .lock()
            .expect("registry")
            .insert(advert, registry::now());
        match added {
            Ok(()) => self.flood(bytes, Some(from)),
            Err(Refused::Ignored) => {}
            Err(Refused::Invalid(reason)) => return Err(misbehaved(reason)),
        }
        Ok(())
    }
    fn learn(&self, peer: PeerAddr, source: Hash) {
        if self.transport.allows(&peer.host) && peer.id != self.me.id() {
            self.book.lock().expect("book").add(peer, source);
        }
    }
    /// Dials an address an inbound peer announced, and keeps it only if the right
    /// identity answers there. False if every check is busy or the peer is still kept at
    /// another address, to try again later.
    fn feel(self: &Arc<Self>, peer: &PeerAddr) -> bool {
        if !self.transport.allows(&peer.host) || peer.id == self.me.id() {
            return true;
        }
        match self.book.lock().expect("book").peers.get(&peer.id) {
            Some(k) if k.addr == *peer && k.reached() => return true,
            Some(k) if k.addr != *peer && !k.gives_way() => return false,
            _ => {}
        }
        let Ok(permit) = self.feelers.clone().try_acquire_owned() else {
            return false;
        };
        let (shared, peer) = (self.clone(), peer.clone());
        tokio::spawn(async move {
            let _permit = permit;
            if outbound(&shared, &peer).await.is_ok() {
                shared
                    .book
                    .lock()
                    .expect("book")
                    .confirm(peer, announced(), unix_time());
            }
        });
        true
    }
    /// Next hop for private relay. Outbound peers only: anyone can open an inbound link.
    fn stem_hop(&self, from: Option<u64>) -> Option<mpsc::Sender<Outgoing>> {
        let links = self.links.lock().expect("links");
        let hops: Vec<_> = links
            .iter()
            .filter(|(id, l)| l.dialed.is_some() && Some(**id) != from)
            .collect();
        hops.get(random(hops.len() as u64) as usize)
            .map(|(_, l)| l.out.clone())
    }
    /// Whether to ask a peer for this transaction now: each is fetched from one peer at a
    /// time, and from another if the first has not sent it after `patience`.
    fn ask(&self, id: Hash, patience: Duration) -> bool {
        let mut asked = self.asked.lock().expect("asked");
        if asked.get(&id).is_some_and(|t| t.elapsed() < patience) {
            return false;
        }
        asked.retain(|_, t| t.elapsed() < patience);
        asked.insert(id, Instant::now());
        true
    }
    /// Takes in a transaction. Its proof and signature are checked on another thread, so
    /// the ledger goes on serving blocks, mining and the wallet meanwhile.
    async fn submit(&self, tx: Tx, public: bool) -> Result<std::result::Result<Hash, Rejected>> {
        let look = self.ledger.call(move |l| {
            let wanted = l.wants(&tx);
            (tx, wanted, l.chain.params().clone())
        });
        let (tx, wanted, params) = look.await?;
        let chain = self.chain;
        let check = move || {
            let checked = wanted.then(|| tx.check(&params, &chain));
            (tx, checked)
        };
        let (tx, proven) = match tokio::task::spawn_blocking(check).await {
            Ok((_, Some(Err(e)))) => return Ok(Err(Rejected::Invalid(Invalid::Tx(0, e)))),
            Ok((tx, checked)) => (tx, checked.is_some()),
            Err(e) => return Err(Error::other(e)),
        };
        self.ledger
            .call(move |l| l.submit(tx, public, proven))
            .await
    }
    async fn stem(
        self: &Arc<Self>,
        tx: Tx,
        from: Option<u64>,
    ) -> Result<std::result::Result<Hash, Rejected>> {
        let bytes = encode(&tx);
        let hop = self.stem_hop(from);
        // Relayed transactions leave the path with probability 1/8 at each hop.
        let public = hop.is_none() || (from.is_some() && random(8) == 0);
        let result = self.submit(tx, public).await?;
        if let (Ok(id), false, Some(hop)) = (&result, public, hop) {
            let m = Arc::new(encode(&Message::Stem(bytes)));
            let _ = hop.try_send(Outgoing::Ready(m));
            // Publish anyway if the path drops it.
            let (shared, id) = (self.clone(), *id);
            let max = self.config.embargo.as_millis() as u64;
            let wait = Duration::from_millis(max / 2 + random(max / 2));
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                let _ = shared.ledger.call(move |l| l.publish(&id)).await;
            });
        }
        Ok(result)
    }
}
/// Sends decoys at random times that do not depend on anything this node does.
async fn cover(shared: Arc<Shared>) {
    let decoy = Arc::new(encode(&Message::Noise));
    loop {
        tokio::time::sleep(cover_wait(shared.config.cover)).await;
        if let Some(hop) = shared.stem_hop(None) {
            let _ = hop.try_send(Outgoing::Ready(decoy.clone()));
        }
    }
}
/// Exponentially distributed, so the time since the last decoy says nothing about the next.
fn cover_wait(mean: Duration) -> Duration {
    let uniform = (random(1 << 53) + 1) as f64 / (1u64 << 53) as f64;
    mean.mul_f64(-uniform.ln())
}
impl Shared {
    /// Frees an inbound slot for a newcomer that has paid its ticket, so that holding
    /// every slot does not keep new peers out. The peers that most recently proved useful
    /// stay, and the established peer longest without being useful goes; a handshake in
    /// progress goes only when no established peer can.
    fn evict(&self) -> bool {
        let mut slots = self.slots.lock().expect("slots");
        let mut useful: Vec<_> = slots
            .iter()
            .filter_map(|(n, s)| s.useful.map(|u| (u, *n)))
            .collect();
        useful.sort_unstable_by(|a, b| b.cmp(a));
        let kept: HashSet<u64> = useful.iter().take(PROTECTED).map(|(_, n)| *n).collect();
        let established = slots
            .iter()
            .filter(|(n, s)| s.established && !kept.contains(n))
            .min_by_key(|(_, s)| s.useful.unwrap_or(s.since));
        let pending = || {
            let p = slots.iter().filter(|(_, s)| !s.established);
            p.min_by_key(|(_, s)| s.since)
        };
        let victim = established.or_else(pending).map(|(n, _)| *n);
        let Some(s) = victim.and_then(|n| slots.remove(&n)) else {
            return false;
        };
        s.task.abort();
        let mut a = self.admission.lock().expect("admission");
        a.evictions.push_back(Instant::now());
        while a.evictions.len() > 1 << 16
            || a.evictions.front().is_some_and(|t| t.elapsed() > PRESSURE)
        {
            a.evictions.pop_front();
        }
        true
    }
    fn seed(&self, round: u64) -> [u8; 32] {
        let a = self.admission.lock().expect("admission");
        let h = frith_core::hash("frith/admission-seed", &[&a.secret, &round.to_le_bytes()]);
        h.0[..32].try_into().expect("32 bytes")
    }
    /// Free while slots are plentiful and nobody has been evicted lately.
    fn challenge(&self) -> channel::Challenge {
        let seed = self.seed(unix_time() / ROUND);
        let full = self.inbound.available_permits() < MAX_INBOUND / 4;
        let recent = {
            let a = self.admission.lock().expect("admission");
            a.evictions
                .iter()
                .filter(|t| t.elapsed() <= PRESSURE)
                .count()
        };
        let bits = match (full, recent) {
            (false, 0) => 0,
            _ => BASE_BITS + (usize::BITS - recent.leading_zeros()) as u8,
        };
        channel::Challenge {
            seed,
            bits: bits.min(self.config.puzzle_bits),
        }
    }
    /// Checks a ticket against this round or the last, and uses it up.
    fn admit<S>(&self, o: &channel::Opened<S>) -> bool {
        if o.challenge.bits == 0 {
            return true;
        }
        if o.ticket.zeros(&self.chain, &self.me.id()) < u32::from(o.challenge.bits) {
            return false;
        }
        let round = unix_time() / ROUND;
        let Some(r) = [round, round.saturating_sub(1)]
            .into_iter()
            .find(|r| self.seed(*r) == o.ticket.seed)
        else {
            return false;
        };
        let id = frith_core::hash(
            "frith/ticket",
            &[
                &o.ticket.seed,
                &o.ticket.salt,
                &o.ticket.stamp.to_le_bytes(),
            ],
        );
        let mut a = self.admission.lock().expect("admission");
        a.used.retain(|k, _| *k + 1 >= round);
        a.used.entry(r).or_default().insert(id)
    }
    /// Gives a paid connection an inbound slot and completes its handshake there.
    async fn seat(self: &Arc<Self>, opened: channel::Opened<Stream>) {
        let permit = match self.inbound.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) if self.evict() => {
                let freed = self.inbound.clone().acquire_owned();
                match timeout(Duration::from_secs(1), freed).await {
                    Ok(Ok(p)) => p,
                    _ => return,
                }
            }
            Err(_) => return,
        };
        let slot = random(u64::MAX);
        let mut slots = self.slots.lock().expect("slots");
        let task = {
            let shared = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _vacated = Vacated(shared.clone(), slot);
                let handshake = opened.accept(&shared.chain, &shared.me);
                if let Ok(Ok((rx, tx, _))) = timeout(shared.config.handshake, handshake).await {
                    shared.mark(Some(slot), |s| s.established = true);
                    let _ = run(shared, rx, tx, None, Some(slot)).await;
                }
            })
        };
        let entry = Slot {
            since: Instant::now(),
            established: false,
            useful: None,
            task: task.abort_handle(),
        };
        slots.insert(slot, entry);
    }
    /// Unpaid connections wait here for their tickets. When it is full a random one
    /// leaves, so that holding the lobby open is no use to an attacker either.
    fn enter_lobby(self: &Arc<Self>, stream: Stream) {
        let mut lobby = self.lobby.lock().expect("lobby");
        if lobby.len() >= LOBBY {
            let pick = random(lobby.len() as u64) as usize;
            let victim = lobby.keys().nth(pick).copied();
            if let Some(h) = victim.and_then(|v| lobby.remove(&v)) {
                h.abort();
            }
        }
        let id = random(u64::MAX);
        let shared = self.clone();
        let task = tokio::spawn(async move {
            let left = Left(shared.clone(), id);
            let challenge = shared.challenge();
            let opened = channel::open(stream, &shared.chain, challenge);
            let Ok(Ok(opened)) = timeout(shared.config.handshake, opened).await else {
                return;
            };
            if shared.admit(&opened) {
                drop(left);
                shared.seat(opened).await;
            }
        });
        lobby.insert(id, task.abort_handle());
    }
    fn mark(&self, slot: Option<u64>, f: impl FnOnce(&mut Slot)) {
        let mut slots = self.slots.lock().expect("slots");
        if let Some(s) = slot.and_then(|n| slots.get_mut(&n)) {
            f(s);
        }
    }
}
/// Leaves the lobby however its task ends.
struct Left(Arc<Shared>, u64);
impl Drop for Left {
    fn drop(&mut self) {
        self.0.lobby.lock().expect("lobby").remove(&self.1);
    }
}
/// Forgets an inbound slot however its task ends.
struct Vacated(Arc<Shared>, u64);
impl Drop for Vacated {
    fn drop(&mut self) {
        self.0.slots.lock().expect("slots").remove(&self.1);
    }
}
async fn acceptor(shared: Arc<Shared>, mut listener: Listener) {
    while let Some(stream) = listener.next().await {
        shared.enter_lobby(stream);
    }
}
/// Dials in parallel, so unreachable peers cannot hold up the rest.
async fn dialer(shared: Arc<Shared>) {
    let empty = shared.book.lock().expect("book").peers.is_empty();
    // A new node with nothing to dial looks for meeting points at once.
    let search = shared.config.search;
    let mut checked = Instant::now() - if empty { search } else { Duration::ZERO };
    // Searches made while alone. A meeting point published moments ago may not be
    // reachable yet, so a node with no peers retries after 1/8, 1/8, 1/4 and 1/2 of the
    // normal interval before settling on it.
    let mut lonely = 0;
    let (mut probed, mut probes) = (Instant::now(), 0u32);
    loop {
        let probe = shared.config.probe;
        if !probe.is_zero() && probed.elapsed() >= probe {
            probed = Instant::now();
            probes += 1;
            if shared.config.meetings && probes % 6 == 0 {
                tokio::spawn(visit_meetings(shared.clone()));
            }
            let idle = shared.probing.lock().expect("probing").is_none();
            if let Some(peer) = idle.then(|| shared.probe_pick()).flatten() {
                *shared.probing.lock().expect("probing") = Some(peer.id);
                tokio::spawn(self::probe(shared.clone(), peer));
            }
        }
        let alone = shared.links.lock().expect("links").is_empty();
        if !alone {
            lonely = 0;
        }
        let wait = match alone {
            true => search / [8, 8, 4, 2, 1][lonely.min(4)],
            false => search,
        };
        if shared.config.meetings && checked.elapsed() >= wait {
            checked = Instant::now();
            lonely += usize::from(alone);
            // Peers that cannot show enough work or a recent block may be hiding the real
            // chain, so the search continues until other peers can.
            if alone || !shared.synced().await {
                tokio::spawn(visit_meetings(shared.clone()));
            }
        }
        if let Some(peer) = shared.pick() {
            let task = shared.clone();
            tokio::spawn(async move {
                let shared = task;
                let end = outbound(&shared, &peer).await;
                {
                    let mut dialing = shared.dialing.lock().expect("dialing");
                    if let Some(n) = dialing.get_mut(&peer.id) {
                        *n -= 1;
                        if *n == 0 {
                            dialing.remove(&peer.id);
                        }
                    }
                }
                if let Ok((rx, tx)) = end {
                    let end = run(shared.clone(), rx, tx, Some(peer.id), None).await;
                    if end.is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
                        shared.ban(peer.id);
                    }
                }
            });
            // Hurry until a few peers are linked or being dialed.
            if shared.few() {
                tokio::time::sleep(shared.config.interval / 5).await;
                continue;
            }
        }
        tokio::time::sleep(shared.config.interval).await;
    }
}
/// The extra link opened every [`Config::probe`]: an ordinary session, ended after
/// three tenths of that interval unless the chain advanced meanwhile.
async fn probe(shared: Arc<Shared>, peer: PeerAddr) {
    struct Done(Arc<Shared>);
    impl Drop for Done {
        fn drop(&mut self) {
            *self.0.probing.lock().expect("probing") = None;
        }
    }
    let _done = Done(shared.clone());
    let Ok((rx, tx)) = outbound(&shared, &peer).await else {
        return;
    };
    let session = run(shared.clone(), rx, tx, Some(peer.id), None);
    tokio::pin!(session);
    let hold = shared.config.probe * 3 / 10;
    let mut last = shared.tip_work().await;
    loop {
        tokio::select! {
            end = &mut session => {
                if end.is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
                    shared.ban(peer.id);
                }
                return;
            }
            () = tokio::time::sleep(hold) => {}
        }
        let now = shared.tip_work().await;
        if now == last {
            return;
        }
        last = now;
    }
}
async fn outbound(shared: &Arc<Shared>, peer: &PeerAddr) -> Result<channel::Pair<Stream>> {
    let ready = shared.tickets.lock().expect("tickets").remove(&peer.id);
    let mut learned = None;
    let attempt = async {
        let stream: Stream = shared.transport.reach(&peer.host, peer.port).await?;
        let (chain, id) = (&shared.chain, &peer.id);
        channel::connect_with(stream, chain, id, None, ready, &mut learned).await
    };
    let link = timeout(shared.config.handshake, attempt)
        .await
        .unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()));
    // A peer asking for work gets the next ticket solved now, so the next connection
    // spends no time unpaid in its lobby.
    if let Some(c) = learned.filter(|c| c.bits > 0) {
        let (shared, id) = (shared.clone(), peer.id);
        tokio::task::spawn_blocking(move || {
            let t = channel::Ticket::solve(&shared.chain, &id, &c);
            let mut tickets = shared.tickets.lock().expect("tickets");
            if tickets.len() < MAX_TICKETS {
                tickets.insert(id, t);
            }
        });
    }

    let mut book = shared.book.lock().expect("book");
    book.result(peer, link.is_ok(), unix_time());
    link
}

/// Hosts a few of the current period's meeting points, moving on when the period ends.
async fn host_meetings(shared: Arc<Shared>) {
    let mut stopped = shared.stopped.subscribe();
    loop {
        let p = period();
        let mut slots: Vec<u8> = (0..MEETING_SLOTS).collect();
        let mut serving = vec![];
        for _ in 0..MEETINGS_HOSTED {
            let slot = slots.swap_remove(random(slots.len() as u64) as usize);
            if let Ok(l) = shared.transport.host_meeting(&shared.chain, p, slot).await {
                serving.push(tokio::spawn(serve_meeting(shared.clone(), l)));
            }
        }
        while period() == p {
            tokio::select! {
                () = async { drop(stopped.wait_for(|s| *s).await) } => return,
                () = tokio::time::sleep(Duration::from_secs(60)) => {}
            }
        }
        serving.iter().for_each(|t| t.abort());
        shared.transport.forget_meetings(p);
    }
}
async fn serve_meeting(shared: Arc<Shared>, mut listener: Listener) {
    let mut stopped = shared.stopped.subscribe();
    loop {
        let next = tokio::select! {
            () = async { drop(stopped.wait_for(|s| *s).await) } => return,
            s = listener.next() => s,
        };
        let Some(mut s) = next else { return };
        let mut peers: Vec<PeerAddr> = shared
            .listen
            .lock()
            .expect("address")
            .clone()
            .into_iter()
            .collect();
        peers.extend(shared.book.lock().expect("book").sample());
        let bytes = encode(&Introduction {
            chain: shared.chain,
            peers,
        });
        tokio::spawn(async move {
            let send = async {
                s.write_all(&(bytes.len() as u32).to_le_bytes()).await?;
                s.write_all(&bytes).await?;
                s.shutdown().await
            };
            let _ = timeout(Duration::from_secs(30), send).await;
        });
    }
}
/// Asks every meeting point of this period and the last; each one is a separate source.
async fn visit_meetings(shared: Arc<Shared>) {
    let p = period();
    let visits = [p, p.saturating_sub(1)].into_iter().flat_map(|period| {
        let shared = shared.clone();
        (0..MEETING_SLOTS).map(move |slot| {
            let shared = shared.clone();
            async move {
                let (host, port) = shared.transport.meeting(&shared.chain, period, slot)?;
                let ask = async {
                    let mut s = shared.transport.dial(&host, port).await?;
                    let mut len = [0; 4];
                    s.read_exact(&mut len).await?;
                    let len = u32::from_le_bytes(len) as usize;
                    if len > MAX_INTRODUCTION {
                        return Err(Error::from(ErrorKind::InvalidData));
                    }
                    let mut bytes = vec![0; len];
                    s.read_exact(&mut bytes).await?;
                    decode::<Introduction>(&bytes).ok_or_else(|| ErrorKind::InvalidData.into())
                };
                let intro = timeout(shared.config.handshake, ask).await.ok()?.ok()?;
                if intro.chain != shared.chain {
                    return None;
                }
                let source =
                    frith_core::hash("frith/meeting-source", &[&period.to_le_bytes(), &[slot]]);
                let n = intro.peers.len();
                for peer in intro.peers.into_iter().take(MAX_SHARED + 1) {
                    shared.learn(peer, source);
                }
                if n > 0 {
                    shared.met.store(true, Ordering::Relaxed);
                }
                Some(())
            }
        })
    });
    futures::future::join_all(visits).await;
}

/// Removes the link however its task ends.
struct Registered(Arc<Shared>, u64);
impl Drop for Registered {
    fn drop(&mut self) {
        self.0.links.lock().expect("links").remove(&self.1);
        let mut claims = self.0.claims.lock().expect("claims");
        claims.retain(|_, (link, _)| *link != self.1);
        self.0.condemned.lock().expect("condemned").remove(&self.1);
    }
}
struct Session {
    shared: Arc<Shared>,
    number: u64,
    /// Inbound slot, for inbound peers.
    slot: Option<u64>,
    source: Hash,
    out: mpsc::Sender<Outgoing>,
    /// New blocks and transactions this peer has not been told of.
    events: broadcast::Receiver<Event>,
    wanted: VecDeque<Hash>,
    in_flight: VecDeque<Hash>,
    arrived: Vec<Arrival>,
    arrived_bytes: usize,
    /// Blocks another link was fetching, to take over if it does not deliver.
    skipped: Vec<Hash>,
    /// Look again at the next tick: other links are still fetching.
    recheck: bool,
    /// Asked once more from the tip for blocks that parked blocks are missing.
    refetched: bool,
    /// The last block the peer listed, so the next list continues from it.
    listed_last: Option<Hash>,
    /// A `Compact` waiting for the transactions the pool lacked.
    partial: Option<(Compact, Vec<Option<Tx>>)>,
    peer: Option<Hash>,
    /// Whether blocks or their transactions are on their way, so long messages are expected.
    asked_blocks: Arc<AtomicBool>,
    /// When a requested block last arrived, or the first request went out.
    progress: Instant,
    more: bool,
    /// Transactions this peer has that another was asked for first.
    offered: Vec<Hash>,
    asked_peers: bool,
    asked_adverts: bool,
    /// Address an inbound peer gave for itself, checked once the link has lasted.
    announced: Option<PeerAddr>,
    /// Work the peer said its chain has, while it is more than ours, and the most work
    /// among the blocks it has sent since. A peer that ends a download short of its claim
    /// was feeding a cheap branch and is dropped.
    claimed: Option<BigUint>,
    delivered: BigUint,
    /// Simple token bucket over messages.
    tokens: f64,
    refilled: Instant,
}
async fn run(
    shared: Arc<Shared>,
    mut rx: channel::Receiver<tokio::io::ReadHalf<Stream>>,
    mut tx: channel::Sender<tokio::io::WriteHalf<Stream>>,
    dialed: Option<Hash>,
    slot: Option<u64>,
) -> Result<()> {
    let number = random(u64::MAX);
    let (out, mut queue) = mpsc::channel::<Outgoing>(128);
    let link = Link {
        out: out.clone(),
        dialed,
        ahead: None,
    };
    shared.links.lock().expect("links").insert(number, link);
    let _registered = Registered(shared.clone(), number);
    let events = shared.ledger.events();
    let mut stopped = shared.stopped.subscribe();

    let ledger = shared.ledger.clone();
    let writer = AbortOnDrop(tokio::spawn(async move {
        while let Some(m) = queue.recv().await {
            let Ok(m) = m.bytes(&ledger).await else {
                break;
            };
            let sent = tx.send_sized(&m, wire_size(&m));
            let sent = timeout(SLOWEST, sent).await;
            if !matches!(sent, Ok(Ok(()))) {
                break;
            }
        }
    }));
    // Messages read ahead of the one being handled. Each may be 30 MB, and every link
    // holds its own, so only one.
    let (feed, mut inbox) = mpsc::channel(1);
    let asked_blocks = Arc::new(AtomicBool::new(false));
    let long = asked_blocks.clone();
    // Both halves end with the session, even if its task is aborted.
    let reader = AbortOnDrop(tokio::spawn(async move {
        let most = || match long.load(Ordering::Relaxed) {
            true => channel::MAX_MESSAGE,
            false => MAX_UNASKED,
        };
        loop {
            let m = rx.receive_up_to(most).await;
            let end = m.is_err();
            if feed.send(m).await.is_err() || end {
                break;
            }
        }
    }));
    let mut session = Session {
        shared: shared.clone(),
        number,
        slot,
        // Anyone can open inbound links, so together they count as one source of addresses.
        source: dialed.unwrap_or_else(announced),
        out,
        events,
        wanted: VecDeque::new(),
        in_flight: VecDeque::new(),
        arrived: vec![],
        arrived_bytes: 0,
        skipped: vec![],
        recheck: false,
        refetched: false,
        listed_last: None,
        partial: None,
        peer: dialed,
        asked_blocks: asked_blocks.clone(),
        progress: Instant::now(),
        more: false,
        offered: vec![],
        asked_peers: false,
        asked_adverts: false,
        announced: None,
        claimed: None,
        delivered: BigUint::ZERO,
        tokens: 500.0,
        refilled: Instant::now(),
    };
    let mut tick = tokio::time::interval(shared.config.interval * 3);
    // After a sleep or a long pause, one tick and not every missed one at once.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let result = async {
        let work = shared
            .ledger
            .call(|l| l.chain.offered_work().to_bytes_be())
            .await?;
        let listen = shared.listen.lock().expect("address").clone();
        session.send(&Message::Hello { work, listen }).await?;
        for id in shared.ledger.call(|l| l.public_ids()).await? {
            session.send(&Message::HaveTx(id)).await?;
        }
        if dialed.is_some() {
            session.asked_peers = true;
            session.send(&Message::GetPeers).await?;
            session.asked_adverts = true;
            session.send(&Message::GetAdverts).await?;
        }
        let mut ticks = random(RELIST);
        let mut heard = Instant::now();
        let started = Instant::now();
        loop {
            tokio::select! {
                () = async { drop(stopped.wait_for(|s| *s).await) } => return Ok(()),
                m = inbox.recv() => {
                    heard = Instant::now();
                    let bytes = m.ok_or(ErrorKind::UnexpectedEof)??;
                    let m = decode(&bytes).ok_or_else(|| misbehaved("undecodable message"))?;
                    // Requested blocks are free; one that was not requested ends the link.
                    let reply = matches!(m, Message::Block(_) | Message::NoBlock(_));
                    if !reply || session.in_flight.is_empty() {
                        session.spend_token()?;
                    }
                    Box::pin(session.handle(m)).await?;
                    let waiting = !session.in_flight.is_empty() || session.partial.is_some();
                    session.asked_blocks.store(waiting, Ordering::Relaxed);
                }
                e = session.events.recv() => {
                    use broadcast::error::RecvError;
                    match e {
                        Ok(e) => session.tell(e).await?,
                        Err(RecvError::Lagged(_)) => {}
                        Err(RecvError::Closed) => return Ok(()),
                    }
                }
                _ = tick.tick() => {
                    let waiting = !session.in_flight.is_empty();
                    let quiet = if waiting { SLOWEST } else { Duration::from_secs(180) };
                    let stalled = waiting && session.progress.elapsed() > SLOWEST;
                    if stalled || heard.elapsed() > quiet {
                        return Err(ErrorKind::TimedOut.into());
                    }
                    if shared.condemned.lock().expect("condemned").contains(&session.number) {
                        return Err(misbehaved("sent an invalid block"));
                    }
                    let idle = session.in_flight.is_empty() && session.arrived.is_empty();
                    // Announcements can be missed, and blocks dropped while others were on
                    // their way, so what this node lacks is asked for now and then.
                    ticks += 1;
                    if idle && ticks.is_multiple_of(RELIST) && session.wanted.is_empty() {
                        session.listed_last = None;
                        session.ask_blocks().await?;
                    }
                    if idle && std::mem::take(&mut session.recheck) {
                        session.sweep().await?;
                        session.next_block().await?;
                    }
                    session.send(&Message::Ping).await?;
                    session.ask_again().await?;
                    // Keep learning addresses, so losing any one peer is survivable. Only a
                    // link that still answers has its address checked, so links held open
                    // without answering cannot crowd out honest ones.
                    let answering = heard.elapsed() < shared.config.interval * 6;
                    if started.elapsed() >= shared.config.interval * 10
                        && answering
                        && let Some(peer) = session.announced.take()
                        && !shared.feel(&peer)
                    {
                        session.announced = Some(peer);
                    }
                    if dialed.is_some() && !session.asked_peers {
                        session.asked_peers = true;
                        session.send(&Message::GetPeers).await?;
                    }
                }
            }
        }
    }
    .await;
    drop((reader, writer));
    result
}
impl Session {
    async fn send(&self, m: &Message) -> Result<()> {
        self.queue(Outgoing::Ready(Arc::new(encode(m)))).await
    }
    async fn queue(&self, m: Outgoing) -> Result<()> {
        // A peer that stops reading is dropped rather than buffered without limit.
        let queued = timeout(Duration::from_secs(60), self.out.send(m));
        match queued.await {
            Ok(Ok(())) => Ok(()),
            _ => Err(ErrorKind::ConnectionAborted.into()),
        }
    }
    fn ahead(&self, work: BigUint) {
        let mut links = self.shared.links.lock().expect("links");
        if let Some(l) = links.get_mut(&self.number) {
            l.ahead = Some(work);
        }
    }
    fn spend_token(&mut self) -> Result<()> {
        let refill = self.refilled.elapsed().as_secs_f64() * 50.0;
        self.tokens = (self.tokens + refill).min(2_000.0) - 1.0;
        self.refilled = Instant::now();
        if self.tokens < 0.0 {
            return Err(misbehaved("message flood"));
        }
        Ok(())
    }
    /// Asks this peer for transactions that another was asked for first but has not sent.
    async fn ask_again(&mut self) -> Result<()> {
        let offered = std::mem::take(&mut self.offered);
        if offered.is_empty() {
            return Ok(());
        }
        let missing = self.shared.ledger.call(move |l| {
            let missing = offered.into_iter().filter(|id| !l.is_public(id));
            missing.collect::<Vec<_>>()
        });
        for id in missing.await? {
            match self.shared.ask(id, self.shared.config.interval) {
                true => self.send(&Message::GetTx(id)).await?,
                false => self.offered.push(id),
            }
        }
        Ok(())
    }
    /// Adds the blocks received so far, then asks for more.
    async fn settle(&mut self) -> Result<()> {
        let run = std::mem::take(&mut self.arrived);
        self.arrived_bytes = 0;
        Box::pin(self.add(run)).await?;
        self.next_block().await
    }
    /// Adds blocks in order, with their work and proofs checked in parallel first. A block
    /// whose parent another link is still fetching waits for it; parked blocks that
    /// descend from added ones follow.
    async fn add(&mut self, run: Vec<Arrival>) -> Result<()> {
        let ids: Vec<Hash> = run.iter().map(|a| a.block.header.id()).collect();
        let added = self.add_run(run).await;
        // Also for blocks given up on, or other links would wait for them.
        let mut claims = self.shared.claims.lock().expect("claims");
        claims.retain(|id, _| !ids.contains(id));
        added
    }
    async fn add_run(&mut self, mut run: Vec<Arrival>) -> Result<()> {
        let ledger = self.shared.ledger.clone();
        while !run.is_empty() {
            run = self.precheck(run).await?;
            let mut next = vec![];
            for a in run {
                let (id, prev, link, peer) =
                    (a.block.header.id(), a.block.header.prev, a.link, a.peer);
                let mine = link == self.number;
                let parent = ledger.call(move |l| l.chain.work_at(&prev).is_some());
                if !parent.await? {
                    if self.shared.expected(&prev) {
                        self.shared.park(a);
                        continue;
                    }
                    if mine {
                        // Blocks still in flight are taken as they come; then a locator
                        // finds where the peer's chain joins ours.
                        self.wanted.clear();
                        self.listed_last = None;
                        self.more = true;
                    }
                    break;
                }
                let block = a.block;
                let outcome = ledger
                    .call(move |l| {
                        let r = l.submit_block(&block);
                        (r, l.chain.work_at(&id).cloned())
                    })
                    .await?;
                if let (true, Ok(_), Some(w)) = (mine, &outcome.0, outcome.1) {
                    self.delivered = self.delivered.clone().max(w);
                }
                match outcome.0 {
                    Ok(Accepted::Best { .. }) | Ok(Accepted::Side | Accepted::Duplicate) => {
                        if mine {
                            self.shared
                                .mark(self.slot, |s| s.useful = Some(Instant::now()));
                            self.refetched = false;
                        }
                        next.extend(self.shared.unpark(id));
                    }
                    // A losing branch, or the tip moved past it since its headers came.
                    Err(ChainError::Orphan(_) | ChainError::Unproven) => break,
                    // Not the peer's fault yet: the block may become valid shortly.
                    Err(ChainError::FutureTime) => {
                        if mine {
                            self.wanted.clear();
                            self.claimed = None;
                            self.ahead(BigUint::default());
                        }
                        break;
                    }
                    Err(ChainError::Storage(e)) => return Err(Error::other(e)),
                    Err(_) if mine => return Err(misbehaved("invalid block")),
                    Err(_) => {
                        self.shared
                            .condemned
                            .lock()
                            .expect("condemned")
                            .insert(link);
                        if let Some(p) = peer {
                            self.shared.ban(p);
                        }
                        break;
                    }
                }
            }
            run = next;
        }
        Ok(())
    }
    /// Checks the work and transaction proofs of a run on several cores, so adding the
    /// blocks in order does not repeat those checks one at a time.
    async fn precheck(&self, run: Vec<Arrival>) -> Result<Vec<Arrival>> {
        let headers: Vec<_> = run.iter().map(|a| a.block.header.clone()).collect();
        let ledger = self.shared.ledger.clone();
        let keys = move || {
            let txs = run.iter().flat_map(|a| &a.block.txs);
            let keys: Vec<Hash> = txs.map(frith_core::chain::seen).collect();
            (run, keys)
        };
        let keys = tokio::task::spawn_blocking(keys);
        let (run, keys) = keys.await.map_err(Error::other)?;
        // Most transactions of a new block were checked when they were relayed.
        let jobs = ledger.call(move |l| {
            let c = &l.chain;
            let new: Vec<bool> = keys.iter().map(|k| !c.is_verified(k)).collect();
            (
                c.params().clone(),
                *c.chain_id(),
                c.work_jobs(&headers),
                new,
            )
        });
        let (params, chain, jobs, new) = jobs.await?;
        let light = self.shared.config.light;
        if jobs.is_empty() && !new.contains(&true) {
            return Ok(run);
        }
        let checker = self.shared.checker.clone();
        let check = move || {
            let proven = checker.lock().expect("checker").check(params.pow, &jobs);
            let all = run.iter().flat_map(|a| &a.block.txs).zip(new);
            let all: Vec<&Tx> = all.filter(|(_, new)| *new).map(|(t, _)| t).collect();
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
            let threads = cores.min(8).min(all.len()).max(1);
            let verified: Vec<Hash> = std::thread::scope(|s| {
                let workers: Vec<_> = (0..threads)
                    .map(|t| {
                        let (all, params) = (&all, &params);
                        s.spawn(move || {
                            let mine = all.iter().skip(t).step_by(threads);
                            mine.filter(|tx| match light {
                                true => tx.check_without_proof(params, &chain).is_ok(),
                                false => tx.check(params, &chain).is_ok(),
                            })
                            .map(|tx| frith_core::chain::seen(tx))
                            .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                let joined = workers.into_iter().map(|w| w.join().expect("proof check"));
                joined.flatten().collect()
            });
            (proven, verified, run)
        };
        let (proven, verified, run) = tokio::task::spawn_blocking(check)
            .await
            .map_err(Error::other)?;
        ledger
            .call(move |l| {
                l.chain.mark_proven(proven);
                l.chain.mark_verified(verified);
            })
            .await?;
        Ok(run)
    }
    /// Checks listed headers, their work on several cores, and returns whether to fetch
    /// their blocks.
    async fn check_headers(
        &self,
        headers: Vec<Header>,
    ) -> Result<std::result::Result<bool, ChainError>> {
        let ledger = self.shared.ledger.clone();
        let listed = headers.clone();
        let jobs = ledger.call(move |l| (l.chain.params().pow, l.chain.work_jobs(&listed)));
        let (pow, jobs) = jobs.await?;
        let checker = self.shared.checker.clone();
        let check = move || checker.lock().expect("checker").check(pow, &jobs);
        let proven = tokio::task::spawn_blocking(check)
            .await
            .map_err(Error::other)?;
        let now = unix_time();
        ledger
            .call(move |l| {
                l.chain.mark_proven(proven);
                l.accept_headers(&headers, now)
            })
            .await
    }
    /// Completes the waiting [`Compact`] and adds the block.
    async fn rebuilt(&mut self) -> Result<()> {
        let Some((c, have)) = self.partial.take() else {
            return Ok(());
        };
        let txs: Vec<Tx> = have.into_iter().flatten().collect();
        let bytes = txs.iter().map(|t| encode(t).len()).sum::<usize>() + 1024;
        let block = Block {
            header: c.header,
            payouts: c.payouts,
            txs,
        };
        self.arrived.push(Arrival {
            block,
            link: self.number,
            peer: self.peer,
            bytes,
        });
        match self.in_flight.is_empty() {
            true => self.settle().await,
            false => Ok(()),
        }
    }
    async fn ask_blocks(&self) -> Result<()> {
        let mut locator = self.shared.ledger.call(|l| l.chain.locator()).await?;
        // Continue from the end of the last list, so links can fetch far ahead of the
        // tip; a peer that no longer has that block answers from the rest.
        if let Some(last) = self.listed_last {
            locator.insert(0, last);
            locator.truncate(100);
        }
        self.send(&Message::GetBlocks(locator)).await
    }
    async fn next_block(&mut self) -> Result<()> {
        // Refill only once a whole batch has room, so each request carries many blocks.
        if self.in_flight.len() > WINDOW - BATCH {
            return Ok(());
        }
        let ledger = self.shared.ledger.clone();
        // Blocks another link had first, in case it has stopped delivering.
        let mut gaps = std::mem::take(&mut self.skipped).into_iter();
        let mut batch = vec![];
        while self.in_flight.len() + batch.len() < WINDOW {
            let (id, gap) = match gaps.next() {
                Some(id) => (id, true),
                None => match self.wanted.pop_front() {
                    Some(id) => (id, false),
                    None => break,
                },
            };
            // A block already stored counts toward what the peer delivered.
            if let Some(w) = ledger.call(move |l| l.chain.work_at(&id).cloned()).await? {
                self.delivered = self.delivered.clone().max(w);
                continue;
            }
            // Running far ahead of the chain would only fill memory with parked blocks.
            let full = self.shared.parked.lock().expect("parked").bytes > PARKED_BYTES / 2;
            if full && !gap {
                self.wanted.push_front(id);
                self.recheck = true;
                break;
            }
            match self.shared.claim(id, self.number) {
                Claim::Taken => batch.push(id),
                Claim::Elsewhere => self.skipped.push(id),
                Claim::Parked => {}
            }
        }
        self.skipped.extend(gaps);
        if !batch.is_empty() {
            if self.in_flight.is_empty() {
                self.progress = Instant::now();
            }
            self.in_flight.extend(&batch);
            self.asked_blocks.store(true, Ordering::Relaxed);
            for chunk in batch.chunks(BATCH) {
                self.send(&Message::GetBatch(chunk.to_vec())).await?;
            }
            return Ok(());
        }
        if !self.in_flight.is_empty() || !self.arrived.is_empty() {
            return Ok(());
        }
        if !self.wanted.is_empty() || !self.skipped.is_empty() {
            self.recheck = true;
            return Ok(());
        }
        if std::mem::take(&mut self.more) {
            return self.ask_blocks().await;
        }
        if self.shared.others_fetching(self.number) {
            self.recheck = true;
            return Ok(());
        }
        // Parked blocks nobody is completing: ask from the tip once, then let them go.
        if !self.shared.parked.lock().expect("parked").ids.is_empty() {
            if !std::mem::replace(&mut self.refetched, true) {
                self.listed_last = None;
                return self.ask_blocks().await;
            }
            *self.shared.parked.lock().expect("parked") = Parked::default();
        }
        if let Some(claim) = self.claimed.take() {
            // Blocks the peer listed count even when another link fetched them.
            if let Some(last) = self.listed_last {
                let work = ledger
                    .call(move |l| l.chain.header_work(&last).cloned())
                    .await?;
                if let Some(w) = work {
                    self.delivered = self.delivered.clone().max(w);
                }
            }
            let ours = self.shared.tip_work().await;
            if self.delivered < claim && ours < claim {
                return Err(misbehaved("claimed work not delivered"));
            }
            self.ahead(BigUint::default());
        }
        Ok(())
    }
    /// A block this node does not connect to yet: list the peer's chain from ours.
    async fn behind(&mut self) -> Result<()> {
        if self.in_flight.is_empty() && self.wanted.is_empty() && self.arrived.is_empty() {
            self.ask_blocks().await
        } else {
            self.more = true;
            Ok(())
        }
    }
    async fn tell(&self, e: Event) -> Result<()> {
        match e {
            Event::Tip(id) => self.announce(id).await,
            Event::Public(id) => self.send(&Message::HaveTx(id)).await,
        }
    }
    /// Sends a new tip as a [`Compact`], or as a bare id if it cannot be read.
    async fn announce(&self, id: Hash) -> Result<()> {
        let cached = self.shared.compact.lock().expect("compact").clone();
        let bytes = match cached {
            Some((c, b)) if c == id => b,
            _ => {
                // Every link asks at once, and the first one builds it for all.
                let shared = self.shared.clone();
                let built = self.shared.ledger.call(move |l| {
                    let ready = shared.compact.lock().expect("compact").clone();
                    if let Some((_, b)) = ready.filter(|(c, _)| *c == id) {
                        return Some(b);
                    }
                    let block = l.chain.whole_block(&id).ok().flatten()?;
                    let b = Arc::new(encode(&Compact {
                        txs: block.txs.iter().map(Tx::content).collect(),
                        header: block.header,
                        payouts: block.payouts,
                    }));
                    *shared.compact.lock().expect("compact") = Some((id, b.clone()));
                    Some(b)
                });
                let Some(b) = built.await? else {
                    return self.send(&Message::Tip(id)).await;
                };
                b
            }
        };
        self.send(&Message::Compact(bytes.to_vec())).await
    }
    /// Adds parked blocks whose parent was added some other way meanwhile.
    async fn sweep(&mut self) -> Result<()> {
        let keys: Vec<Hash> = {
            let p = self.shared.parked.lock().expect("parked");
            p.by_prev.keys().copied().collect()
        };
        if keys.is_empty() {
            return Ok(());
        }
        let ready = self.shared.ledger.call(move |l| {
            let known = |k: &Hash| l.chain.work_at(k).is_some();
            keys.into_iter().filter(known).collect::<Vec<_>>()
        });
        for k in ready.await? {
            let run = self.shared.unpark(k);
            Box::pin(self.add(run)).await?;
        }
        Ok(())
    }
    async fn handle(&mut self, m: Message) -> Result<()> {
        let ledger = self.shared.ledger.clone();
        match m {
            Message::Hello { work, listen } => {
                if work.len() > 64 {
                    return Err(misbehaved("work length"));
                }
                // Anyone can claim any address on an inbound link, so the claim waits until
                // the link has lasted and the node has reached that address itself.
                match (listen, self.slot) {
                    (Some(peer), Some(_)) => self.announced = Some(peer),
                    (Some(peer), None) => self.shared.learn(peer, self.source),
                    (None, _) => {}
                }
                let theirs = BigUint::from_bytes_be(&work);
                self.ahead(theirs.clone());
                if theirs > self.shared.tip_work().await {
                    self.claimed = Some(theirs);
                    self.ask_blocks().await?;
                }
            }
            Message::Tip(id) => {
                if !ledger.call(move |l| l.chain.contains(&id)).await? {
                    // A block extending the chain comes in one round trip; a gap is found
                    // through a locator if it turns out not to connect.
                    if self.in_flight.is_empty() && self.wanted.is_empty() {
                        self.wanted.push_back(id);
                        self.next_block().await?;
                    } else {
                        self.more = true;
                    }
                }
            }
            Message::GetBlocks(locator) => {
                if locator.len() > 100 {
                    return Err(misbehaved("locator length"));
                }
                let headers = ledger.call(move |l| {
                    let ids = l.chain.after(&locator, MAX_IDS);
                    let header = |id: &Hash| l.chain.header(id).cloned();
                    ids.iter().map_while(header).collect::<Vec<_>>()
                });
                let headers = headers.await?;
                // A block listed before it is announced would be fetched whole.
                while let Ok(e) = self.events.try_recv() {
                    self.tell(e).await?;
                }
                self.send(&Message::Headers(headers)).await?;
            }
            Message::Headers(mut headers) => {
                if headers.len() > MAX_IDS {
                    return Err(misbehaved("block list length"));
                }
                self.more |= headers.len() == MAX_IDS;
                let continued = self.listed_last.is_some();
                // Blocks from ahead of this computer's clock wait until their time, and a
                // slow clock is not the peer's fault. Those before them are fetched.
                let ahead = ledger.call(|l| l.chain.params().max_future).await?;
                let latest = unix_time().saturating_add(ahead);
                if let Some(n) = headers.iter().position(|h| h.time > latest) {
                    headers.truncate(n);
                    (self.claimed, self.more) = (None, false);
                    self.ahead(BigUint::default());
                }
                let ids: Vec<Hash> = headers.iter().map(Header::id).collect();
                self.listed_last = ids.last().copied();
                match self.check_headers(headers).await? {
                    Ok(true) => self.wanted = ids.into(),
                    Ok(false) => self.wanted.clear(),
                    // Kept headers were dropped meanwhile: list again from our own chain.
                    Err(ChainError::Orphan(_)) => {
                        self.wanted.clear();
                        self.listed_last = None;
                        self.more = continued;
                    }
                    Err(ChainError::FutureTime) => self.wanted.clear(),
                    Err(ChainError::Storage(e)) => return Err(Error::other(e)),
                    Err(_) => return Err(misbehaved("invalid header")),
                }
                self.next_block().await?;
            }
            Message::GetBlock(id) => self.queue(Outgoing::Block(id)).await?,
            Message::NoBlock(id) => {
                if self.in_flight.front() == Some(&id) {
                    self.in_flight.pop_front();
                    self.progress = Instant::now();
                    self.shared.claims.lock().expect("claims").remove(&id);
                    match self.in_flight.is_empty() {
                        true => self.settle().await?,
                        false => self.next_block().await?,
                    }
                }
            }
            Message::Compact(bytes) => {
                let c: Compact = decode(&bytes).ok_or_else(|| misbehaved("compact encoding"))?;
                if c.txs.len() > MAX_TXS {
                    return Err(misbehaved("compact length"));
                }
                if body_hash(&c.payouts, &c.txs) != c.header.body {
                    return Err(misbehaved("compact body"));
                }
                let (id, prev) = (c.header.id(), c.header.prev);
                let known = ledger.call(move |l| {
                    (
                        l.chain.work_at(&id).is_some(),
                        l.chain.work_at(&prev).is_some(),
                    )
                });
                match known.await? {
                    (true, _) => {}
                    (false, false) => self.behind().await?,
                    // One reconstruction at a time; another new block comes whole.
                    (false, true) if self.partial.is_some() => {
                        self.wanted.push_back(id);
                        self.next_block().await?;
                    }
                    (false, true) => {
                        // Only public transactions are used, so the request does not show
                        // which private-relay transactions this node held.
                        let contents = c.txs.clone();
                        let have = ledger.call(move |l| l.public_with(&contents)).await?;
                        let missing: Vec<u16> = (0..have.len() as u16)
                            .filter(|i| have[usize::from(*i)].is_none())
                            .collect();
                        self.partial = Some((c, have));
                        self.asked_blocks.store(true, Ordering::Relaxed);
                        match missing.is_empty() {
                            true => self.rebuilt().await?,
                            false => self.send(&Message::GetBlockTxs(id, missing)).await?,
                        }
                    }
                }
            }
            Message::GetBlockTxs(id, positions) => {
                if positions.len() > MAX_TXS {
                    return Err(misbehaved("transaction list length"));
                }
                self.queue(Outgoing::BlockTxs(id, positions)).await?;
            }
            Message::BlockTxs(id, txs) => {
                let Some((c, mut have)) = self.partial.take() else {
                    return Err(misbehaved("transactions were not requested"));
                };
                if c.header.id() != id {
                    return Err(misbehaved("transactions for another block"));
                }
                let gaps: Vec<usize> = (0..have.len()).filter(|i| have[*i].is_none()).collect();
                let decoded: Option<Vec<Tx>> = txs.iter().map(|t| decode(t)).collect();
                match decoded {
                    Some(d) if d.len() == gaps.len() => {
                        for (i, tx) in gaps.into_iter().zip(d) {
                            have[i] = Some(tx);
                        }
                        self.partial = Some((c, have));
                        self.rebuilt().await?;
                    }
                    // Not available after all: fetch the block whole.
                    _ => {
                        self.wanted.push_back(id);
                        self.next_block().await?;
                    }
                }
            }
            Message::GetBatch(ids) => {
                if ids.len() > BATCH {
                    return Err(misbehaved("batch length"));
                }
                for id in ids {
                    self.queue(Outgoing::Block(id)).await?;
                }
            }
            Message::Block(bytes) => {
                let block: Block = decode(&bytes).ok_or_else(|| misbehaved("block encoding"))?;
                if self.in_flight.front() != Some(&block.header.id()) {
                    return Err(misbehaved("block was not requested"));
                }
                self.in_flight.pop_front();
                self.progress = Instant::now();
                self.arrived_bytes += bytes.len();
                self.arrived.push(Arrival {
                    block,
                    link: self.number,
                    peer: self.peer,
                    bytes: bytes.len(),
                });
                let full = self.arrived.len() >= SETTLE || self.arrived_bytes > 32 << 20;
                if full || self.in_flight.is_empty() {
                    self.settle().await?;
                }
            }
            Message::HaveTx(id) => {
                // One still on its private path is asked for like an unknown one, so
                // neither a peer nor the traffic shows that this node had it first.
                if !ledger.call(move |l| l.is_public(&id)).await? {
                    if self.shared.ask(id, self.shared.config.interval) {
                        self.send(&Message::GetTx(id)).await?;
                    } else if self.offered.len() < MAX_POOL {
                        self.offered.push(id);
                    }
                }
            }
            Message::GetTx(id) => {
                if let Some(tx) = ledger.call(move |l| l.public_tx(&id)).await? {
                    self.send(&Message::Tx(encode(&tx))).await?;
                }
            }
            Message::Tx(bytes) => {
                let tx: Tx = decode(&bytes).ok_or_else(|| misbehaved("transaction encoding"))?;
                let id = tx.id(&self.shared.chain);
                let known = ledger.call(move |l| l.is_public(&id)).await?;
                let r = self.shared.submit(tx, true).await?;
                if matches!(r, Err(Rejected::Invalid(_))) {
                    return Err(misbehaved("invalid transaction"));
                }
                // Sending a known one again is no use, so it protects no slot.
                if r.is_ok() && !known {
                    self.shared
                        .mark(self.slot, |s| s.useful = Some(Instant::now()));
                }
            }
            Message::Stem(bytes) => {
                let tx: Tx = decode(&bytes).ok_or_else(|| misbehaved("transaction encoding"))?;
                let r = self.shared.stem(tx, Some(self.number)).await?;
                if matches!(r, Err(Rejected::Invalid(_))) {
                    return Err(misbehaved("invalid transaction"));
                }
            }
            Message::GetPeers => {
                let peers = self.shared.book.lock().expect("book").sample();
                self.send(&Message::Peers(peers)).await?;
            }
            Message::Peers(peers) => {
                if !std::mem::take(&mut self.asked_peers) || peers.len() > MAX_SHARED {
                    return Err(misbehaved("unrequested address list"));
                }
                for p in peers {
                    self.shared.learn(p, self.source);
                }
            }
            Message::Ping => self.send(&Message::Pong).await?,
            Message::Pong | Message::Noise => {}
            Message::GetAdverts => {
                let at = registry::now();
                let adverts = self.shared.registry.lock().expect("registry").sample(at);
                let list = adverts.iter().map(encode).collect();
                self.send(&Message::Adverts(list)).await?;
            }
            Message::Adverts(list) => {
                if !std::mem::take(&mut self.asked_adverts) || list.len() > registry::MAX_SHARED {
                    return Err(misbehaved("unrequested advertisements"));
                }
                for bytes in &list {
                    self.shared.receive_advert(bytes, self.number)?;
                }
            }
            Message::Advert(bytes) => self.shared.receive_advert(&bytes, self.number)?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(k: u64) -> PeerAddr {
        PeerAddr {
            host: "127.0.0.1".into(),
            port: 1,
            id: frith_core::hash("book test", &[&k.to_le_bytes()]),
        }
    }

    /// Eclipse by many real nodes: an attacker whose nodes all answer, and who brings far
    /// more of them than the book holds, after the node already knows 100 honest peers.
    #[test]
    fn reachable_attacker_nodes_cannot_displace_settled_peers() {
        let mut book = Book::default();
        for k in 0..100 {
            book.confirm(addr(k), Hash::ZERO, 1_000 + k);
        }
        for k in 0..20_000 {
            book.confirm(addr(1_000_000 + k), Hash([1; 48]), 10_000 + k);
        }
        assert_eq!(book.peers.len(), MAX_BOOK);
        assert!((0..100).all(|k| book.peers.contains_key(&addr(k).id)));
        let honest: HashSet<Hash> = (0..100).map(|k| addr(k).id).collect();
        assert!(book.settled().is_subset(&honest));
        for _ in 0..1_000 {
            let pick = book.choose(&HashSet::new(), true).unwrap();
            assert!(honest.contains(&pick.id));
        }
        // Honest peers that stop answering give up their place, one by one.
        for k in 0..100 {
            for _ in 0..UNSETTLED_AFTER {
                book.result(&addr(k), false, 50_000);
            }
        }
        assert!(book.settled().is_disjoint(&honest));
    }

    /// Someone who passes traffic on to a real peer can answer as that peer elsewhere.
    #[test]
    fn a_peer_moves_only_after_its_old_address_stops_answering() {
        let mut book = Book::default();
        let old = addr(1);
        let new = PeerAddr {
            port: 2,
            ..old.clone()
        };
        book.add(old.clone(), Hash::ZERO);
        book.confirm(new.clone(), announced(), 5);
        assert_eq!(book.peers[&old.id].addr, old, "a seed not yet reached");
        book.confirm(old.clone(), Hash::ZERO, 10);
        for _ in 0..UNSETTLED_AFTER {
            book.result(&new, false, 20);
            book.confirm(new.clone(), announced(), 20);
            assert!(book.settled().contains(&old.id));
        }
        for _ in 0..UNSETTLED_AFTER {
            assert_eq!(book.peers[&old.id].addr, old);
            book.result(&old, false, 30);
            book.confirm(new.clone(), announced(), 30);
        }
        let k = &book.peers[&old.id];
        assert_eq!((&k.addr, k.since, k.failures), (&new, 30, 0));
        assert!(book.settled().is_empty(), "a claimed address never settles");
        // An address only heard of gives way at once.
        book.add(addr(2), Hash([1; 48]));
        let moved = PeerAddr { port: 2, ..addr(2) };
        book.confirm(moved.clone(), announced(), 40);
        assert_eq!(book.peers[&moved.id].addr, moved);
    }

    #[test]
    fn earlier_book_files_still_load() {
        #[derive(Serialize)]
        struct Earlier {
            addr: PeerAddr,
            source: Hash,
            reached: bool,
            failures: u32,
        }
        let before = unix_time();
        let dir = std::env::temp_dir().join(format!("frith-book-{}", random(u64::MAX)));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("peers.bin");
        let old: Vec<Earlier> = (0..3)
            .map(|k| Earlier {
                addr: addr(k),
                source: Hash::ZERO,
                reached: k != 1,
                failures: 0,
            })
            .collect();
        std::fs::write(&file, encode(&old)).unwrap();
        let book = Book::load(Some(file));
        assert_eq!(book.peers.len(), 3);
        let reached = book.peers.values().filter(|k| k.reached());
        assert_eq!(reached.clone().count(), 2);
        assert!(
            reached.clone().all(|k| k.since >= before),
            "not as if in 1970"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A peer may ask what is new while a block is being added. The block must reach it as
    /// a compact block first: one it only sees listed is fetched whole.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_block_is_announced_before_it_is_listed() {
        let owner = Hash([1; 48]);
        let params = frith_core::params::Params::test([owner; 3]);
        let chain = params.chain_id();
        let l = Handle::start(move || frith_core::chain::Chain::memory(params)).unwrap();
        // Long intervals: this node says nothing by itself meanwhile.
        let config = Config {
            book: None,
            registry: None,
            meetings: false,
            puzzle_bits: 0,
            probe: Duration::ZERO,
            cover: Duration::ZERO,
            ..Config::tor(PathBuf::new(), vec![])
        };
        let me = Identity::from_seed(&Hash([2; 48]));
        let t = Transport::Loopback;
        let listener = t.listen("test").await.unwrap();
        let node = Node::start(l.clone(), t.clone(), me, Some(listener), config);
        let node = node.await.unwrap();
        let at = node.address().unwrap();
        let s = t.dial(&at.host, at.port).await.unwrap();
        let (mut rx, mut tx) = channel::connect(s, &chain, &at.id, None).await.unwrap();
        // The link is up once it answers.
        tx.send(&encode(&Message::GetBlocks(vec![]))).await.unwrap();
        while !matches!(
            decode(&rx.receive().await.unwrap()),
            Some(Message::Headers(_))
        ) {}

        let (adding, started) = tokio::sync::oneshot::channel();
        let added = l.call(move |l| {
            adding.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(500));
            let (mut b, seed) = l.template(0, &|r| vec![(owner, r)]).unwrap();
            let mut h = frith_core::pow::Hasher::new(frith_core::params::Pow::Test, false);
            while h.hash(0, &seed, &encode(&b.header)).unwrap() > b.header.target {
                b.header.nonce += 1;
            }
            l.submit_block(&b).unwrap();
            b.header.id()
        });
        let ask = async {
            started.await.unwrap();
            tx.send(&encode(&Message::GetBlocks(vec![]))).await.unwrap();
        };
        let (id, ()) = tokio::join!(added, ask);
        let id = id.unwrap();
        let mut announced = false;
        loop {
            match decode(&rx.receive().await.unwrap()) {
                Some(Message::Compact(b)) => {
                    announced = decode::<Compact>(&b).unwrap().header.id() == id;
                }
                Some(Message::Headers(h)) => {
                    assert_eq!(h.last().map(Header::id), Some(id));
                    break;
                }
                _ => {}
            }
        }
        assert!(announced, "listed before it was announced");
    }
}
