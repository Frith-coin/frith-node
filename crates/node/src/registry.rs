//! Public pool registry: signed advertisements passed between peers and cached on disk.
//! Nothing is written to the chain, and private pools never advertise.
//!
//! A pool signs its listing with the identity its onion address already pins, so an
//! advertisement cannot point workers at someone else's pool. Each one also carries a
//! small proof of work, which makes flooding the registry cost processor time. Sequence
//! numbers stop an old advertisement, such as one with a lower fee, being replayed.
use crate::{
    channel::{self, Identity},
    mining::Terms,
    transport::PeerAddr,
};
use frith_core::{Hash, decode, encode, hash, params::LANES};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

/// Longest an advertisement stays active; pools republish well before this.
pub const ADVERT_LIFE: u64 = 24 * 3600;
pub const REPUBLISH: u64 = 6 * 3600;
/// After expiry a listing is stale, then offline, then removed.
pub const OFFLINE_AFTER: u64 = 24 * 3600;
pub const REMOVE_AFTER: u64 = 7 * 24 * 3600;
pub const MAX_ADVERTS: usize = 256;
/// Advertisements sent in one reply.
pub const MAX_SHARED: usize = 64;
/// Leading zero bits of the advertisement stamp: about four seconds on one core.
pub const STAMP_BITS: u32 = 22;
/// Places in a full registry that belong to the pools listed longest without a break. The
/// rest go to the strongest stamps.
pub const TENURED: usize = MAX_ADVERTS / 2;
/// Strongest stamp a pool makes to get a place: about four minutes on one core.
pub const MAX_STAMP_BITS: u32 = 28;
/// Shortest notice the pool program gives before its terms change.
pub const NOTICE: u64 = 24 * 3600;
/// Longest a signed fee policy lasts before the pool must sign it again.
pub const POLICY_LIFE: u64 = 7 * 24 * 3600;
const SKEW: u64 = 600;
const MAX_TEXT: usize = 32;
const ADVERT: &[u8] = b"frith-pool-advert";
const POLICY: &[u8] = b"frith-pool-policy";

pub fn now() -> u64 {
    let t = SystemTime::now().duration_since(UNIX_EPOCH);
    t.map_or(0, |d| d.as_secs())
}

/// Terms a pool has announced but not yet applied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub terms: Terms,
    pub from: u64,
}
/// What a pool charges and from when. A fee change is a new version that applies only
/// to connections made after it; work already done is never repriced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub chain: Hash,
    pub pool: Hash,
    pub terms: Terms,
    pub version: u32,
    /// When this version took effect.
    pub from: u64,
    /// When this signature stops being valid, never later than `next` begins.
    pub until: u64,
    /// The next version's terms, if the pool has announced any.
    pub next: Option<Change>,
}
impl Policy {
    /// Everything that does not depend on the clock or the signature.
    fn well_formed(&self) -> bool {
        let next_ok = |c: &Change| {
            c.terms.valid() && c.terms != self.terms && c.from > self.from && self.until <= c.from
        };
        self.terms.valid() && self.until > self.from && self.next.as_ref().is_none_or(next_ok)
    }
    /// The policy as it stands at `at`: an announced change that has come due is in force,
    /// and the signature has days left unless another change comes first.
    pub fn current(mut self, at: u64) -> Self {
        if let Some(c) = self.next.take_if(|c| at >= c.from) {
            self.terms = c.terms;
            self.version += 1;
            self.from = c.from;
            self.until = at + POLICY_LIFE;
        }
        if self.until < at + 24 * 3600 {
            self.until = at + POLICY_LIFE;
        }
        if let Some(c) = &self.next {
            self.until = self.until.min(c.from);
        }
        self
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedPolicy {
    pub policy: Policy,
    pub proof: Vec<u8>,
}
impl SignedPolicy {
    pub fn new(policy: Policy, id: &Identity) -> Self {
        let proof = id.sign(&encode(&policy), POLICY);
        Self { policy, proof }
    }
    /// The policy, if `pool` signed it for this network and it is in force at `at`.
    pub fn check(&self, chain: &Hash, pool: &Hash, at: u64) -> Result<&Policy, &'static str> {
        let p = &self.policy;
        if channel::verify(&self.proof, &encode(p), POLICY) != Some(*pool) || p.pool != *pool {
            return Err("fee policy is not signed by this pool");
        }
        if p.chain != *chain {
            return Err("fee policy is for another network");
        }
        if !p.well_formed() {
            return Err("fee policy is malformed");
        }
        if p.until > at + 2 * POLICY_LIFE {
            return Err("fee policy is signed for too long");
        }
        if at + SKEW < p.from || at >= p.until + SKEW {
            return Err("fee policy is not in force");
        }
        Ok(p)
    }
}

/// A public pool's listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub chain: Hash,
    pub pool: PeerAddr,
    /// Every server that answers for the pool's identity, `pool` among them or not.
    pub servers: Vec<PeerAddr>,
    pub name: String,
    pub lanes: Vec<u8>,
    pub policy: Policy,
    pub software: String,
    pub height: u64,
    /// Workers connected when signed, as reported by the pool itself.
    pub workers: u32,
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Advert {
    pub listing: Listing,
    pub stamp: u64,
    pub proof: Vec<u8>,
}
/// Why an advertisement was refused. Only `Invalid` is the sender's fault.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Invalid(&'static str),
    /// Expired, older than one already held, or no room: ignored, not misbehaviour.
    Ignored,
}
fn printable(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TEXT && s.bytes().all(|b| (b' '..=b'~').contains(&b))
}
/// Leading zero bits of a stamp: its strength, each bit twice the work of the last.
fn stamp_bits(listing: &[u8], stamp: u64) -> u32 {
    let h = hash("frith/advert-stamp", &[listing, &stamp.to_le_bytes()]);
    let zeros = h.iter().take_while(|b| **b == 0).count();
    zeros as u32 * 8 + h.get(zeros).map_or(0, |b| b.leading_zeros())
}
fn strength(a: &Advert) -> u32 {
    stamp_bits(&encode(&a.listing), a.stamp)
}
impl Advert {
    /// Signs a listing after finding a stamp; takes seconds at [`STAMP_BITS`].
    pub fn create(listing: Listing, id: &Identity, bits: u32) -> Self {
        let bytes = encode(&listing);
        let stamp = (0..).find(|s| stamp_bits(&bytes, *s) >= bits);
        let stamp = stamp.expect("a stamp");
        let proof = id.sign(&[bytes.as_slice(), &stamp.to_le_bytes()].concat(), ADVERT);
        Self {
            listing,
            stamp,
            proof,
        }
    }
    /// Checks everything that does not depend on the clock.
    fn verify(&self, chain: &Hash, bits: u32) -> Result<(), &'static str> {
        let l = &self.listing;
        if l.chain != *chain || l.policy.chain != *chain {
            return Err("advertisement is for another network");
        }
        let lanes_ok = !l.lanes.is_empty()
            && l.lanes.windows(2).all(|w| w[0] < w[1])
            && l.lanes.iter().all(|x| usize::from(*x) < LANES);
        if !printable(&l.name) || !printable(&l.software) || !lanes_ok || l.sequence == 0 {
            return Err("advertisement fields are malformed");
        }
        if !crate::mining::servers_ok(&l.pool.id, &l.servers) {
            return Err("advertisement servers are malformed");
        }
        if l.policy.pool != l.pool.id || !l.policy.well_formed() {
            return Err("advertisement fee policy is malformed");
        }
        if l.expires <= l.issued || l.expires - l.issued > ADVERT_LIFE {
            return Err("advertisement lifetime is malformed");
        }
        if l.policy.from.saturating_sub(SKEW) > l.issued || l.policy.until < l.expires {
            return Err("fee policy does not cover the advertisement");
        }
        let bytes = encode(l);
        if stamp_bits(&bytes, self.stamp) < bits {
            return Err("advertisement stamp is too weak");
        }
        let signed = [bytes.as_slice(), &self.stamp.to_le_bytes()].concat();
        if channel::verify(&self.proof, &signed, ADVERT) != Some(l.pool.id) {
            return Err("advertisement is not signed by the pool");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Active,
    Stale,
    Offline,
}
impl Status {
    pub fn of(l: &Listing, at: u64) -> Self {
        if at < l.expires {
            Self::Active
        } else if at < l.expires + OFFLINE_AFTER {
            Self::Stale
        } else {
            Self::Offline
        }
    }
}
impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Self::Active => "ACTIVE",
            Self::Stale => "STALE",
            Self::Offline => "OFFLINE",
        })
    }
}

pub struct Registry {
    chain: Hash,
    bits: u32,
    adverts: HashMap<Hash, Advert>,
    /// When each listed pool was first seen here, without a break since.
    first: HashMap<Hash, u64>,
    file: Option<PathBuf>,
}
impl Registry {
    /// Loads the cache, keeping only advertisements that still verify.
    pub fn load(chain: Hash, bits: u32, file: Option<PathBuf>) -> Self {
        let read = file.as_ref().and_then(|f| std::fs::read(f).ok());
        let list: Vec<(Advert, u64)> = read.and_then(|b| decode(&b)).unwrap_or_default();
        let mut r = Self {
            chain,
            bits,
            adverts: HashMap::new(),
            first: HashMap::new(),
            file,
        };
        let at = now();
        for (a, first) in list.into_iter().take(MAX_ADVERTS) {
            if a.verify(&chain, bits).is_ok() && at < a.listing.expires + REMOVE_AFTER {
                r.first.insert(a.listing.pool.id, first);
                r.adverts.insert(a.listing.pool.id, a);
            }
        }
        r
    }
    fn save(&self) {
        let Some(file) = &self.file else { return };
        let first = |id| self.first.get(id).copied().unwrap_or(u64::MAX);
        let list: Vec<(&Advert, u64)> = self.adverts.iter().map(|(k, a)| (a, first(k))).collect();
        let temporary = file.with_extension("tmp");
        if std::fs::write(&temporary, encode(&list)).is_ok() {
            let _ = std::fs::rename(&temporary, file);
        }
    }
    /// Adds or replaces a pool's advertisement. `Ok` means it is new and worth passing on.
    pub fn insert(&mut self, a: Advert, at: u64) -> Result<(), Refused> {
        a.verify(&self.chain, self.bits).map_err(Refused::Invalid)?;
        let l = &a.listing;
        if l.issued > at + SKEW {
            return Err(Refused::Invalid("advertisement is from the future"));
        }
        if at >= l.expires {
            return Err(Refused::Ignored);
        }
        match self.adverts.get(&l.pool.id) {
            Some(old) if old.listing.sequence >= l.sequence => return Err(Refused::Ignored),
            Some(_) => {}
            None if self.adverts.len() >= MAX_ADVERTS => {
                // Room is made first from listings that stopped renewing, then from the
                // weakest stamp outside the tenured places. A flood of new identities
                // cannot push out long-standing pools, nor hold the other places without
                // outworking every pool that wants one.
                let lapsed = self
                    .adverts
                    .values()
                    .filter(|o| Status::of(&o.listing, at) != Status::Active)
                    .min_by_key(|o| o.listing.expires)
                    .map(|o| o.listing.pool.id);
                let weakest = || {
                    let (id, bits) = self.weakest()?;
                    (strength(&a) > bits).then_some(id)
                };
                let leaves = lapsed.or_else(weakest).ok_or(Refused::Ignored)?;
                self.adverts.remove(&leaves);
                self.first.remove(&leaves);
            }
            None => {}
        }
        let lapsed = |o: &Advert| Status::of(&o.listing, at) != Status::Active;
        if self.adverts.get(&l.pool.id).is_none_or(lapsed) {
            self.first.insert(l.pool.id, at);
        }
        self.adverts.insert(l.pool.id, a);
        self.save();
        Ok(())
    }
    /// Pools outside the [`TENURED`] places.
    fn open(&self) -> impl Iterator<Item = &Hash> {
        let mut all: Vec<&Hash> = self.adverts.keys().collect();
        all.sort_by_key(|id| (self.first.get(*id), **id));
        all.into_iter().skip(TENURED)
    }
    /// The listing with the weakest stamp outside the [`TENURED`] places.
    fn weakest(&self) -> Option<(Hash, u32)> {
        self.open()
            .map(|id| (*id, strength(&self.adverts[id])))
            .min_by_key(|(id, bits)| (*bits, *id))
    }
    /// Stamp strength that gets or keeps pool `id` a place here now: the ordinary one while
    /// there is room or the pool's place is tenured, up to [`MAX_STAMP_BITS`] otherwise.
    pub fn bits_for(&self, id: &Hash) -> u32 {
        let tenured = || self.adverts.contains_key(id) && !self.open().any(|o| o == id);
        if self.adverts.len() < MAX_ADVERTS || tenured() {
            return self.bits;
        }
        let others = self.open().filter(|o| *o != id);
        let weakest = others.map(|o| strength(&self.adverts[o])).min();
        let bits = weakest.map_or(self.bits, |bits| bits + 1);
        bits.clamp(self.bits, MAX_STAMP_BITS.max(self.bits))
    }
    pub fn prune(&mut self, at: u64) {
        let before = self.adverts.len();
        self.adverts
            .retain(|_, a| at < a.listing.expires + REMOVE_AFTER);
        self.first.retain(|id, _| self.adverts.contains_key(id));
        if self.adverts.len() != before {
            self.save();
        }
    }
    /// Active advertisements to pass on, at most [`MAX_SHARED`], chosen at random.
    pub fn sample(&self, at: u64) -> Vec<Advert> {
        let mut v: Vec<&Advert> = self
            .adverts
            .values()
            .filter(|a| at < a.listing.expires)
            .collect();
        while v.len() > MAX_SHARED {
            let mut b = [0; 8];
            getrandom::fill(&mut b).expect("operating system randomness");
            v.swap_remove((u64::from_le_bytes(b) % v.len() as u64) as usize);
        }
        v.into_iter().cloned().collect()
    }
    /// Every listing with its status, active ones first, then by fee.
    pub fn list(&self, at: u64) -> Vec<(Status, Listing)> {
        let mut v: Vec<(Status, Listing)> = self
            .adverts
            .values()
            .map(|a| (Status::of(&a.listing, at), a.listing.clone()))
            .collect();
        v.sort_by_key(|(s, l)| (*s, l.policy.terms.fee_ppm, l.name.clone()));
        v
    }
    pub fn len(&self) -> usize {
        self.adverts.len()
    }
    pub fn is_empty(&self) -> bool {
        self.adverts.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BITS: u32 = 6;
    fn pool(seed: u8) -> Identity {
        Identity::from_seed(&Hash([seed; frith_core::HASH_LEN]))
    }
    fn chain() -> Hash {
        Hash([7; frith_core::HASH_LEN])
    }
    fn listing(id: &Identity, sequence: u64, at: u64, fee_ppm: u32) -> Listing {
        Listing {
            chain: chain(),
            pool: PeerAddr {
                host: "example.onion".into(),
                port: 1,
                id: id.id(),
            },
            servers: vec![],
            name: "test pool".into(),
            lanes: vec![0, 1, 2],
            policy: Policy {
                chain: chain(),
                pool: id.id(),
                terms: Terms {
                    operator: Hash::ZERO,
                    fee_ppm,
                    window: 2_000,
                    ease: 6,
                    scheme: crate::mining::Scheme::PpsPlus,
                },
                version: 1,
                from: at,
                until: at + POLICY_LIFE,
                next: None,
            },
            software: "frith-node test".into(),
            height: 10,
            workers: 0,
            sequence,
            issued: at,
            expires: at + ADVERT_LIFE,
        }
    }
    fn advert(id: &Identity, sequence: u64, at: u64) -> Advert {
        Advert::create(listing(id, sequence, at, 10_000), id, BITS)
    }

    #[test]
    fn signed_adverts_are_kept_and_replays_ignored() {
        let (id, at) = (pool(1), now());
        let mut r = Registry::load(chain(), BITS, None);
        assert_eq!(r.insert(advert(&id, 2, at), at), Ok(()));
        // An older or repeated advertisement, such as one with a lower fee, is not taken.
        let old = Advert::create(listing(&id, 1, at, 0), &id, BITS);
        assert_eq!(r.insert(old, at), Err(Refused::Ignored));
        assert_eq!(r.insert(advert(&id, 2, at), at), Err(Refused::Ignored));
        assert_eq!(r.insert(advert(&id, 3, at), at), Ok(()));
        assert_eq!(r.list(at)[0].1.sequence, 3);
    }

    #[test]
    fn an_advert_from_the_end_of_time_is_invalid() {
        let mut a = advert(&pool(1), 1, now());
        a.listing.issued = u64::MAX - 1;
        a.listing.expires = u64::MAX;
        a.listing.policy.until = u64::MAX;
        let mut r = Registry::load(chain(), BITS, None);
        assert!(matches!(r.insert(a, now()), Err(Refused::Invalid(_))));
    }

    #[test]
    fn tampered_or_foreign_adverts_are_invalid() {
        let (id, at) = (pool(1), now());
        let mut r = Registry::load(chain(), BITS, None);
        let good = advert(&id, 1, at);
        let invalid =
            |a: Advert, r: &mut Registry| matches!(r.insert(a, at), Err(Refused::Invalid(_)));
        let mut a = good.clone();
        a.listing.policy.terms.fee_ppm = 0;
        assert!(invalid(a, &mut r), "changed fee");
        let mut a = good.clone();
        a.listing.pool.host = "attacker.onion".into();
        assert!(invalid(a, &mut r), "changed address");
        let mut a = good.clone();
        a.listing.servers.push(a.listing.pool.clone());
        assert!(invalid(a, &mut r), "added server");
        // Servers must answer for the pool's own identity.
        let mut l = listing(&id, 1, at, 10_000);
        let mut foreign = l.pool.clone();
        foreign.id = pool(2).id();
        l.servers = vec![l.pool.clone(), foreign];
        assert!(
            invalid(Advert::create(l, &id, BITS), &mut r),
            "foreign server"
        );
        let mut l = listing(&id, 1, at, 10_000);
        l.servers = vec![l.pool.clone(); 2];
        assert!(
            invalid(Advert::create(l, &id, BITS), &mut r),
            "repeated server"
        );
        // Signed by another identity than the pool it names.
        let other = pool(2);
        let mut l = listing(&id, 1, at, 10_000);
        l.name = "imposter".into();
        assert!(invalid(Advert::create(l, &other, BITS), &mut r));
        let mut l = listing(&id, 1, at, 10_000);
        l.chain = Hash::ZERO;
        assert!(
            invalid(Advert::create(l, &id, BITS), &mut r),
            "other network"
        );
        let mut l = listing(&id, 1, at, 10_000);
        l.name = "bad\x1b[2Jname".into();
        assert!(
            invalid(Advert::create(l, &id, BITS), &mut r),
            "control characters"
        );
        let mut l = listing(&id, 1, at, 10_000);
        l.expires = at + ADVERT_LIFE + 1;
        assert!(invalid(Advert::create(l, &id, BITS), &mut r), "too long");
        let mut l = listing(&id, 1, at, 10_000);
        l.lanes = vec![3];
        assert!(
            invalid(Advert::create(l, &id, BITS), &mut r),
            "unknown lane"
        );
        let mut l = listing(&id, 1, at + 2 * SKEW, 10_000);
        l.policy.from = at;
        assert!(invalid(Advert::create(l, &id, BITS), &mut r), "future");
        let mut a = good.clone();
        a.stamp += 1;
        assert!(invalid(a, &mut r), "changed stamp");
        assert_eq!(
            good.verify(&chain(), 30),
            Err("advertisement stamp is too weak")
        );
        assert_eq!(r.insert(good, at), Ok(()));
    }

    #[test]
    fn listings_go_stale_offline_and_are_removed() {
        let (id, at) = (pool(1), now());
        let mut r = Registry::load(chain(), BITS, None);
        r.insert(advert(&id, 1, at), at).unwrap();
        let expires = at + ADVERT_LIFE;
        assert_eq!(r.list(at)[0].0, Status::Active);
        assert_eq!(r.list(expires)[0].0, Status::Stale);
        assert_eq!(r.list(expires + OFFLINE_AFTER)[0].0, Status::Offline);
        assert!(
            r.sample(expires).is_empty(),
            "only active listings are passed on"
        );
        r.prune(expires + REMOVE_AFTER - 1);
        assert_eq!(r.len(), 1);
        r.prune(expires + REMOVE_AFTER);
        assert!(r.is_empty());
        // An expired advertisement is not taken at all.
        assert_eq!(r.insert(advert(&id, 2, at), expires), Err(Refused::Ignored));
    }

    #[test]
    fn a_full_registry_keeps_renewing_pools() {
        let at = now();
        let mut r = Registry::load(chain(), BITS, None);
        let ids: Vec<Identity> = (0..=MAX_ADVERTS as u16)
            .map(|i| Identity::from_seed(&hash("pool", &[&i.to_le_bytes()])))
            .collect();
        for id in &ids[..MAX_ADVERTS] {
            r.insert(advert(id, 1, at), at).unwrap();
        }
        let newcomer = &ids[MAX_ADVERTS];
        let weak = (1..).map(|s| advert(newcomer, s, at));
        let weak = weak.into_iter().find(|a| strength(a) == BITS).unwrap();
        assert_eq!(r.insert(weak, at), Err(Refused::Ignored));
        // Renewals still fit.
        assert_eq!(r.insert(advert(&ids[0], 2, at), at), Ok(()));
        // Once a listing lapses, a newcomer can take its place.
        let later = at + ADVERT_LIFE - 10;
        for id in &ids[..MAX_ADVERTS - 1] {
            r.insert(advert(id, 3, later), later).unwrap();
        }
        let after = at + ADVERT_LIFE;
        assert_eq!(r.insert(advert(newcomer, 1, after), after), Ok(()));
        assert_eq!(r.len(), MAX_ADVERTS);
    }

    /// A flooder that filled every place keeps only those it outworks others for, and
    /// never gets one that belongs to a long-standing pool.
    #[test]
    fn a_flooded_registry_still_has_room_for_a_pool_that_works_for_it() {
        let at = now();
        let mut r = Registry::load(chain(), BITS, None);
        let id = |i: u32| Identity::from_seed(&hash("pool", &[&i.to_le_bytes()]));
        let old: Vec<Identity> = (0..100).map(id).collect();
        for p in &old {
            r.insert(advert(p, 1, at), at).unwrap();
        }
        for i in 1_000..1_000 + (MAX_ADVERTS - old.len()) as u32 {
            r.insert(advert(&id(i), 1, at), at + 60).unwrap();
        }
        let pool = id(5);
        assert_eq!(r.bits_for(&pool.id()), BITS, "a tenured place");
        for n in 0..40 {
            let newcomer = id(9_000 + n);
            let bits = r.bits_for(&newcomer.id());
            assert!(bits > BITS && bits <= MAX_STAMP_BITS);
            let a = Advert::create(listing(&newcomer, 1, at, 10_000), &newcomer, bits);
            assert_eq!(r.insert(a, at + 120), Ok(()));
            assert_eq!(r.len(), MAX_ADVERTS);
            // Its next renewal must be as strong, or the next newcomer takes its place.
            assert!(r.bits_for(&newcomer.id()) > BITS);
        }
        assert!(old.iter().all(|p| r.adverts.contains_key(&p.id())));
    }

    #[test]
    fn adverts_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("frith-registry-{}", now()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pools.bin");
        let (id, at) = (pool(1), now());
        let mut r = Registry::load(chain(), BITS, Some(file.clone()));
        r.insert(advert(&id, 1, at), at).unwrap();
        let again = Registry::load(chain(), BITS, Some(file.clone()));
        assert_eq!(again.len(), 1);
        // A damaged cache is dropped, not trusted.
        let mut bytes = std::fs::read(&file).unwrap();
        let n = bytes.len();
        bytes[n - 10] ^= 1;
        std::fs::write(&file, bytes).unwrap();
        assert!(Registry::load(chain(), BITS, Some(file)).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fee_policies_are_checked() {
        let (id, at) = (pool(1), now());
        let p = listing(&id, 1, at, 10_000).policy;
        let signed = SignedPolicy::new(p.clone(), &id);
        assert!(signed.check(&chain(), &id.id(), at).is_ok());
        // Terms that have stood for years are still good; a signature lasting years is not.
        let mut old = p.clone();
        old.from = at - 3 * 365 * 24 * 3600;
        assert!(
            SignedPolicy::new(old.clone(), &id)
                .check(&chain(), &id.id(), at)
                .is_ok()
        );
        old.until = at + 30 * 24 * 3600;
        assert!(
            SignedPolicy::new(old, &id)
                .check(&chain(), &id.id(), at)
                .is_err()
        );
        assert!(
            signed.check(&chain(), &pool(2).id(), at).is_err(),
            "other pool"
        );
        assert!(
            signed.check(&Hash::ZERO, &id.id(), at).is_err(),
            "other network"
        );
        assert!(
            signed.check(&chain(), &id.id(), p.until + SKEW).is_err(),
            "expired"
        );
        let mut forged = signed.clone();
        forged.policy.terms.fee_ppm = 0;
        assert!(
            forged.check(&chain(), &id.id(), at).is_err(),
            "unsigned change"
        );
        let impostor = SignedPolicy::new(p, &pool(2));
        assert!(
            impostor.check(&chain(), &id.id(), at).is_err(),
            "signed by another"
        );
    }

    #[test]
    fn announced_changes_take_effect_on_time() {
        let (id, at) = (pool(1), now());
        let mut p = listing(&id, 1, at, 10_000).policy;
        let raised = Terms {
            fee_ppm: 20_000,
            ..p.terms.clone()
        };
        let from = at + NOTICE;
        p.next = Some(Change {
            terms: raised.clone(),
            from,
        });
        // The old terms may not be signed for past the change.
        let check = |p: &Policy, at| {
            SignedPolicy::new(p.clone(), &id)
                .check(&chain(), &id.id(), at)
                .is_ok()
        };
        assert!(!check(&p, at));
        let before = p.current(at);
        assert!(check(&before, at));
        assert_eq!((before.version, before.until), (1, from));
        assert_eq!(before.clone().current(from - 1), before);
        let after = before.clone().current(from);
        assert!(check(&after, from));
        assert_eq!((after.version, after.from), (2, from));
        assert_eq!((after.terms, after.next), (raised, None));
        // A change to the same terms, or one already past, is malformed.
        let mut bad = before.clone();
        bad.next.as_mut().unwrap().terms = before.terms.clone();
        assert!(!check(&bad, at));
        let mut bad = before;
        bad.next.as_mut().unwrap().from = at;
        assert!(!check(&bad, at));
    }
}
