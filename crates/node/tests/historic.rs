//! Tor onion services, 2022-23: floods of connection requests kept real users out of
//! onion services for months. Tor's own defense against the flood itself is its
//! onion-service proof of work; this replays what reaches the node: an attacker taking
//! every inbound slot, with links that finish the handshake and then say nothing, and
//! with links that never finish it.
use frith_core::{
    Hash,
    chain::Chain,
    params::{Params, Pow},
    wallet::Secrets,
};
use frith_node::{
    channel::{self, Identity},
    ledger::Handle,
    mining::{Memory, Miner},
    p2p::{Config, Node},
    transport::{PeerAddr, Transport},
};
use std::time::{Duration, Instant};

mod wire;

fn params() -> Params {
    let owner = || Secrets::generate().address().unwrap().owner;
    Params {
        maturity: 2,
        ..Params::test([owner(), owner(), owner()])
    }
}
fn ledger(p: &Params) -> Handle {
    let p = p.clone();
    Handle::start(move || Chain::memory(p)).unwrap()
}
fn config(bootstrap: Vec<PeerAddr>) -> Config {
    Config {
        outbound: 8,
        routes: 1,
        interval: Duration::from_millis(30),
        handshake: Duration::from_secs(5),
        embargo: Duration::from_millis(400),
        book: None,
        bootstrap,
        meetings: false,
        min_work: num_bigint::BigUint::ZERO,
        fresh: Duration::from_secs(1800),
        search: Duration::from_millis(500),
        registry: None,
        stamp_bits: 4,
        puzzle_bits: 12,
        probe: Duration::ZERO,
        cover: Duration::ZERO,
        light: false,
    }
}
async fn node(l: &Handle, bootstrap: Vec<PeerAddr>) -> Node {
    node_with(l, config(bootstrap)).await
}
async fn node_with(l: &Handle, cfg: Config) -> Node {
    let t = Transport::Loopback;
    let listener = t.listen("peer").await.unwrap();
    let me = Identity::from_seed(&Secrets::generate().view);
    Node::start(l.clone(), t, me, Some(listener), cfg)
        .await
        .unwrap()
}
async fn height(l: &Handle) -> u64 {
    l.call(|l| l.chain.height()).await.unwrap()
}
async fn mine(l: &Handle, blocks: u64) {
    let goal = height(l).await + blocks;
    let owner = Secrets::generate().address().unwrap().owner;
    let m = Miner::start(l, Pow::Test, owner, &[0, 1], Memory::default());
    while height(l).await < goal {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::task::spawn_blocking(move || drop(m)).await.unwrap();
}
/// Waits up to `limit`; returns whether `f` came true.
async fn within(limit: Duration, mut f: impl AsyncFnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn tor_2022_inbound_flood_does_not_lock_out_newcomers() {
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    let a = node(&la, vec![]).await;
    let at = a.address().unwrap();
    // B is an established peer that brings A new blocks.
    let b = node(&lb, vec![at.clone()]).await;
    mine(&lb, 5).await;
    assert!(within(Duration::from_secs(20), async || height(&la).await >= 5).await);

    // The flood: links that complete the handshake and go silent, then half-open ones.
    let chain = p.chain_id();
    let mut held = vec![];
    for _ in 0..80 {
        let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
        if let Ok(Ok(link)) = tokio::time::timeout(
            Duration::from_secs(5),
            channel::connect(s, &chain, &at.id, None),
        )
        .await
        {
            held.push(link);
        }
    }
    let mut idle = vec![];
    for _ in 0..80 {
        idle.push(Transport::Loopback.dial(&at.host, at.port).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    println!("attacker holds {} completed links", held.len());

    // A newcomer that knows only A still joins and catches up.
    let lc = ledger(&p);
    let _c = node(&lc, vec![at.clone()]).await;
    let target = height(&la).await;
    let joined = within(Duration::from_secs(30), async || {
        height(&lc).await >= target
    })
    .await;
    // B, which was useful, kept its link: its next blocks still reach A.
    mine(&lb, 3).await;
    let kept = within(Duration::from_secs(20), async || {
        height(&la).await >= target + 3
    })
    .await;
    println!("newcomer joined: {joined}; useful peer kept: {kept}");
    assert!(joined, "the flood locked the newcomer out");
    assert!(kept, "the flood pushed out a useful peer");
    drop((held, idle, b));
}

/// The harder form: the attacker never stops opening new links, and pays every ticket.
/// Paid handshakes are not evicted while established peers can be, and the work asked
/// rises with evictions, so the newcomer still joins and useful peers stay.
#[tokio::test(flavor = "multi_thread")]
async fn tor_2022_churning_flood() {
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    let a = node(&la, vec![]).await;
    let at = a.address().unwrap();
    let b = node(&lb, vec![at.clone()]).await;
    mine(&lb, 5).await;
    assert!(within(Duration::from_secs(20), async || height(&la).await >= 5).await);
    mine(&la, 400).await;
    let target = height(&la).await;

    let chain = p.chain_id();
    let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attackers: Vec<_> = (0..8)
        .map(|_| {
            let (at, opened) = (at.clone(), opened.clone());
            tokio::spawn(async move {
                let mut held = std::collections::VecDeque::new();
                loop {
                    let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
                    if let Ok(link) = channel::connect(s, &chain, &at.id, None).await {
                        held.push_back(link);
                        opened.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    if held.len() > 100 {
                        held.pop_front();
                    }
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let lc = ledger(&p);
    let _c = node(&lc, vec![at.clone()]).await;
    let start = Instant::now();
    let joined = within(Duration::from_secs(120), async || {
        height(&lc).await >= target
    })
    .await;
    let rate = opened.load(std::sync::atomic::Ordering::Relaxed) as f64
        / (start.elapsed().as_secs_f64() + 2.0);
    attackers.iter().for_each(|t| t.abort());
    assert!(joined, "the churning flood locked the newcomer out");
    println!(
        "churn at {rate:.0} links/s: newcomer reached {} of {target} blocks in {:.0} s (joined: {joined})",
        height(&lc).await,
        start.elapsed().as_secs_f64()
    );
    // The useful peer is never pushed out: it catches up and its new blocks still arrive.
    let peers = a.peers();
    assert!(
        within(Duration::from_secs(60), async || height(&lb).await
            >= target)
        .await
    );
    mine(&lb, 2).await;
    let kept = within(Duration::from_secs(20), async || {
        height(&la).await >= target + 2
    })
    .await;
    assert!(
        kept,
        "the flood pushed out a useful peer ({peers} peers during the flood)"
    );
    drop(b);
}

/// Connections that never answer the challenge, opened without pause, cost the attacker
/// nothing. They are held in the lobby, apart from peer slots, and a newcomer still joins.
#[tokio::test(flavor = "multi_thread")]
async fn unanswered_connections_cannot_crowd_out_newcomers() {
    let p = params();
    let la = ledger(&p);
    let a = node(&la, vec![]).await;
    let at = a.address().unwrap();
    mine(&la, 30).await;
    let target = height(&la).await;
    let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attackers: Vec<_> = (0..4)
        .map(|_| {
            let (at, opened) = (at.clone(), opened.clone());
            tokio::spawn(async move {
                let mut held = std::collections::VecDeque::new();
                loop {
                    if let Ok(s) = Transport::Loopback.dial(&at.host, at.port).await {
                        held.push_back(s);
                        opened.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    if held.len() > 500 {
                        held.pop_front();
                    }
                    tokio::task::yield_now().await;
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let lc = ledger(&p);
    let _c = node(&lc, vec![at.clone()]).await;
    let start = Instant::now();
    let joined = within(Duration::from_secs(60), async || {
        height(&lc).await >= target
    })
    .await;
    let rate = opened.load(std::sync::atomic::Ordering::Relaxed) as f64
        / (start.elapsed().as_secs_f64() + 1.0);
    attackers.iter().for_each(|t| t.abort());
    println!("{rate:.0} unanswered connections a second; newcomer joined: {joined}");
    assert!(joined);
}

/// A ticket admits one connection, for this round of challenges only, and only with the
/// work asked.
#[tokio::test(flavor = "multi_thread")]
async fn tickets_are_paid_once() {
    let p = params();
    let la = ledger(&p);
    let a = node(&la, vec![]).await;
    let at = a.address().unwrap();
    let chain = p.chain_id();
    // Fill most slots, so the node starts asking for work.
    let mut held = vec![];
    for _ in 0..56 {
        let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
        held.push(channel::connect(s, &chain, &at.id, None).await.unwrap());
    }
    let mut learned = None;
    let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
    held.push(
        channel::connect_with(s, &chain, &at.id, None, None, &mut learned)
            .await
            .unwrap(),
    );
    let c = learned.unwrap();
    assert!(c.bits >= 8, "asks for work once slots run low: {}", c.bits);
    let attempt = async |ticket| {
        let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
        let mut learned = None;
        let link = channel::connect_with(s, &chain, &at.id, None, Some(ticket), &mut learned);
        tokio::time::timeout(Duration::from_secs(10), link)
            .await
            .is_ok_and(|r| r.is_ok())
    };
    let paid = channel::Ticket::solve(&chain, &at.id, &c);
    assert!(attempt(paid).await, "a paid ticket admits");
    assert!(!attempt(paid).await, "the same ticket again");
    let mut cheap = channel::Ticket::solve(&chain, &at.id, &channel::Challenge { bits: 0, ..c });
    while cheap.zeros(&chain, &at.id) >= u32::from(c.bits) {
        cheap.stamp += 1;
    }
    assert!(!attempt(cheap).await, "too little work");
    let stale = channel::Challenge { seed: [9; 32], ..c };
    assert!(
        !attempt(channel::Ticket::solve(&chain, &at.id, &stale)).await,
        "unknown round"
    );
    let other = channel::Ticket::solve(&chain, &Hash([5; 48]), &c);
    assert!(!attempt(other).await, "solved for another node");
    drop(held);
}

/// Bitcoin, 2015 (Heilman and others): an attacker fills a node's address tables with its
/// own addresses, so the node later dials only the attacker. Here inbound connections
/// announce made-up addresses, briefly or while staying connected. An announced address
/// is kept only after the link has lasted and the node has reached it itself, so none of
/// them enter the book and the honest peer still does.
#[tokio::test(flavor = "multi_thread")]
async fn bitcoin_2015_address_book_flood() {
    let p = params();
    let la = ledger(&p);
    let a = node(&la, vec![]).await;
    let at = a.address().unwrap();
    let chain = p.chain_id();
    for i in 0..1100u32 {
        let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
        let (_rx, mut tx) = channel::connect(s, &chain, &at.id, None).await.unwrap();
        let fake = PeerAddr {
            host: "127.0.0.1".into(),
            port: 1 + (i % 1000) as u16,
            id: frith_core::hash("fake peer", &[&i.to_le_bytes()]),
        };
        let hello = wire::Message::Hello {
            work: vec![],
            listen: Some(fake),
        };
        tx.send(&frith_core::encode(&hello)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let flooded = a.known_peers();
    // Then links that stay open, each claiming an address nobody answers at.
    let mut kept = vec![];
    for i in 0..60u32 {
        let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
        let (rx, mut tx) = channel::connect(s, &chain, &at.id, None).await.unwrap();
        let fake = PeerAddr {
            host: "127.0.0.1".into(),
            port: 2000 + i as u16,
            id: frith_core::hash("held fake peer", &[&i.to_le_bytes()]),
        };
        let hello = wire::Message::Hello {
            work: vec![],
            listen: Some(fake),
        };
        tx.send(&frith_core::encode(&hello)).await.unwrap();
        kept.push((rx, tx));
    }
    // An honest node now connects and announces itself.
    let lh = ledger(&p);
    let h = node(&lh, vec![at.clone()]).await;
    let id = h.address().unwrap().id;
    let learned = within(Duration::from_secs(20), async || a.knows(&id)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let fakes = a.known_peers() - usize::from(learned);
    println!(
        "after the flood the book holds {flooded} addresses, then {fakes} fake ones; honest peer learned: {learned}"
    );
    assert_eq!(fakes, 0, "an unreachable claimed address entered the book");
    drop(kept);
    assert!(
        flooded <= 64,
        "the flood filled the address book: {flooded}"
    );
    assert!(learned, "an honest peer was shut out of the address book");
}

/// Eclipse from the first day (Heilman and others, 2015): every regular link of a node
/// belongs to the attacker, who serves a weaker chain of its own. The node has heard of
/// one honest address and never dials it while its outbound slots are full. Without
/// probes it stays on the attacker's chain; with them it meets the real chain.
#[tokio::test(flavor = "multi_thread")]
async fn eclipse_from_the_first_day_is_broken_by_probes() {
    let p = params();
    let lx = ledger(&p);
    mine(&lx, 3).await;
    // The attacker's nodes answer but never dial anyone, so they never fetch the real chain.
    let mut attackers = vec![];
    for _ in 0..3 {
        let quiet = Config {
            outbound: 0,
            ..config(vec![])
        };
        attackers.push(node_with(&lx, quiet).await);
    }
    let addresses: Vec<PeerAddr> = attackers.iter().map(|x| x.address().unwrap()).collect();
    let lh = ledger(&p);
    let weak = height(&lx).await;
    mine(&lh, weak + 6).await;
    let (strong, h) = (height(&lh).await, node(&lh, vec![]).await);
    let honest = h.address().unwrap();
    let mut heights = vec![];
    for probe in [Duration::ZERO, Duration::from_millis(300)] {
        let ln = ledger(&p);
        let cfg = Config {
            outbound: addresses.len(),
            probe,
            ..config(addresses.clone())
        };
        let n = node_with(&ln, cfg).await;
        assert!(within(Duration::from_secs(20), async || n.peers() >= 3).await);
        let synced = within(Duration::from_secs(20), async || height(&ln).await == weak).await;
        assert!(synced, "height {} peers {}", height(&ln).await, n.peers());
        // Someone mentions the honest address on an inbound link.
        let at = n.address().unwrap();
        let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
        let (mut rx, mut tx) = channel::connect(s, &p.chain_id(), &at.id, None)
            .await
            .unwrap();
        let hello = wire::Message::Hello {
            work: vec![],
            listen: Some(honest.clone()),
        };
        tx.send(&frith_core::encode(&hello)).await.unwrap();
        // Like any working peer it answers pings; only then is its address checked.
        let mention = tokio::spawn(async move {
            while let Ok(bytes) = rx.receive().await {
                if let Some(wire::Message::Ping) = frith_core::decode(&bytes) {
                    let pong = frith_core::encode(&wire::Message::Pong);
                    if tx.send(&pong).await.is_err() {
                        break;
                    }
                }
            }
        });
        assert!(within(Duration::from_secs(20), async || n.knows(&honest.id)).await);
        let met = within(Duration::from_secs(20), async || {
            height(&ln).await == strong
        })
        .await;
        mention.abort();
        heights.push(height(&ln).await);
        println!("probe every {probe:?}: met the real chain {met}");
        assert_eq!(met, !probe.is_zero());
    }
    println!(
        "attacker chain {weak} blocks, real chain {strong}; reached without and with probes: {heights:?}"
    );
    drop((attackers, h));
}

/// Cheap-branch spam with no depth limit: a peer claims more work than the node has, so
/// the node downloads from it, then delivers nothing that heavy. It is dropped, while an
/// honest peer with a heavier chain is followed.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_claims_work_it_does_not_have_is_dropped() {
    let p = params();
    let la = ledger(&p);
    let a = node(&la, vec![]).await;
    let at = a.address().unwrap();
    let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
    let (mut rx, mut tx) = channel::connect(s, &p.chain_id(), &at.id, None)
        .await
        .unwrap();
    let hello = wire::Message::Hello {
        work: vec![0xff; 32],
        listen: None,
    };
    tx.send(&frith_core::encode(&hello)).await.unwrap();
    let dropped = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.receive().await {
                Err(_) => return true,
                Ok(m) => {
                    if matches!(
                        frith_core::decode::<wire::Message>(&m),
                        Some(wire::Message::GetBlocks(_))
                    ) {
                        let none = wire::Message::Headers(vec![]);
                        if tx.send(&frith_core::encode(&none)).await.is_err() {
                            return true;
                        }
                    }
                }
            }
        }
    })
    .await
    .unwrap_or(false);
    // An honest peer with more work is still followed.
    let lb = ledger(&p);
    mine(&lb, 5).await;
    let _b = node(&lb, vec![at.clone()]).await;
    let goal = height(&lb).await;
    let synced = within(Duration::from_secs(20), async || height(&la).await >= goal).await;
    println!("false claim dropped: {dropped}; honest heavier chain followed: {synced}");
    assert!(
        dropped,
        "a peer kept its link after claiming work it did not deliver"
    );
    assert!(synced);
}

/// A total blackout: no network at all. The chain is carried in an encrypted file and a
/// node with no peers catches up from it; every block is checked as if from a peer.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_no_network_catches_up_from_a_carried_file() {
    use frith_core::{chain::Accepted, decode, encode, tx::Block};
    use frith_node::carry;
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    mine(&la, 6).await;
    let dir = std::env::temp_dir().join(format!("frith-carried-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("blocks.bin");
    let _ = std::fs::remove_file(&path);
    let chain = p.chain_id();
    let blocks = la
        .call(|l| {
            let c = &l.chain;
            (1..=c.height())
                .map(|h| encode(&c.block(&c.at(h).unwrap()).unwrap().unwrap()))
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();
    let mut w = carry::Writer::create(&path, &chain, b"carried test only").unwrap();
    for b in &blocks {
        w.push(b).unwrap();
    }
    w.finish().unwrap();
    let mut r = carry::Reader::open(&path, &chain, b"carried test only").unwrap();
    let mut added = 0;
    while let Some(bytes) = r.next_block().unwrap() {
        let block: Block = decode(&bytes).unwrap();
        let outcome = lb.call(move |l| l.submit_block(&block)).await.unwrap();
        added += usize::from(matches!(outcome, Ok(Accepted::Best { .. })));
    }
    assert_eq!(added, blocks.len());
    assert_eq!(height(&lb).await, height(&la).await);
    std::fs::remove_dir_all(dir).unwrap();
}

/// The small side of a split sees few blocks; status then warns that recent payments
/// could be reversed. A side with the expected rate gets no warning.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_on_the_small_side_of_a_split_warns() {
    let now = frith_node::ledger::now();
    // The miner may overshoot a few dozen blocks, so the short spacing leaves wide room.
    for (spacing, warned) in [(5, true), (1800, false)] {
        let p = Params {
            spacing,
            ..params()
        };
        let l = ledger(&p);
        mine(&l, 4).await;
        let seen = l.call(move |l| l.cut_off(now + 5)).await.unwrap();
        let blocks = height(&l).await;
        println!(
            "{blocks} blocks in 6 h at {spacing} s spacing: warning {}",
            seen.is_some()
        );
        assert_eq!(seen.is_some(), warned);
        if let Some(w) = seen {
            assert_eq!(w.seen, blocks);
            assert_eq!(w.from, 1);
        }
    }
}

/// Double spends against payments not yet deep enough (the attacks on Ethereum Classic and
/// Bitcoin Gold, 2018–2020): the wallet calls a payment final only at the advised depth,
/// never fewer than ten blocks.
#[tokio::test(flavor = "multi_thread")]
async fn payments_are_marked_not_final_until_deep_enough() {
    use frith_node::ledger::MIN_DEPTH;
    let p = params();
    let l = ledger(&p);
    let alice = Secrets::generate();
    let owner = alice.address().unwrap().owner;
    let m = Miner::start(&l, Pow::Test, owner, &[0, 1], Memory::default());
    while height(&l).await < 2 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::task::spawn_blocking(move || drop(m)).await.unwrap();
    l.call(move |l| l.open_wallet(alice))
        .await
        .unwrap()
        .unwrap();
    let fresh = l.call(|l| l.received(1)).await.unwrap();
    assert!(!fresh.is_empty());
    for r in &fresh {
        assert_eq!(
            r.advised, MIN_DEPTH,
            "a block reward needs the minimum depth"
        );
        // The miner may dig past ten blocks before it stops, so early rewards can be final.
        assert_eq!(r.settled(), r.depth >= MIN_DEPTH);
    }
    let last = fresh.last().unwrap();
    assert!(!last.settled());
    let newest = last.depth;
    let short = MIN_DEPTH - newest;
    println!("newest reward {newest} block(s) deep; {short} more needed");
    // Others mine on top until every payment is deep enough.
    mine(&l, MIN_DEPTH).await;
    let deep = l.call(|l| l.received(1)).await.unwrap();
    assert!(deep.iter().all(|r| r.settled()));
}
