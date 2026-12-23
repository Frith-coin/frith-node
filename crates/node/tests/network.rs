use frith_core::{
    Hash,
    chain::Chain,
    decode, encode,
    params::{COIN, Params, Pow},
    wallet::{Secrets, View, Wallet},
};
use frith_node::{
    channel::{self, Identity},
    ledger::Handle,
    mining::{
        Credit, Job, Memory, Message, Miner, Scheme, Terms, Worker, WorkerStats, check_job,
        pps_credit, pps_paid, split, split_pps,
    },
    p2p::{Config, Node},
    registry::{self, Advert, Listing, Policy, SignedPolicy, Status},
    transport::{PeerAddr, Transport},
};
use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn params() -> Params {
    let owner = || Secrets::generate().address().unwrap().owner;
    Params {
        maturity: 2,
        ..Params::test([owner(), owner(), owner()])
    }
}
fn seed() -> Hash {
    Secrets::generate().view
}
fn ledger(p: &Params) -> Handle {
    let p = p.clone();
    Handle::start(move || Chain::memory(p)).unwrap()
}
fn config(bootstrap: Vec<PeerAddr>, book: Option<PathBuf>) -> Config {
    Config {
        outbound: 8,
        routes: 2,
        interval: Duration::from_millis(30),
        handshake: Duration::from_secs(5),
        embargo: Duration::from_millis(400),
        book,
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
async fn node(l: &Handle, bootstrap: Vec<PeerAddr>, book: Option<PathBuf>) -> Node {
    let t = Transport::Loopback;
    let listener = t.listen("peer").await.unwrap();
    let me = Identity::from_seed(&seed());
    Node::start(l.clone(), t, me, Some(listener), config(bootstrap, book))
        .await
        .unwrap()
}
/// How long the network may take. A block one link holds up is fetched from another after
/// a minute, so on a busy computer less would fail without a fault.
const PATIENCE: u64 = 90;
async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let start = Instant::now();
    while !f().await {
        assert!(start.elapsed().as_secs() < PATIENCE, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
async fn height(l: &Handle) -> u64 {
    l.call(|l| l.chain.height()).await.unwrap()
}
async fn tip(l: &Handle) -> Hash {
    l.call(|l| l.chain.tip()).await.unwrap()
}
async fn mine(l: &Handle, owner: Hash, blocks: u64) {
    let goal = height(l).await + blocks;
    mine_to(l, owner, goal).await;
}
/// Fast machines overshoot `goal`; callers must not rely on an exact height.
async fn mine_to(l: &Handle, owner: Hash, goal: u64) {
    let m = Miner::start(l, Pow::Test, owner, &[0, 1], Memory::default());
    until("mining", async || height(l).await >= goal).await;
    tokio::task::spawn_blocking(move || drop(m)).await.unwrap();
}
async fn agree(nodes: &[&Handle]) {
    let start = Instant::now();
    loop {
        let mut tips = vec![];
        for n in nodes {
            let at = n.call(|l| (l.chain.height(), l.chain.tip_work().clone(), l.chain.tip()));
            tips.push(at.await.unwrap());
        }
        if tips.iter().all(|t| t.2 == tips[0].2) {
            return;
        }
        if start.elapsed().as_secs() >= PATIENCE {
            for (i, (height, work, tip)) in tips.iter().enumerate() {
                eprintln!(
                    "node {i}: height {height} work {work} tip {:?}",
                    &tip.0[..4]
                );
            }
            panic!("timed out: same tip");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn channel_authenticates_and_rejects_tampering() {
    let (chain, me) = (Hash([7; 48]), Identity::from_seed(&seed()));
    let client = Identity::from_seed(&seed());
    let (a, b) = tokio::io::duplex(1 << 16);
    let (m, id, cid) = (me.clone(), me.id(), client.id());
    let server = tokio::spawn(async move {
        let (mut rx, mut tx, peer) = channel::accept(b, &chain, &m).await.unwrap();
        assert_eq!(peer, Some(cid));
        for _ in 0..3 {
            let got = rx.receive().await.unwrap();
            tx.send(&got).await.unwrap();
        }
    });
    let (mut rx, mut tx) = channel::connect(a, &chain, &id, Some(&client))
        .await
        .unwrap();
    for n in [0, 1, 300_000] {
        let m = vec![5; n];
        tx.send(&m).await.unwrap();
        assert_eq!(rx.receive().await.unwrap(), m);
    }
    server.await.unwrap();

    // Wrong pinned identity, and wrong network.
    for (expected, network) in [(Hash([1; 48]), chain), (id, Hash([8; 48]))] {
        let (a, b) = tokio::io::duplex(1 << 16);
        let m = me.clone();
        let s = tokio::spawn(async move { channel::accept(b, &chain, &m).await.is_ok() });
        assert!(
            channel::connect(a, &network, &expected, None)
                .await
                .is_err()
        );
        assert!(!s.await.unwrap());
    }
    // A relay that flips any single handshake or message byte is detected.
    for flip in [40, 1_700, 5_000, 12_000, 17_310, 17_330] {
        let (a, mut a2) = tokio::io::duplex(1 << 16);
        let (mut b2, b) = tokio::io::duplex(1 << 16);
        let m = me.clone();
        let s = tokio::spawn(async move {
            let (mut rx, _, _) = channel::accept(b, &chain, &m).await?;
            rx.receive().await
        });
        tokio::spawn(async move {
            let (mut seen, mut x, mut y) = (0, vec![0; 4096], vec![0; 4096]);
            loop {
                let (buf, n, forward) = tokio::select! {
                    n = a2.read(&mut x) => (&mut x, n, true),
                    n = b2.read(&mut y) => (&mut y, n, false),
                };
                let n = match n {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                if (seen..seen + n).contains(&flip) {
                    buf[flip - seen] ^= 1;
                }
                seen += n;
                let to = if forward { &mut b2 } else { &mut a2 };
                if to.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        });
        let c = channel::connect(a, &chain, &id, None).await;
        let delivered = match c {
            Ok((_rx, mut tx)) => {
                let _ = tx.send(b"pay").await;
                drop(tx);
                s.await.unwrap().is_ok()
            }
            Err(_) => false,
        };
        assert!(!delivered, "byte {flip}");
    }
}
#[tokio::test]
async fn transport_refuses_everything_outside_its_network() {
    let t = Transport::Loopback;
    for host in [
        "8.8.8.8",
        "192.168.0.1",
        "example.com",
        "localhost",
        "::",
        "",
    ] {
        assert!(!t.allows(host), "{host}");
        let e = t.dial(host, 80).await.err().unwrap();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
    }
    let a: PeerAddr = format!("{}@127.0.0.1:9", "ab".repeat(48)).parse().unwrap();
    assert_eq!(a.to_string().parse::<PeerAddr>().unwrap(), a);
    let short = format!("{}@127.0.0.1:9", "ab".repeat(32));
    for bad in ["", "x@y:1", "ab@127.0.0.1:9", "@:", &short] {
        assert!(bad.parse::<PeerAddr>().is_err());
    }
}
#[tokio::test(flavor = "multi_thread")]
async fn nodes_sync_pay_and_survive_bootstrap_loss() {
    let p = params();
    let (la, lb, lc) = (ledger(&p), ledger(&p), ledger(&p));
    let (alice, bob) = (Secrets::generate(), Secrets::generate());
    let owner = alice.address().unwrap().owner;
    mine(&la, owner, 12).await;

    // B and C know only the bootstrap node A.
    let book = std::env::temp_dir().join(format!("frith-book-{}", std::process::id()));
    let _ = std::fs::remove_file(&book);
    let a = node(&la, vec![], None).await;
    let boot = a.address().unwrap();
    let b = node(&lb, vec![boot.clone()], None).await;
    let c = node(&lc, vec![boot.clone()], Some(book.clone())).await;
    agree(&[&la, &lb, &lc]).await;

    // A payment created at B reaches the miner at A and the recipient at C.
    lb.call(move |l| l.open_wallet(alice))
        .await
        .unwrap()
        .unwrap();
    let to = bob.address().unwrap();
    lc.call(move |l| l.open_wallet(bob)).await.unwrap().unwrap();
    let tx = lb.call(move |l| l.create(&to, 3 * COIN, 10));
    let id = b.submit(tx.await.unwrap().unwrap()).await.unwrap().unwrap();
    until("relay", async || {
        la.call(move |l| l.public_tx(&id).is_some()).await.unwrap()
    })
    .await;
    mine(&la, owner, 1).await;
    agree(&[&la, &lb, &lc]).await;
    until("payment", async || {
        lc.call(|l| l.balance().0).await.unwrap() == 3 * COIN
    })
    .await;

    // The bootstrap node disappears; B and C have found each other.
    until("discovery", async || {
        b.known_peers() > 1 && c.known_peers() > 1
    })
    .await;
    let height_a = height(&la).await;
    drop(a);
    mine(&lb, owner, 3).await;
    agree(&[&lb, &lc]).await;
    assert_eq!(height(&la).await, height_a, "the lost node is really gone");
    // C restarts with its saved address book and no bootstrap list at all.
    drop(c);
    let height_c = height(&lc).await;
    mine(&lb, owner, 3).await;
    assert_eq!(height(&lc).await, height_c);
    let c = node(&lc, vec![], Some(book.clone())).await;
    agree(&[&lb, &lc]).await;
    assert!(c.connections() > 0);
    std::fs::remove_file(book).unwrap();
}
/// A light node that dropped old proofs cannot bring a newcomer up to date. It must say
/// so instead of promising blocks, keep its links, and go on passing new blocks.
#[tokio::test(flavor = "multi_thread")]
async fn a_pruned_light_node_is_a_good_peer() {
    let p = params();
    let (full, light, new) = (ledger(&p), ledger(&p), ledger(&p));
    let alice = Secrets::generate();
    let owner = alice.address().unwrap().owner;
    mine(&full, owner, 8).await;
    full.call(move |l| l.open_wallet(alice))
        .await
        .unwrap()
        .unwrap();
    let to = Secrets::generate().address().unwrap();
    let tx = full.call(move |l| l.create(&to, COIN, 10));
    let a = node(&full, vec![], None).await;
    a.submit(tx.await.unwrap().unwrap()).await.unwrap().unwrap();
    mine(&full, owner, 6).await;

    let b = node(&light, vec![a.address().unwrap()], None).await;
    agree(&[&full, &light]).await;
    light
        .call(|l| l.chain.prune_below(3))
        .await
        .unwrap()
        .unwrap();
    assert!(light.call(|l| l.chain.pruned()).await.unwrap() > 0);

    // A newcomer that can reach only the light node learns nothing false from it.
    drop(a);
    let start = Transport::Loopback;
    let me = Identity::from_seed(&seed());
    let mut alone = config(vec![b.address().unwrap()], None);
    alone.outbound = 1;
    alone.routes = 1;
    let c = Node::start(new.clone(), start, me, None, alone)
        .await
        .unwrap();
    until("link", async || c.connections() > 0).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(c.connections() > 0, "the light node was dropped");
    assert!(height(&new).await < height(&full).await);
    drop(c);

    // With a full node to ask as well, it catches up.
    let a = node(&full, vec![b.address().unwrap()], None).await;
    let seeds = vec![b.address().unwrap(), a.address().unwrap()];
    let _c = node(&new, seeds, None).await;
    agree(&[&full, &light, &new]).await;
    mine(&light, owner, 2).await;
    agree(&[&full, &light, &new]).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn partitioned_networks_converge_on_most_work() {
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    mine(&la, seed_owner(), 4).await;
    // Equal work would rightly leave each side on the branch it saw first.
    let goal = height(&la).await + 11;
    mine_to(&lb, seed_owner(), goal).await;
    let mut sides = vec![];
    for l in [&la, &lb] {
        sides.push(
            l.call(|l| (l.chain.tip_work().clone(), l.chain.tip()))
                .await
                .unwrap(),
        );
    }
    let best = sides.iter().max().unwrap().1;
    let a = node(&la, vec![], None).await;
    let _b = node(&lb, vec![a.address().unwrap()], None).await;
    agree(&[&la, &lb]).await;
    assert_eq!(tip(&la).await, best);
}
fn seed_owner() -> Hash {
    Secrets::generate().address().unwrap().owner
}
#[tokio::test(flavor = "multi_thread")]
async fn hostile_peers_are_disconnected() {
    let p = params();
    let l = ledger(&p);
    mine(&l, seed_owner(), 2).await;
    let n = node(&l, vec![], None).await;
    let at = n.address().unwrap();
    let before = tip(&l).await;
    let other = ledger(&p);
    mine(&other, seed_owner(), 1).await;
    let block = other
        .call(|l| l.chain.block(&l.chain.tip()).unwrap().unwrap())
        .await
        .unwrap();
    let unasked = [vec![5], frith_core::encode(&frith_core::encode(&block))].concat();
    let floods = vec![vec![13]; 6_000];
    for attack in [vec![vec![0xff; 40]], vec![vec![]], vec![unasked], floods] {
        let s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
        let (mut rx, mut tx) = channel::connect(s, &p.chain_id(), &at.id, None)
            .await
            .unwrap();
        tokio::spawn(async move {
            for m in attack {
                if tx.send(&m).await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let closed = async { while rx.receive().await.is_ok() {} };
        tokio::time::timeout(Duration::from_secs(20), closed)
            .await
            .expect("attacker must be disconnected");
    }
    // A stranger that announces a message as long as a block, and then stalls, is not waited
    // for: such a message is taken only from a peer asked for blocks.
    let stall = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = stall.local_addr().unwrap().port();
    let target = (at.host.clone(), at.port);
    tokio::spawn(async move {
        let (inner, _) = stall.accept().await.unwrap();
        let outer = tokio::net::TcpStream::connect(target).await.unwrap();
        let ((ir, mut iw), (mut or, mut ow)) = (inner.into_split(), outer.into_split());
        tokio::spawn(async move { tokio::io::copy(&mut or, &mut iw).await });
        let _ = tokio::io::copy(&mut ir.take(1 << 20), &mut ow).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let s = Transport::Loopback.dial("127.0.0.1", port).await.unwrap();
    let (mut rx, mut tx) = channel::connect(s, &p.chain_id(), &at.id, None)
        .await
        .unwrap();
    tokio::spawn(async move { tx.send(&vec![5; 3 << 20]).await });
    let closed = async { while rx.receive().await.is_ok() {} };
    tokio::time::timeout(Duration::from_secs(20), closed)
        .await
        .expect("a long unasked message must end the link");
    // Garbage before the handshake cannot occupy a slot forever either.
    let mut s = Transport::Loopback.dial(&at.host, at.port).await.unwrap();
    s.write_all(&[9; 4000]).await.unwrap();
    until("cleanup", async || n.connections() == 0).await;
    assert_eq!(tip(&l).await, before);
}
/// A scripted pool that answers one worker with this policy, signed by `identity`.
async fn scripted_pool(chain: Hash, identity: Identity, policy: Policy) -> (String, u16) {
    let mut listener = Transport::Loopback.listen("pool").await.unwrap();
    let at = (listener.host.clone(), listener.port);
    tokio::spawn(async move {
        while let Some(s) = listener.next().await {
            let (identity, policy) = (identity.clone(), policy.clone());
            tokio::spawn(async move {
                let (mut rx, mut tx, _) = channel::accept(s, &chain, &identity).await?;
                let join = rx.receive().await?;
                assert!(matches!(
                    decode::<Message>(&join),
                    Some(Message::Join { .. })
                ));
                let welcome = Message::Welcome {
                    policy: Box::new(SignedPolicy::new(policy, &identity)),
                    prefix: 7 << 8,
                    servers: vec![],
                };
                tx.send(&encode(&welcome)).await?;
                // Read until the worker leaves, as a pool does.
                while rx.receive().await.is_ok() {}
                Ok::<(), std::io::Error>(())
            });
        }
    });
    at
}
/// The worker checks the pool's signed policy before any work: identity, fee and version.
#[tokio::test(flavor = "multi_thread")]
async fn workers_check_the_pools_signed_policy() {
    let p = params();
    let identity = Identity::from_seed(&seed());
    let policy = Policy {
        chain: p.chain_id(),
        pool: identity.id(),
        terms: Terms {
            operator: Hash([5; 48]),
            fee_ppm: 10_000,
            window: 200,
            ease: 1,
            scheme: Scheme::PpsPlus,
        },
        version: 2,
        from: registry::now(),
        until: registry::now() + registry::POLICY_LIFE,
        next: None,
    };
    let (host, port) = scripted_pool(p.chain_id(), identity.clone(), policy.clone()).await;
    let worker = |max_fee_ppm| Worker {
        chain: p.chain_id(),
        params: p.clone(),
        pow: Pow::Test,
        pool: identity.id(),
        owner: Secrets::generate().address().unwrap().owner,
        lane: 0,
        max_fee_ppm,
        memory: Memory::default(),
        card: None,
        stats: WorkerStats::default(),
    };
    let run = async |w: Worker| {
        let s = Transport::Loopback.dial(&host, port).await.unwrap();
        tokio::time::timeout(Duration::from_secs(30), w.run(s))
            .await
            .expect("the worker decides quickly")
    };
    let end = run(worker(9_999)).await.unwrap_err();
    assert!(end.to_string().contains("fee"), "{end}");
    let w = worker(10_000);
    w.stats.policy_version.store(3, Relaxed);
    let end = run(w).await.unwrap_err();
    assert!(end.to_string().contains("older fee policy"), "{end}");
    let w = Worker {
        pool: Hash([3; 48]),
        ..worker(10_000)
    };
    assert!(run(w).await.is_err());
    // A policy signed for another pool identity is refused even from the right pool.
    let other = Identity::from_seed(&Hash([9; 48]));
    let forged = Policy {
        pool: other.id(),
        ..policy.clone()
    };
    let (host2, port2) = scripted_pool(p.chain_id(), identity.clone(), forged).await;
    let s = Transport::Loopback.dial(&host2, port2).await.unwrap();
    assert!(worker(10_000).run(s).await.is_err());
    // The right policy is accepted: the worker waits for a job, though not for ever.
    let w = worker(10_000);
    let s = Transport::Loopback.dial(&host, port).await.unwrap();
    let start = Instant::now();
    let end = tokio::time::timeout(Duration::from_secs(30), w.run(s)).await;
    let end = end.expect("the worker leaves a silent pool").unwrap_err();
    assert_eq!(end.kind(), std::io::ErrorKind::TimedOut, "{end}");
    assert!(start.elapsed().as_secs() >= 3, "it waits for jobs first");
    assert_eq!(w.stats.policy_version.load(Relaxed), 2);
}
/// A block from a clock ahead of this node's waits until its time comes. The peer that has
/// it stays linked, the blocks before it are fetched at once, and it is asked for again
/// without a new announcement.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_clock_delays_a_block_and_loses_no_peer() {
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    mine(&la, seed_owner(), 3).await;
    let before = tip(&la).await;
    let ahead = p.max_future + 8;
    let early = la.call(move |l| {
        let t = registry::now() + ahead;
        let mut b = l
            .chain
            .template(0, &[], t, &|r| vec![(Hash([7; 48]), r)])
            .unwrap();
        while l.chain.accept(&b, t).is_err() {
            b.header.nonce += 1;
        }
        l.chain.tip()
    });
    let early = early.await.unwrap();
    let a = node(&la, vec![], None).await;
    // Only `b` dials, so losing its one peer would show.
    let (me, at) = (Identity::from_seed(&seed()), vec![a.address().unwrap()]);
    let b = Node::start(lb.clone(), Transport::Loopback, me, None, config(at, None));
    let b = b.await.unwrap();
    let start = Instant::now();
    until("the blocks before it", async || tip(&lb).await == before).await;
    while start.elapsed().as_secs() < 5 {
        assert_eq!(tip(&lb).await, before, "too early");
        assert_eq!(b.peers(), 1, "the link was dropped");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    until("the block once its time came", async || {
        tip(&lb).await == early
    })
    .await;
}
/// Every way a pool could cheat inside a job is caught before the worker hashes it.
#[tokio::test(flavor = "multi_thread")]
async fn workers_refuse_jobs_that_break_the_terms() {
    let p = params();
    let l = ledger(&p);
    let terms = Terms {
        operator: Secrets::generate().address().unwrap().owner,
        fee_ppm: 10_000,
        window: 200,
        ease: 1,
        scheme: Scheme::Pplns,
    };
    let (a, b) = (Hash([1; 48]), Hash([2; 48]));
    let weights = vec![(a, 300), (b, 100)];
    let chain = p.chain_id();
    // Consensus refuses recipients that are not canonical field encodings.
    let block = l.call(|l| l.template(0, &|r| vec![(Hash([0xff; 48]), r)]).is_err());
    assert!(block.await.unwrap());
    let payouts = split(&terms, &weights, 1_000_000);
    assert_eq!(
        payouts,
        [(a, 742_500), (b, 247_500), (terms.operator, 10_000)]
    );
    let mut header = l
        .call(|l| l.chain.header(&l.chain.tip()).cloned().unwrap())
        .await
        .unwrap();
    header.body = frith_core::tx::body_hash(&payouts, &[]);
    let targets = vec![header.target; 3];
    let job = Job {
        number: 1,
        seed: Hash::ZERO,
        share: frith_core::pow::ease(&header.target, terms.ease),
        header,
        payouts,
        txs: vec![],
        weights,
        owed: vec![],
        credited: vec![],
        settled: 0,
        targets,
    };
    assert_eq!(check_job(&job, &terms, &chain, 0, &a, true), Ok(()));
    let rebind = |mut j: Job| {
        j.header.body = frith_core::tx::body_hash(&j.payouts, &j.txs);
        j
    };
    let mut hidden = job.clone();
    hidden.payouts[2].1 += 1;
    assert!(check_job(&hidden, &terms, &chain, 0, &a, true).is_err());
    let mut skim = job.clone();
    skim.payouts[2].1 += 5;
    skim.payouts[0].1 -= 5;
    assert!(check_job(&rebind(skim), &terms, &chain, 0, &a, true).is_err());
    let mut omit = job.clone();
    omit.weights.remove(0);
    omit.payouts = split(&terms, &omit.weights, 1_000_000);
    assert!(check_job(&rebind(omit), &terms, &chain, 0, &a, true).is_err());
    let mut hard = job.clone();
    hard.share = [0; 32];
    assert!(check_job(&hard, &terms, &chain, 0, &a, true).is_err());
    assert!(check_job(&job, &terms, &Hash::ZERO, 0, &a, true).is_err());
}

/// PPS+: balances are paid from the subsidy, fees by recent shares, the rest is the
/// operator's; a job that skims, or shows a balance above its earnings, is refused.
#[tokio::test(flavor = "multi_thread")]
async fn pps_plus_jobs_pay_balances_and_fees_by_the_rules() {
    let p = params();
    let l = ledger(&p);
    let terms = Terms {
        operator: Secrets::generate().address().unwrap().owner,
        fee_ppm: 10_000,
        window: 200,
        ease: 6,
        scheme: Scheme::PpsPlus,
    };
    let (a, b) = (Hash([1; 48]), Hash([2; 48]));
    let weights = vec![(a, 300), (b, 100)];
    let owed = vec![(a, 500), (b, 300)];
    let payouts = split_pps(&terms, &owed, &weights, 1_000, 1_200);
    let mut expect = vec![(a, 649), (b, 349), (terms.operator, 202)];
    expect.sort_by_key(|(o, _)| *o);
    assert_eq!(payouts, expect);
    // An unlucky run: more is owed than one subsidy, so it is paid in proportion.
    assert_eq!(pps_paid(&[(a, 900), (b, 300)], 1_000), [(a, 750), (b, 250)]);

    let chain = p.chain_id();
    let mut header = l
        .call(|l| l.chain.header(&l.chain.tip()).cloned().unwrap())
        .await
        .unwrap();
    header.target = [
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    header.body = frith_core::tx::body_hash(&payouts, &[]);
    let targets = vec![header.target; 3];
    let job = Job {
        number: 1,
        seed: Hash::ZERO,
        share: frith_core::pow::ease(&header.target, terms.ease),
        header,
        payouts: payouts.clone(),
        txs: vec![],
        weights,
        owed: owed.clone(),
        credited: vec![(a, 900), (b, 300)],
        settled: 0,
        targets,
    };
    let ok = |j: &Job| check_job(j, &terms, &chain, 1_000, &a, true);
    assert_eq!(ok(&job), Ok(()));
    // Each share earns 1/64 of the subsidy, less the 1% fee.
    assert_eq!(pps_credit(&terms, 6_400, &job), 99);
    let rebind = |mut j: Job| {
        j.header.body = frith_core::tx::body_hash(&j.payouts, &j.txs);
        j
    };
    let mut skim = job.clone();
    let operator = skim
        .payouts
        .iter()
        .position(|(o, _)| *o == terms.operator)
        .unwrap();
    skim.payouts[operator].1 += 5;
    let first = skim.payouts.iter().position(|(o, _)| *o == a).unwrap();
    skim.payouts[first].1 -= 5;
    assert!(ok(&rebind(skim)).is_err());
    let mut inflated = job.clone();
    inflated.owed = vec![(a, 950), (b, 300)];
    inflated.payouts = split_pps(&terms, &inflated.owed, &inflated.weights, 1_000, 1_200);
    assert!(ok(&rebind(inflated)).is_err(), "balance above earnings");
    let mut pplns = job.clone();
    pplns.payouts = split(&terms, &pplns.weights, 1_200);
    assert!(ok(&rebind(pplns)).is_err());
    // Each job states every lane's target, its own exactly.
    let mut wrong = job.clone();
    wrong.targets[usize::from(job.header.lane)] = [0; 32];
    assert!(ok(&wrong).is_err(), "own lane's target misstated");
    let mut short = job.clone();
    short.targets.pop();
    assert!(ok(&short).is_err(), "a lane's target missing");
}

/// Solo: the miner gets the whole reward less the signed fee, or does not mine the job.
#[test]
fn solo_jobs_pay_only_the_miner_and_the_stated_fee() {
    let p = params();
    let terms = Terms {
        operator: Hash([9; 48]),
        fee_ppm: 10_000,
        window: 1,
        ease: 6,
        scheme: Scheme::Solo,
    };
    let (me, other) = (Hash([1; 48]), Hash([2; 48]));
    let mut header = frith_core::tx::Block::genesis(&p, Hash::ZERO).header;
    header.target = [1; 32];
    let job = |payouts: Vec<(Hash, u64)>| {
        let mut header = header.clone();
        header.body = frith_core::tx::body_hash(&payouts, &[]);
        Job {
            number: 1,
            seed: Hash::ZERO,
            share: frith_core::pow::ease(&header.target, terms.ease),
            targets: vec![header.target; 3],
            header,
            payouts,
            txs: vec![],
            weights: vec![],
            owed: vec![],
            credited: vec![],
            settled: 0,
        }
    };
    let ok = |payouts| check_job(&job(payouts), &terms, &p.chain_id(), 1_000, &me, true).is_ok();
    let operator = terms.operator;
    // Subsidy alone, then with 200 in transaction fees.
    assert!(ok(vec![(me, 990), (operator, 10)]));
    assert!(ok(vec![(me, 1_188), (operator, 12)]));
    assert!(!ok(vec![(other, 990), (operator, 10)]), "another miner's");
    assert!(!ok(vec![(me, 989), (operator, 11)]), "more than the fee");
    assert!(!ok(vec![(me, 500), (other, 490), (operator, 10)]), "shared");
    assert!(!ok(vec![(operator, 1_000)]), "all to the operator");
    assert!(!ok(vec![(me, 891), (operator, 9)]), "below the subsidy");
    assert!(!ok(vec![]), "nobody");
}

/// Ways a PPS+ pool could cheat a worker while every job still follows the rules.
#[derive(Clone, Copy)]
enum Trick {
    /// Accepts a share but does not raise the credit.
    Uncredited,
    /// Shows a payment no found block proves.
    UnprovedPayment,
    /// Claims a found block whose proof does not solve it.
    FalseFind,
    /// Names a server under another identity.
    ForeignServer,
}
/// A PPS+ pool honest in all but one trick; returns how the worker's connection ended.
async fn cheat(trick: Trick) -> std::io::Error {
    let p = params();
    let l = ledger(&p);
    let identity = Identity::from_seed(&seed());
    let terms = Terms {
        operator: Secrets::generate().address().unwrap().owner,
        fee_ppm: 10_000,
        window: 200,
        ease: 1,
        scheme: Scheme::PpsPlus,
    };
    let policy = Policy {
        chain: p.chain_id(),
        pool: identity.id(),
        terms: terms.clone(),
        version: 1,
        from: registry::now(),
        until: registry::now() + registry::POLICY_LIFE,
        next: None,
    };
    let mut listener = Transport::Loopback.listen("pool").await.unwrap();
    let (host, port) = (listener.host.clone(), listener.port);
    let (chain, pool) = (p.chain_id(), identity.id());
    let (l2, t2) = (l.clone(), terms.clone());
    tokio::spawn(async move {
        let s = listener.next().await.unwrap();
        let (mut rx, mut tx, _) = channel::accept(s, &chain, &identity).await?;
        let Some(Message::Join { owner, .. }) = decode(&rx.receive().await?) else {
            panic!("expected join");
        };
        let servers = match trick {
            Trick::ForeignServer => vec![PeerAddr {
                host: "elsewhere.onion".into(),
                port: 1,
                id: Hash([9; 48]),
            }],
            _ => vec![],
        };
        let welcome = Message::Welcome {
            policy: Box::new(SignedPolicy::new(policy, &identity)),
            prefix: 7 << 8,
            servers,
        };
        tx.send(&encode(&welcome)).await?;
        // Earned 1000 so far, of which `paid` has been paid.
        let job = |number: u64, paid: u64, settled: u64| {
            let (l, terms) = (l2.clone(), t2.clone());
            async move {
                let owed = vec![(owner, 1_000 - paid)];
                let weights = vec![(owner, 1)];
                let (o, w, tr) = (owed.clone(), weights.clone(), terms.clone());
                let (block, seed) = l
                    .call(move |l| {
                        let subsidy = l.chain.params().subsidy(l.chain.height() + 1);
                        l.template(0, &|r| split_pps(&tr, &o, &w, subsidy, r))
                    })
                    .await
                    .unwrap()
                    .unwrap();
                Job {
                    number,
                    seed,
                    share: frith_core::pow::ease(&block.header.target, terms.ease),
                    header: block.header.clone(),
                    payouts: block.payouts.clone(),
                    txs: vec![],
                    weights,
                    owed,
                    credited: vec![(owner, 1_000)],
                    settled,
                    targets: vec![block.header.target; 3],
                }
            }
        };
        let first = job(1, 0, 0).await;
        tx.send(&encode(&Message::Job(Box::new(first.clone()))))
            .await?;
        match trick {
            Trick::Uncredited => {
                let subsidy = l2.call(|l| l.chain.params().subsidy(1)).await.unwrap();
                let credit = pps_credit(&t2, subsidy, &first);
                for _ in 0..2 {
                    let _share = rx.receive().await?;
                    let accepted = Message::Accepted(vec![Credit {
                        job: 1,
                        block: false,
                        credited: 1_000 + credit,
                    }]);
                    tx.send(&encode(&accepted)).await?;
                }
            }
            Trick::UnprovedPayment => {
                for n in 2..6 {
                    let j = job(n, 400, 1).await;
                    tx.send(&encode(&Message::Job(Box::new(j)))).await?;
                }
            }
            Trick::FalseFind => {
                let mut h = frith_core::pow::Hasher::new(Pow::Test, false);
                let mut header = first.header.clone();
                let nonce = (0..)
                    .find(|n| {
                        header.nonce = *n;
                        let d = h.hash(0, &first.seed, &encode(&header)).unwrap();
                        d > header.target
                    })
                    .unwrap();
                let found = Message::Found {
                    job: Box::new(first),
                    nonce,
                    seq: 1,
                };
                tx.send(&encode(&found)).await?;
            }
            Trick::ForeignServer => {}
        }
        // Reads on until the worker leaves, so nothing it was sent is cut off.
        while rx.receive().await.is_ok() {}
        Ok::<(), std::io::Error>(())
    });
    let w = Worker {
        chain,
        params: p.clone(),
        pow: Pow::Test,
        pool,
        owner: Secrets::generate().address().unwrap().owner,
        lane: 0,
        max_fee_ppm: 10_000,
        memory: Memory::default(),
        card: None,
        stats: WorkerStats::default(),
    };
    let s = Transport::Loopback.dial(&host, port).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), w.run(s))
        .await
        .expect("the worker notices")
        .unwrap_err()
}
#[tokio::test(flavor = "multi_thread")]
async fn pps_plus_workers_catch_a_cheating_pool() {
    let end = cheat(Trick::Uncredited).await;
    assert!(end.to_string().contains("credited less"), "{end}");
    let end = cheat(Trick::UnprovedPayment).await;
    assert!(end.to_string().contains("no found block proves"), "{end}");
    let end = cheat(Trick::FalseFind).await;
    assert!(
        end.to_string().contains("does not meet its target"),
        "{end}"
    );
    let end = cheat(Trick::ForeignServer).await;
    assert!(end.to_string().contains("unusable servers"), "{end}");
}

#[tokio::test(flavor = "multi_thread")]
async fn newcomers_find_peers_through_meeting_points_after_the_first_node_leaves() {
    let p = params();
    let meeting = |bootstrap| Config {
        meetings: true,
        ..config(bootstrap, None)
    };
    let start = async |l: &Handle| {
        let t = Transport::Loopback;
        let listener = t.listen("peer").await.unwrap();
        let me = Identity::from_seed(&seed());
        Node::start(l.clone(), t, me, Some(listener), meeting(vec![]))
            .await
            .unwrap()
    };
    let (la, lb, lc) = (ledger(&p), ledger(&p), ledger(&p));
    mine(&la, seed_owner(), 3).await;
    let a = start(&la).await;
    // Nobody is given an address: B finds A, then C finds B after A has gone.
    let b = start(&lb).await;
    agree(&[&la, &lb]).await;
    assert!(b.met_publicly());
    drop(a);
    mine(&lb, seed_owner(), 2).await;
    let c = start(&lc).await;
    agree(&[&lb, &lc]).await;
    assert!(c.met_publicly() && height(&lc).await >= 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_weaker_chain_at_the_meeting_points_does_not_end_the_search() {
    let p = params();
    let (lx, lh, ln) = (ledger(&p), ledger(&p), ledger(&p));
    mine(&lx, seed_owner(), 3).await;
    let goal = height(&lx).await + 12;
    mine_to(&lh, seed_owner(), goal).await;
    let known = lh.call(|l| l.chain.tip_work().clone()).await.unwrap();
    let start = async |l: &Handle, min_work| {
        let t = Transport::Loopback;
        let listener = t.listen("peer").await.unwrap();
        let config = Config {
            meetings: true,
            min_work,
            ..config(vec![], None)
        };
        Node::start(
            l.clone(),
            t,
            Identity::from_seed(&seed()),
            Some(listener),
            config,
        )
        .await
        .unwrap()
    };
    // At first only the attacker's weaker chain can be found.
    let _x = start(&lx, num_bigint::BigUint::ZERO).await;
    let n = start(&ln, known).await;
    agree(&[&lx, &ln]).await;
    assert!(!n.synced().await);
    // The newcomer keeps searching and moves to the real chain once it appears.
    let _h = start(&lh, num_bigint::BigUint::ZERO).await;
    agree(&[&lh, &ln]).await;
    assert!(n.synced().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn each_peer_is_reached_over_two_routes() {
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    let a = node(&la, vec![], None).await;
    let b = node(&lb, vec![a.address().unwrap()], None).await;
    let to_a = a.address().unwrap().id;
    until("two routes to one peer", async || b.routes_to(&to_a) == 2).await;
    // The dialer keeps exactly that many, however long it runs.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b.routes_to(&to_a), 2);
    mine(&la, seed_owner(), 3).await;
    agree(&[&la, &lb]).await;
    drop(a);
    until("both routes closed", async || b.connections() == 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pool_adverts_spread_and_only_the_newest_is_kept() {
    let p = params();
    let (la, lb, lc) = (ledger(&p), ledger(&p), ledger(&p));
    let b = node(&lb, vec![], None).await;
    let a = node(&la, vec![b.address().unwrap()], None).await;
    let c = node(&lc, vec![b.address().unwrap()], None).await;
    until("links", async || b.peers() >= 2).await;
    let pool = Identity::from_seed(&seed());
    let at = registry::now();
    let advert = |sequence: u64, fee_ppm: u32| {
        let listing = Listing {
            chain: p.chain_id(),
            pool: PeerAddr {
                host: "127.0.0.1".into(),
                port: 9,
                id: pool.id(),
            },
            servers: vec![],
            name: "public pool".into(),
            lanes: vec![0, 1, 2],
            policy: Policy {
                chain: p.chain_id(),
                pool: pool.id(),
                terms: Terms {
                    operator: seed_owner(),
                    fee_ppm,
                    window: 200,
                    ease: 1,
                    scheme: Scheme::PpsPlus,
                },
                version: 1,
                from: at,
                until: at + registry::POLICY_LIFE,
                next: None,
            },
            software: "test".into(),
            height: 0,
            workers: 0,
            sequence,
            issued: at,
            expires: at + registry::ADVERT_LIFE,
        };
        Advert::create(listing, &pool, 4)
    };
    a.advertise(advert(2, 10_000)).unwrap();
    until("advert reaches c", async || c.pools().len() == 1).await;
    let (status, listing) = c.pools().remove(0);
    assert_eq!(
        (status, listing.policy.terms.fee_ppm),
        (Status::Active, 10_000)
    );
    // A renewal replaces it everywhere; replaying the older one changes nothing.
    a.advertise(advert(3, 20_000)).unwrap();
    until("renewal reaches c", async || c.pools()[0].1.sequence == 3).await;
    assert!(a.advertise(advert(2, 10_000)).is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.pools()[0].1.policy.terms.fee_ppm, 20_000);
    // A node joining later asks for the listings it missed.
    let ld = ledger(&p);
    let d = node(&ld, vec![c.address().unwrap()], None).await;
    until("late joiner learns pools", async || d.pools().len() == 1).await;
}

/// Two groups that formed apart, each mining and each looking synced, find each other
/// through the meeting points, with no address given across groups, and end on one chain:
/// the one with the most work.
#[tokio::test(flavor = "multi_thread")]
async fn groups_that_never_met_find_each_other_and_keep_one_chain() {
    let p = params();
    for probe in [Duration::ZERO, Duration::from_millis(300)] {
        let ls: Vec<Handle> = (0..4).map(|_| ledger(&p)).collect();
        mine(&ls[0], seed_owner(), 4).await;
        let goal = height(&ls[0]).await + 8;
        mine_to(&ls[2], seed_owner(), goal).await;
        let heavier = tip(&ls[2]).await;
        let mut prepared = vec![];
        for _ in 0..4 {
            let t = Transport::Loopback;
            let listener = t.listen("peer").await.unwrap();
            let me = Identity::from_seed(&seed());
            let at = PeerAddr {
                host: listener.host.clone(),
                port: listener.port,
                id: me.id(),
            };
            prepared.push((t, listener, me, at));
        }
        let addrs: Vec<PeerAddr> = prepared.iter().map(|x| x.3.clone()).collect();
        let mut nodes = vec![];
        for (i, (t, listener, me, _)) in prepared.into_iter().enumerate() {
            // Each knows only the other member of its own group.
            let cfg = Config {
                meetings: true,
                search: Duration::from_secs(3600),
                probe,
                ..config(vec![addrs[i ^ 1].clone()], None)
            };
            let n = Node::start(ls[i].clone(), t, me, Some(listener), cfg);
            nodes.push(n.await.unwrap());
        }
        agree(&[&ls[0], &ls[1]]).await;
        agree(&[&ls[2], &ls[3]]).await;
        let met = async || {
            for l in &ls {
                if tip(l).await != heavier {
                    return false;
                }
            }
            true
        };
        let start = Instant::now();
        let mut joined = false;
        while start.elapsed() < Duration::from_secs(15) && !joined {
            joined = met().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("visits while synced every {probe:?} x 6: one chain {joined}");
        assert_eq!(joined, !probe.is_zero());
        drop(nodes);
    }
}

/// Forwards one way, holding every chunk for `delay`: the latency of a Tor circuit.
async fn delayed(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    delay: Duration,
    carried: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        let mut buf = vec![0; 1 << 16];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            carried.fetch_add(n, Relaxed);
            if tx
                .send((Instant::now() + delay, buf[..n].to_vec()))
                .is_err()
            {
                break;
            }
        }
    });
    while let Some((at, bytes)) = rx.recv().await {
        tokio::time::sleep_until(at.into()).await;
        if to.write_all(&bytes).await.is_err() {
            break;
        }
    }
}

/// A relay between `to` and new connections, delaying each direction by `delay`. Returns
/// its address and the bytes carried towards the dialer.
async fn slow_relay(to: &PeerAddr, delay: Duration) -> (PeerAddr, Arc<AtomicUsize>) {
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let (down, up) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let carried = down.clone();
    let target = (to.host.clone(), to.port);
    tokio::spawn(async move {
        while let Ok((inner, _)) = proxy.accept().await {
            let outer = tokio::net::TcpStream::connect(target.clone())
                .await
                .unwrap();
            let ((ir, iw), (or, ow)) = (inner.into_split(), outer.into_split());
            tokio::spawn(delayed(ir, ow, delay, up.clone()));
            tokio::spawn(delayed(or, iw, delay, down.clone()));
        }
    });
    (PeerAddr { port, ..to.clone() }, carried)
}
/// A node with no listener and one link per peer, so every byte it receives crosses the
/// relays it is given.
async fn behind_relays(l: &Handle, relays: Vec<PeerAddr>) -> Node {
    let cfg = Config {
        routes: 1,
        ..config(relays, None)
    };
    let me = Identity::from_seed(&seed());
    Node::start(l.clone(), Transport::Loopback, me, None, cfg)
        .await
        .unwrap()
}

/// Catching up from three peers at once over slow links: each link fetches different
/// blocks, and blocks that arrive before their parent wait for it.
#[tokio::test(flavor = "multi_thread")]
async fn catching_up_draws_on_every_peer_at_once() {
    let p = params();
    let ls: Vec<Handle> = (0..4).map(|_| ledger(&p)).collect();
    mine_to(&ls[0], seed_owner(), 900).await;
    let first = node(&ls[0], vec![], None).await;
    let boot = first.address().unwrap();
    let mut peers = vec![first];
    for l in &ls[1..3] {
        peers.push(node(l, vec![boot.clone()], None).await);
    }
    agree(&[&ls[0], &ls[1], &ls[2]]).await;
    let blocks = height(&ls[0]).await;
    let mut relays = vec![];
    let mut carried = vec![];
    for n in &peers {
        let (r, c) = slow_relay(&n.address().unwrap(), Duration::from_millis(250)).await;
        relays.push(r);
        carried.push(c);
    }
    let started = Instant::now();
    let c = behind_relays(&ls[3], relays).await;
    while height(&ls[3]).await < blocks {
        assert!(
            started.elapsed().as_secs() < 120,
            "timed out at {}",
            height(&ls[3]).await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let took = started.elapsed();
    let each: Vec<usize> = carried.iter().map(|c| c.load(Relaxed)).collect();
    let total: usize = each.iter().sum();
    println!(
        "{blocks} blocks from three peers over 500 ms round trips in {took:.1?}; bytes per peer {each:?}"
    );
    for b in &each {
        assert!(
            *b * 20 > total,
            "a peer carried almost none of the download: {each:?}"
        );
    }
    drop((c, peers));
}

/// A block whose transaction the peer already holds crosses the link as a compact block:
/// header and ids, not the transaction's half-megabyte proof again.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_block_crosses_a_link_without_the_transactions_peers_have() {
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    let alice = Secrets::generate();
    let owner = alice.address().unwrap().owner;
    mine(&la, owner, 12).await;
    let a = node(&la, vec![], None).await;
    let (via, to_b) = slow_relay(&a.address().unwrap(), Duration::from_millis(50)).await;
    let b = behind_relays(&lb, vec![via]).await;
    agree(&[&la, &lb]).await;
    lb.call(move |l| l.open_wallet(alice))
        .await
        .unwrap()
        .unwrap();
    let to = Secrets::generate().address().unwrap();
    let tx = lb.call(move |l| l.create(&to, COIN, 10));
    let tx = tx.await.unwrap().unwrap();
    let size = frith_core::encode(&tx).len();
    let id = b.submit(tx).await.unwrap().unwrap();
    until("relay", async || {
        la.call(move |l| l.public_tx(&id).is_some()).await.unwrap()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = to_b.load(Relaxed);
    let from = height(&la).await + 1;
    mine(&la, owner, 1).await;
    agree(&[&la, &lb]).await;
    // Test mining can overshoot, so the transaction may be in any new block.
    let included = la.call(move |l| {
        let c = &l.chain;
        let count = |h| c.block(&c.at(h).unwrap()).unwrap().unwrap().txs.len();
        (from..=c.height()).map(count).sum::<usize>()
    });
    assert_eq!(included.await.unwrap(), 1);
    let sent = to_b.load(Relaxed) - before;
    println!("block with a {size}-byte transaction crossed the link in {sent} bytes");
    assert!(
        sent * 20 < size,
        "the transaction was sent again: {sent} bytes"
    );
    drop((a, b));
}

/// A payer can sign one payment twice, which makes two valid transactions under one identity,
/// and hand each to a different part of the network. A node holding the one a miner did not
/// use must still take the miner's block, and keep the peer that sent it.
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_signed_twice_does_not_split_the_network() {
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    let alice = Secrets::generate();
    let owner = alice.address().unwrap().owner;
    mine(&la, owner, 12).await;
    let (blocks, first, second) = la
        .call(move |l| {
            let c = &l.chain;
            let blocks: Vec<_> = (1..=c.height())
                .map(|h| c.block(&c.at(h).unwrap()).unwrap().unwrap())
                .collect();
            let mut w = Wallet::new(alice, c.params()).unwrap();
            for b in &blocks {
                let added = c.leaves_added(b.header.height);
                w.scan(c.params(), b, &c.state.tree, added);
            }
            let v = View {
                params: c.params(),
                tree: &c.state.tree,
                spent: &|_| false,
            };
            let to = Secrets::generate().address().unwrap();
            let (mut tx, key) = w.pay_unsigned(&v, &to, COIN, 10).unwrap();
            tx.sign(c.chain_id(), &key).unwrap();
            let first = tx.clone();
            tx.sign(c.chain_id(), &key).unwrap();
            assert_eq!(first.id(c.chain_id()), tx.id(c.chain_id()));
            assert_ne!(first, tx);
            (blocks, first, tx)
        })
        .await
        .unwrap();
    lb.call(move |l| {
        for b in &blocks {
            l.submit_block(b).unwrap();
        }
        l.submit_tx(second, true).unwrap();
    })
    .await
    .unwrap();
    la.call(move |l| l.submit_tx(first, true).unwrap())
        .await
        .unwrap();
    let a = node(&la, vec![], None).await;
    let peer = a.address().unwrap();
    let b = node(&lb, vec![peer.clone()], None).await;
    until("two routes", async || b.routes_to(&peer.id) == 2).await;
    let from = height(&la).await + 1;
    mine(&la, owner, 1).await;
    agree(&[&la, &lb]).await;
    let included = la.call(move |l| {
        let c = &l.chain;
        let count = |h| c.block(&c.at(h).unwrap()).unwrap().unwrap().txs.len();
        (from..=c.height()).map(count).sum::<usize>()
    });
    assert_eq!(included.await.unwrap(), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b.routes_to(&peer.id), 2, "the honest peer was dropped");
}

/// Catching up over links as slow as Tor: blocks are requested in batches, so the time
/// grows with the number of windows, not with one round trip per block.
#[tokio::test(flavor = "multi_thread")]
async fn catching_up_over_a_slow_link_is_not_one_round_trip_per_block() {
    let p = params();
    let (la, lb) = (ledger(&p), ledger(&p));
    mine_to(&la, seed_owner(), 300).await;
    let a = node(&la, vec![], None).await;
    let real = a.address().unwrap();
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let carried = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = carried.clone();
    let target = (real.host.clone(), real.port);
    tokio::spawn(async move {
        while let Ok((inner, _)) = proxy.accept().await {
            let outer = tokio::net::TcpStream::connect(target.clone())
                .await
                .unwrap();
            let ((ir, iw), (or, ow)) = (inner.into_split(), outer.into_split());
            let delay = Duration::from_millis(250);
            tokio::spawn(delayed(ir, ow, delay, c.clone()));
            tokio::spawn(delayed(or, iw, delay, c.clone()));
        }
    });
    let blocks = height(&la).await;
    let via = PeerAddr { port, ..real };
    let started = Instant::now();
    let b = node(&lb, vec![via], None).await;
    let start = Instant::now();
    while height(&lb).await < blocks {
        if b.synced().await {
            assert_eq!(
                height(&lb).await,
                blocks,
                "called itself synced while behind"
            );
        }
        assert!(
            start.elapsed().as_secs() < 120,
            "timed out at {}",
            height(&lb).await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let took = started.elapsed();
    let rate = blocks as f64 / took.as_secs_f64();
    let carried = carried.load(Relaxed);
    println!(
        "{blocks} blocks over a 500 ms round trip in {took:.1?}: {rate:.0} blocks/s, {carried} bytes relayed"
    );
    until("synced", async || b.synced().await).await;
    // One block per round trip would need at least blocks * 0.5 s.
    assert!(took.as_secs_f64() < blocks as f64 * 0.5 / 4.0);
    drop((a, b));
}

/// The meeting points' introduction, mirrored so a test can play an attacker hosting them.
#[derive(serde::Serialize)]
struct Introduction {
    chain: Hash,
    peers: Vec<PeerAddr>,
}
/// Takes every meeting point of this period and the last, introducing only `peers`. On
/// Tor the publisher heard last is usually the one served, as here.
async fn hold_meetings(chain: Hash, peers: Vec<PeerAddr>) -> Vec<tokio::task::JoinHandle<()>> {
    use frith_node::transport::{MEETING_PERIOD, MEETING_SLOTS};
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let p = now.unwrap().as_secs() / MEETING_PERIOD;
    let bytes = frith_core::encode(&Introduction { chain, peers });
    let mut held = vec![];
    for period in [p, p - 1] {
        for slot in 0..MEETING_SLOTS {
            let mut l = Transport::Loopback
                .host_meeting(&chain, period, slot)
                .await
                .unwrap();
            let bytes = bytes.clone();
            held.push(tokio::spawn(async move {
                while let Some(mut s) = l.next().await {
                    let _ = s.write_all(&(bytes.len() as u32).to_le_bytes()).await;
                    let _ = s.write_all(&bytes).await;
                    let _ = s.shutdown().await;
                }
            }));
        }
    }
    held
}

/// A launch where the attacker runs many nodes on a chain of its own and holds every
/// meeting point. A newcomer with nothing but the network's definition is eclipsed: that
/// is the limit of discovery that trusts no one. One seed address, or the work the
/// network had when the file was made, is enough to reach the real chain or to know it
/// has not. Once the attacker out-mines everyone, its chain replaces the real one for
/// every node, as in any proof-of-work coin.
/// Starts a node on the heap. In debug builds each node start awaited inline keeps a
/// 64 KB future on the test thread's stack, and the launch scenario starts fifteen.
fn start(l: &Handle, cfg: Config) -> std::pin::Pin<Box<dyn Future<Output = Node> + Send>> {
    let l = l.clone();
    Box::pin(async move {
        let t = Transport::Loopback;
        let listener = t.listen("peer").await.unwrap();
        let me = Identity::from_seed(&seed());
        Node::start(l, t, me, Some(listener), cfg).await.unwrap()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launch_crowded_with_attacker_nodes_and_miners() {
    let p = params();
    let chain = p.chain_id();
    // The attacker: ten nodes that never dial out and share one weaker chain.
    let lx = ledger(&p);
    mine(&lx, seed_owner(), 3).await;
    let weak = height(&lx).await;
    let quiet = || Config {
        outbound: 0,
        ..config(vec![], None)
    };
    let mut attackers = vec![];
    for _ in 0..10 {
        attackers.push(start(&lx, quiet()).await);
    }
    let decoys: Vec<PeerAddr> = attackers.iter().map(|a| a.address().unwrap()).collect();
    let _held = hold_meetings(chain, decoys).await;
    // The honest network: three nodes on a heavier chain, linked to each other.
    let lh: Vec<Handle> = (0..3).map(|_| ledger(&p)).collect();
    mine_to(&lh[0], seed_owner(), weak + 12).await;
    let h0 = start(&lh[0], config(vec![], None)).await;
    let seed_addr = h0.address().unwrap();
    let mut honest = vec![h0];
    for l in &lh[1..] {
        honest.push(start(l, config(vec![seed_addr.clone()], None)).await);
    }
    agree(&[&lh[0], &lh[1], &lh[2]]).await;
    let real = height(&lh[0]).await;
    let real_work = lh[0].call(|l| l.chain.tip_work().clone()).await.unwrap();
    let newcomer = async |seeds: Vec<PeerAddr>, min_work| {
        let l = ledger(&p);
        let cfg = Config {
            meetings: true,
            probe: Duration::from_millis(300),
            min_work,
            ..config(seeds, None)
        };
        let n = start(&l, cfg).await;
        (l, n)
    };
    let settle = || tokio::time::sleep(Duration::from_secs(8));

    // One at a time: these attacker nodes are ordinary nodes and would pass on the
    // address of a newcomer that reached the real chain, which a real attacker would not.
    let (l1, n1) = newcomer(vec![], num_bigint::BigUint::ZERO).await;
    settle().await;
    let h1 = height(&l1).await;
    drop(n1);
    let (l3, n3) = newcomer(vec![], real_work).await;
    settle().await;
    let (h3, synced3) = (height(&l3).await, n3.synced().await);
    drop(n3);
    let (l2, n2) = newcomer(vec![seed_addr.clone()], num_bigint::BigUint::ZERO).await;
    settle().await;
    let h2 = height(&l2).await;
    println!("attacker chain {weak}, real chain {real}");
    println!(
        "no seed: height {h1}; one seed: height {h2}; min_work only: height {h3}, synced {synced3}"
    );
    assert_eq!(
        h1, weak,
        "with no seed and every meeting point held, the newcomer is eclipsed"
    );
    assert_eq!(h2, real, "one seed reaches the real chain");
    assert!(
        !synced3,
        "a newcomer given the network's work knows it is not there yet"
    );

    // The attacker gains the majority of mining and publishes a heavier chain.
    mine_to(&lx, seed_owner(), real + 8).await;
    let bridge = start(&lx, config(vec![seed_addr.clone()], None)).await;
    agree(&[&lx, &lh[0], &lh[1], &lh[2], &l2]).await;
    let after = height(&lh[0]).await;
    println!(
        "after the attacker out-mines the network every node follows its chain: height {after}"
    );
    assert!(after >= real + 8);
    drop((attackers, honest, bridge, n2));
}

/// A relay in the middle swaps the dialer's ML-KEM key for its own, so it learns the
/// responder's shared secret, and hands the dialer a fresh encapsulation of its own. With
/// no weaker suite to fall back to and the responder's signature over the original
/// exchange, the dialer refuses, and nothing it sends can be read by the relay.
#[tokio::test]
async fn a_relay_that_substitutes_its_own_key_exchange_is_refused() {
    // The same relay, passing the exchange through untouched, is the control.
    assert!(substituting_relay(false).await);
    assert!(!substituting_relay(true).await);
}
async fn substituting_relay(substitute: bool) -> bool {
    use fips203::{
        ml_kem_1024 as kem,
        traits::{Decaps, Encaps, KeyGen, SerDes},
    };
    let (chain, me) = (Hash([7; 48]), Identity::from_seed(&seed()));
    let id = me.id();
    let (a, mut a2) = tokio::io::duplex(1 << 16);
    let (mut b2, b) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let (mut rx, _, _) = channel::accept(b, &chain, &me).await?;
        rx.receive().await
    });
    let relay = tokio::spawn(async move {
        let mut challenge = [0; 33];
        b2.read_exact(&mut challenge).await?;
        a2.write_all(&challenge).await?;
        let mut hello = vec![0; 48 + 72 + kem::EK_LEN];
        a2.read_exact(&mut hello).await?;
        let theirs: [u8; kem::EK_LEN] = hello[120..].try_into().unwrap();
        let (mine, secret) = kem::KG::try_keygen().unwrap();
        if substitute {
            hello[120..].copy_from_slice(&mine.into_bytes());
        }
        b2.write_all(&hello).await?;
        let mut ct = [0; kem::CT_LEN];
        b2.read_exact(&mut ct).await?;
        // The relay now holds the secret the responder will encrypt under.
        if substitute {
            let _learned = secret
                .try_decaps(&kem::CipherText::try_from_bytes(ct).unwrap())
                .unwrap();
            let (_, own) = kem::EncapsKey::try_from_bytes(theirs)
                .unwrap()
                .try_encaps()
                .unwrap();
            ct = own.into_bytes();
        }
        a2.write_all(&ct).await?;
        tokio::io::copy_bidirectional(&mut a2, &mut b2).await?;
        std::io::Result::Ok(())
    });
    let delivered = match channel::connect(a, &chain, &id, None).await {
        Ok((_rx, mut tx)) => {
            tx.send(b"pay").await.unwrap();
            server.await.unwrap().is_ok_and(|m| m == b"pay")
        }
        Err(_) => {
            assert!(server.await.unwrap().is_err());
            false
        }
    };
    relay.abort();
    delivered
}

/// Makes a node reachable the way an onion service is: the node only ever dials out, to a
/// rendezvous it shares with its callers, and nobody can connect to it directly. Returns
/// the address callers use.
async fn only_through_rendezvous(local: u16) -> u16 {
    let bind = || tokio::net::TcpListener::bind("127.0.0.1:0");
    let (callers, node_side) = (bind().await.unwrap(), bind().await.unwrap());
    let port = callers.local_addr().unwrap().port();
    let meet = node_side.local_addr().unwrap();
    tokio::spawn(async move {
        // The node's side: waiting connections it opened itself, each used by one caller.
        let wait = async || tokio::net::TcpStream::connect(meet).await.unwrap();
        let mut waiting = wait().await;
        loop {
            let mut ready = [0];
            if waiting.read_exact(&mut ready).await.is_err() {
                return;
            }
            let mut used = std::mem::replace(&mut waiting, wait().await);
            tokio::spawn(async move {
                if let Ok(mut me) = tokio::net::TcpStream::connect(("127.0.0.1", local)).await {
                    let _ = tokio::io::copy_bidirectional(&mut used, &mut me).await;
                }
            });
        }
    });
    tokio::spawn(async move {
        while let Ok((mut caller, _)) = callers.accept().await {
            let Ok((mut node, _)) = node_side.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if node.write_all(&[1]).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut caller, &mut node).await;
                }
            });
        }
    });
    port
}
#[tokio::test(flavor = "multi_thread")]
async fn a_network_entirely_behind_nat_works() {
    let p = params();
    let mut nodes: Vec<(Handle, Node)> = vec![];
    for _ in 0..16 {
        let l = ledger(&p);
        let t = Transport::Loopback;
        let mut listener = t.listen("peer").await.unwrap();
        listener.port = only_through_rendezvous(listener.port).await;
        // Everyone knows only the node that came just before.
        let known = nodes.last().map(|(_, n)| n.address().unwrap());
        let me = Identity::from_seed(&seed());
        let cfg = Config {
            outbound: 4,
            routes: 1,
            ..config(known.into_iter().collect(), None)
        };
        let n = Node::start(l.clone(), t, me, Some(listener), cfg)
            .await
            .unwrap();
        nodes.push((l, n));
    }
    let ledgers: Vec<&Handle> = nodes.iter().map(|(l, _)| l).collect();
    mine(ledgers[3], seed_owner(), 5).await;
    agree(&ledgers).await;
    mine(ledgers[12], seed_owner(), 5).await;
    agree(&ledgers).await;
    until("every node has several peers", async || {
        nodes.iter().all(|(_, n)| n.peers() >= 3)
    })
    .await;
}
/// An address that stays the same while the node behind it stops and returns, as an onion
/// address does. `local` is the port the node listens on now, or 0 while it is stopped.
async fn lasting_address(local: Arc<AtomicUsize>) -> u16 {
    let callers = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = callers.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut caller, _)) = callers.accept().await {
            let now = local.load(Relaxed) as u16;
            tokio::spawn(async move {
                if now != 0
                    && let Ok(mut me) = tokio::net::TcpStream::connect(("127.0.0.1", now)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut caller, &mut me).await;
                }
            });
        }
    });
    port
}
/// Nodes keep stopping and returning while blocks are mined, each with the identity,
/// address, address book and seeds it had before.
#[tokio::test(flavor = "multi_thread")]
async fn the_chain_advances_through_constant_churn() {
    const NODES: usize = 14;
    let p = params();
    let dir = std::env::temp_dir().join(format!("frith-churn-{:?}", seed().key()[0]));
    std::fs::create_dir_all(&dir).unwrap();
    let ledgers: Vec<Handle> = (0..NODES).map(|_| ledger(&p)).collect();
    let mut places = vec![];
    for _ in 0..NODES {
        let local = Arc::new(AtomicUsize::new(0));
        let port = lasting_address(local.clone()).await;
        places.push((local, port, Identity::from_seed(&seed())));
    }
    let seeds: Vec<PeerAddr> = places[..3]
        .iter()
        .map(|(_, port, me)| PeerAddr {
            host: "127.0.0.1".into(),
            port: *port,
            id: me.id(),
        })
        .collect();
    let begin = async |i: usize| {
        let t = Transport::Loopback;
        let mut listener = t.listen("peer").await.unwrap();
        let (local, port, me) = &places[i];
        local.store(usize::from(listener.port), Relaxed);
        listener.port = *port;
        let cfg = Config {
            outbound: 4,
            routes: 1,
            ..config(seeds.clone(), Some(dir.join(format!("{i}.bin"))))
        };
        Node::start(ledgers[i].clone(), t, me.clone(), Some(listener), cfg)
            .await
            .unwrap()
    };
    let mut nodes = vec![];
    for i in 0..NODES {
        nodes.push(Some(begin(i).await));
    }
    until("all linked", async || {
        nodes.iter().flatten().all(|n| n.peers() >= 2)
    })
    .await;
    let work = async |l: &Handle| l.call(|l| l.chain.tip_work().clone()).await.unwrap();
    let mut most = work(&ledgers[0]).await;
    for round in 0..NODES * 2 {
        // Three nodes at a time are away, the seeds included.
        let away = [0, 1, 2].map(|k| (round * 5 + k) % NODES);
        for i in away {
            nodes[i] = None;
            places[i].0.store(0, Relaxed);
        }
        // A node that is still behind mines blocks that lose. Every other round it first gets
        // all that the nodes present have, and its blocks must then add to that.
        let miner = &ledgers[(round * 5 + 3) % NODES];
        if round % 2 == 1 {
            let mut best = work(miner).await;
            for i in (0..NODES).filter(|i| !away.contains(i)) {
                best = best.max(work(&ledgers[i]).await);
            }
            until("a node that was away catches up", async || {
                work(miner).await >= best
            })
            .await;
            mine(miner, seed_owner(), 2).await;
            assert!(work(miner).await > best);
        } else {
            mine(miner, seed_owner(), 2).await;
        }
        most = most.max(work(miner).await);
        for i in away {
            nodes[i] = Some(begin(i).await);
        }
    }
    // Two branches with equal work stay level until the next block decides, but every node
    // must have all the work there is.
    mine(&ledgers[0], seed_owner(), 5).await;
    let all: Vec<&Handle> = ledgers.iter().collect();
    until("the same work everywhere", async || {
        let mut works = HashSet::new();
        for l in &all {
            works.insert(work(l).await);
        }
        works.len() == 1
    })
    .await;
    mine(&ledgers[0], seed_owner(), 1).await;
    agree(&all).await;
    let kept = work(&ledgers[0]).await;
    assert!(kept > most, "the best chain any node had is never lost");
    // The last nodes back may still be linking their second peer.
    until("every node keeps two peers", async || {
        nodes.iter().flatten().all(|n| n.peers() >= 2)
    })
    .await;
    drop(nodes);
    let _ = std::fs::remove_dir_all(dir);
}
