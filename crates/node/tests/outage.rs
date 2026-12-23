//! Network outages, in a test program of their own: the outage switch is process-wide.
use frith_core::{
    Hash,
    chain::Chain,
    params::{Params, Pow},
    wallet::Secrets,
};
use frith_node::{
    channel::Identity,
    ledger::Handle,
    mining::{Memory, Miner},
    p2p::{Config, Node},
    transport::{PeerAddr, Transport, loopback_outage},
};
use std::time::{Duration, Instant};

fn owner() -> Hash {
    Secrets::generate().address().unwrap().owner
}
fn ledger(p: &Params) -> Handle {
    let p = p.clone();
    Handle::start(move || Chain::memory(p)).unwrap()
}
fn config(bootstrap: Vec<PeerAddr>) -> Config {
    Config {
        outbound: 8,
        routes: 2,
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
    let t = Transport::Loopback;
    let listener = t.listen("peer").await.unwrap();
    let me = Identity::from_seed(&Secrets::generate().view);
    Node::start(l.clone(), t, me, Some(listener), config(bootstrap))
        .await
        .unwrap()
}
async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let start = Instant::now();
    while !f().await {
        assert!(start.elapsed().as_secs() < 60, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
async fn height(l: &Handle) -> u64 {
    l.call(|l| l.chain.height()).await.unwrap()
}
async fn mine(l: &Handle, blocks: u64) {
    let goal = height(l).await + blocks;
    let m = Miner::start(l, Pow::Test, owner(), &[0, 1], Memory::default());
    until("mining", async || height(l).await >= goal).await;
    tokio::task::spawn_blocking(move || drop(m)).await.unwrap();
}
/// Waits for one tip everywhere, or panics with each node's height, work and tip.
async fn agree_within(nodes: &[&Handle], seconds: u64) -> bool {
    let start = Instant::now();
    loop {
        let mut tips = vec![];
        for n in nodes {
            let s = n.call(|l| (l.chain.height(), l.chain.tip_work().clone(), l.chain.tip()));
            tips.push(s.await.unwrap());
        }
        if tips.iter().all(|t| t.2 == tips[0].2) {
            return true;
        }
        if start.elapsed().as_secs() > seconds {
            eprintln!("no agreement yet: {tips:?}");
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
async fn agree(nodes: &[&Handle]) {
    assert!(agree_within(nodes, 30).await, "no agreement");
}

/// Every link drops and nothing can connect for a while, as when Tor goes down. Both
/// sides keep mining apart. When the network returns, the nodes find each other again
/// on their own and settle on the branch with the most work.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_recover_from_repeated_network_outages() {
    let p = Params {
        maturity: 2,
        ..Params::test([owner(), owner(), owner()])
    };
    let (la, lb, lc) = (ledger(&p), ledger(&p), ledger(&p));
    let a = node(&la, vec![]).await;
    let _b = node(&lb, vec![a.address().unwrap()]).await;
    let c = node(&lc, vec![a.address().unwrap()]).await;
    mine(&la, 3).await;
    agree(&[&la, &lb, &lc]).await;
    for round in 0..3 {
        loopback_outage(true);
        mine(&la, 6).await;
        mine(&lb, 2).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        // The miner can overshoot, so either side may hold more work.
        let mut sides = vec![];
        for l in [&la, &lb] {
            sides.push(
                l.call(|l| (l.chain.tip_work().clone(), l.chain.tip()))
                    .await
                    .unwrap(),
            );
        }
        assert_ne!(sides[0].1, sides[1].1, "round {round}: a link survived");
        loopback_outage(false);
        // A miner can land one last block as it stops, so the sides may tie; equal
        // work rightly keeps each node on the branch it saw first. A new block from
        // the third node, once linked again, settles it.
        until("links back", async || c.connections() > 0).await;
        // Unit-test blocks all carry equal work, so a new block can tie again.
        let mut settled = false;
        for _ in 0..5 {
            mine(&lc, 1).await;
            if agree_within(&[&la, &lb, &lc], 10).await {
                settled = true;
                break;
            }
        }
        assert!(settled, "round {round}: the nodes never agreed");
        let work = lc.call(|l| l.chain.tip_work().clone()).await.unwrap();
        let heaviest = sides.into_iter().map(|s| s.0).max().unwrap();
        assert!(work >= heaviest, "round {round}");
    }
    // After the outages the nodes still relay new blocks to each other.
    mine(&lc, 2).await;
    agree(&[&la, &lb, &lc]).await;
}
