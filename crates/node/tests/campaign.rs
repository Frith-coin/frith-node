//! Generated attack campaign against a live node's peer protocol.
//!
//! Each case opens its own connection to the node and sends something hostile: undecodable
//! or unknown messages, truncated or padded encodings, oversized lists, unrequested blocks,
//! addresses or advertisements, invalid transactions, floods and bad handshakes. The node
//! must drop the link when the case is misbehaviour, keep it when the message is harmless,
//! never panic, and keep its chain.
//!
//! The default run takes every 23rd case. The full campaign:
//! `FRITH_CAMPAIGN=full cargo test --release -p frith-node --test campaign -- --nocapture`
use frith_core::{
    Hash,
    chain::Chain,
    decode, encode,
    params::{Params, Pow},
    tx::{Sealed, Tx},
    wallet::Secrets,
};
use frith_node::{
    channel::{self, Identity},
    ledger::Handle,
    mining::{Memory, Miner},
    p2p::{Config, Node},
    transport::{PeerAddr, Stream, Transport},
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod wire;
use wire::Message;

static PANICS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Expect {
    Dropped,
    Kept,
}
#[derive(Clone)]
enum Step {
    /// Raw message bytes, sent through the encrypted channel.
    Bytes(Vec<u8>),
    Message(Message),
    /// This many pings, as fast as possible.
    Flood(usize),
}
impl Clone for Message {
    fn clone(&self) -> Self {
        decode(&encode(self)).expect("round trip")
    }
}
enum Attack {
    Session(Vec<Step>),
    /// Handshake for another network.
    Network(Hash),
    /// Raw bytes in place of the dialer's handshake message.
    Handshake(Vec<u8>),
}
struct Case {
    family: &'static str,
    expect: Expect,
    attack: Attack,
}

fn config() -> Config {
    Config {
        outbound: 8,
        routes: 1,
        interval: Duration::from_millis(30),
        handshake: Duration::from_secs(5),
        embargo: Duration::from_millis(400),
        book: None,
        bootstrap: vec![],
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
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}
fn probe() -> Hash {
    frith_core::hash("campaign probe", &[])
}
fn h(k: u64) -> Hash {
    frith_core::hash("campaign", &[&k.to_le_bytes()])
}
fn header(k: u64) -> frith_core::tx::Header {
    frith_core::tx::Header {
        version: 0,
        chain: h(k),
        prev: h(k + 1),
        height: k,
        lane: 0,
        time: 0,
        target: [0; 32],
        body: h(k),
        notes: h(k),
        nonce: k,
    }
}
fn addr(k: u64) -> PeerAddr {
    PeerAddr {
        host: "127.0.0.1".into(),
        port: 1 + (k % 60_000) as u16,
        id: h(k),
    }
}
/// A transaction of the right shape whose contents are made up.
fn junk_tx(k: u64, anchor: Option<Hash>) -> Tx {
    let sealed = || Sealed {
        kem: bytes(k, frith_core::tx::KEM_LEN),
        body: bytes(k + 1, frith_core::tx::BODY_LEN),
    };
    Tx {
        anchor: anchor.unwrap_or(h(k)),
        nullifiers: [h(k + 1), h(k + 2)],
        outputs: vec![h(k + 3), h(k + 4)],
        fee: k,
        sealed: vec![sealed(), sealed()],
        seal: Hash::ZERO,
        publish: vec![],
        proof: bytes(k + 2, 64 + (k as usize % 200)),
        signer: bytes(k + 3, frith_core::tx::SIGNER_LEN),
        signature: bytes(k + 4, frith_core::tx::SIGNATURE_LEN),
    }
}
/// Valid messages of every kind with a payload, for truncation and padding.
fn samples(block: &[u8]) -> Vec<Message> {
    vec![
        Message::Hello {
            work: vec![1; 32],
            listen: Some(addr(1)),
        },
        Message::GetBlocks((0..10).map(h).collect()),
        Message::Headers((0..10).map(header).collect()),
        Message::Tip(h(1)),
        Message::GetBlock(h(2)),
        Message::Block(block.to_vec()),
        Message::NoBlock(h(3)),
        Message::HaveTx(h(4)),
        Message::GetTx(h(5)),
        Message::Tx(encode(&junk_tx(1, None))),
        Message::Stem(encode(&junk_tx(2, None))),
        Message::Peers((0..3).map(addr).collect()),
        Message::Adverts(vec![bytes(1, 50), bytes(2, 50)]),
        Message::Advert(bytes(3, 100)),
        Message::GetBatch((0..10).map(h).collect()),
        Message::Compact(bytes(4, 100)),
        Message::GetBlockTxs(h(6), vec![0, 1, 2]),
        Message::BlockTxs(h(7), vec![bytes(5, 50), bytes(6, 50)]),
    ]
}

fn cases(block: &[u8], live: Hash) -> Vec<Case> {
    use Expect::*;
    let mut v = vec![];
    let mut add = |family, expect, steps: Vec<Step>| {
        v.push(Case {
            family,
            expect,
            attack: Attack::Session(steps),
        })
    };
    let mut k = 0u64;
    let mut made = 0;
    while made < 400 {
        k += 1;
        let b = bytes(k, 1 + (k as usize * 7) % 400);
        if decode::<Message>(&b).is_none() {
            add("undecodable message", Dropped, vec![Step::Bytes(b)]);
            made += 1;
        }
    }
    // The last kind there is.
    let last = encode(&Message::Noise)[0];
    for kind in last + 1..=255 {
        let mut b = vec![kind];
        if kind >= 0x80 {
            b.push(1);
        }
        b.extend(bytes(u64::from(kind), 40));
        add("unknown message kind", Dropped, vec![Step::Bytes(b)]);
    }
    for m in samples(block) {
        let full = encode(&m);
        let step = (full.len() / 20).max(1);
        for len in (0..full.len()).step_by(step) {
            add(
                "truncated message",
                Dropped,
                vec![Step::Bytes(full[..len].to_vec())],
            );
        }
        for extra in 1..=8 {
            let mut b = full.clone();
            b.extend(bytes(extra, extra as usize));
            add("trailing bytes", Dropped, vec![Step::Bytes(b)]);
        }
    }
    for len in 65..=200 {
        add(
            "hello: oversized work",
            Dropped,
            vec![Step::Message(Message::Hello {
                work: vec![0xff; len],
                listen: None,
            })],
        );
    }
    for k in 0..50 {
        add(
            "hello: claims more work or an address",
            Kept,
            vec![Step::Message(Message::Hello {
                work: bytes(k, 1 + k as usize % 64),
                listen: (k % 2 == 0).then(|| addr(k)),
            })],
        );
    }
    for len in (101..=300).step_by(4) {
        add(
            "block locator too long",
            Dropped,
            vec![Step::Message(Message::GetBlocks((0..len).map(h).collect()))],
        );
    }
    for len in (501..=700).step_by(10) {
        add(
            "block list too long",
            Dropped,
            vec![Step::Message(Message::Headers(
                (0..len).map(header).collect(),
            ))],
        );
    }
    for k in 0..50usize {
        let mut b = block.to_vec();
        if k > 0 {
            let at = (k * 7919) % b.len();
            b[at] ^= 1;
        }
        add(
            "unrequested block",
            Dropped,
            vec![Step::Message(Message::Block(b))],
        );
    }
    for k in 0..100 {
        // Refused before any proof work; honest peers send these when a transaction goes
        // stale in transit, so the link stays.
        add(
            "stale transaction",
            Kept,
            vec![Step::Message(Message::Tx(encode(&junk_tx(k, None))))],
        );
        add(
            "stale transaction on the private path",
            Kept,
            vec![Step::Message(Message::Stem(encode(&junk_tx(
                k + 1000,
                None,
            ))))],
        );
        // Current anchor, so the signature and proof checks are reached.
        add(
            "invalid transaction",
            Dropped,
            vec![Step::Message(Message::Tx(encode(&junk_tx(
                k + 2000,
                Some(live),
            ))))],
        );
        add(
            "invalid transaction on the private path",
            Dropped,
            vec![Step::Message(Message::Stem(encode(&junk_tx(
                k + 3000,
                Some(live),
            ))))],
        );
    }
    for k in 0..50 {
        add(
            "undecodable transaction",
            Dropped,
            vec![Step::Message(Message::Tx(bytes(k, 10 + k as usize * 13)))],
        );
    }
    for len in 0..=40 {
        add(
            "unrequested address list",
            Dropped,
            vec![Step::Message(Message::Peers((0..len).map(addr).collect()))],
        );
    }
    for len in 0..20 {
        add(
            "unrequested advertisements",
            Dropped,
            vec![Step::Message(Message::Adverts(
                (0..len).map(|i| bytes(i, 40)).collect(),
            ))],
        );
    }
    for k in 0..50 {
        add(
            "malformed advertisement",
            Dropped,
            vec![Step::Message(Message::Advert(bytes(
                k,
                1 + k as usize * 11,
            )))],
        );
    }
    for n in [600, 800, 1_000, 2_000, 3_000, 5_000] {
        add("message flood", Dropped, vec![Step::Flood(n)]);
    }
    for n in [1, 10, 100, 300] {
        add("steady messages", Kept, vec![Step::Flood(n)]);
    }
    for k in 0..50 {
        add(
            "requests for unknown data",
            Kept,
            vec![
                Step::Message(Message::GetBlock(h(k))),
                Step::Message(Message::GetTx(h(k))),
                Step::Message(Message::HaveTx(h(k))),
                Step::Message(Message::NoBlock(h(k))),
                Step::Message(Message::Tip(h(k))),
            ],
        );
    }
    for k in 0..20 {
        add(
            "address and advertisement requests",
            Kept,
            vec![
                Step::Message(Message::GetPeers),
                Step::Message(Message::GetAdverts),
                Step::Message(Message::Pong),
                Step::Message(Message::GetBlocks((0..k).map(h).collect())),
            ],
        );
    }
    for bit in 0..384 {
        let mut c = Hash::ZERO;
        c.0[bit / 8] = 1 << (bit % 8);
        v.push(Case {
            family: "handshake for another network",
            expect: Dropped,
            attack: Attack::Network(c),
        });
    }
    for k in 0..100u64 {
        v.push(Case {
            family: "garbage handshake",
            expect: Dropped,
            attack: Attack::Handshake(bytes(k, 1 + (k as usize * 37) % 2000)),
        });
    }
    v
}

/// Sends `steps`, then a request only this probe makes, and reports whether the node
/// answered it or dropped the link.
async fn session(at: &PeerAddr, chain: &Hash, steps: Vec<Step>) -> Option<Expect> {
    let s = Transport::Loopback.dial(&at.host, at.port).await.ok()?;
    let (mut rx, mut tx) = channel::connect(s, chain, &at.id, None).await.ok()?;
    let reader = tokio::spawn(async move {
        loop {
            match rx.receive().await {
                Err(_) => return Expect::Dropped,
                Ok(m) if matches!(decode::<Message>(&m), Some(Message::NoBlock(id)) if id == probe()) =>
                {
                    return Expect::Kept;
                }
                Ok(_) => {}
            }
        }
    });
    let sent = async {
        for step in steps {
            match step {
                Step::Bytes(b) => tx.send(&b).await?,
                Step::Message(m) => tx.send(&encode(&m)).await?,
                Step::Flood(n) => {
                    for _ in 0..n {
                        tx.send(&encode(&Message::Ping)).await?;
                    }
                }
            }
        }
        // Lets the node act on what it received before the probe.
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(&encode(&Message::GetBlock(probe()))).await
    };
    let _ = sent.await;
    let r = tokio::time::timeout(Duration::from_secs(5), reader).await;
    r.ok().and_then(|r| r.ok())
}
/// Handshake attacks: the node must refuse them.
async fn handshake(at: &PeerAddr, attack: Attack) -> Option<Expect> {
    let s: Stream = Transport::Loopback.dial(&at.host, at.port).await.ok()?;
    match attack {
        Attack::Network(other) => {
            let link = channel::connect(s, &other, &at.id, None);
            let r = tokio::time::timeout(Duration::from_secs(5), link).await;
            Some(match r {
                Ok(Ok(_)) => Expect::Kept,
                _ => Expect::Dropped,
            })
        }
        Attack::Handshake(junk) => {
            let mut s = s;
            let mut challenge = [0; 33];
            s.read_exact(&mut challenge).await.ok()?;
            let _ = s.write_all(&junk).await;
            let _ = s.flush().await;
            // The node must not answer with a key exchange: it waits, then closes.
            let mut reply = [0; 1];
            let r = tokio::time::timeout(Duration::from_secs(8), s.read(&mut reply)).await;
            Some(match r {
                Ok(Ok(0) | Err(_)) | Err(_) => Expect::Dropped,
                Ok(Ok(_)) => Expect::Kept,
            })
        }
        Attack::Session(_) => unreachable!(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_generated_network_attack_is_handled() {
    let full = std::env::var("FRITH_CAMPAIGN").is_ok_and(|v| v == "full");
    let step = if full { 1 } else { 23 };
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICS.fetch_add(1, Ordering::SeqCst);
        hook(info);
    }));
    let owner = || Secrets::generate().address().unwrap().owner;
    let p = Params {
        maturity: 2,
        ..Params::test([owner(), owner(), owner()])
    };
    let pc = p.clone();
    let ledger = Handle::start(move || Chain::memory(pc)).unwrap();
    let t = Transport::Loopback;
    let listener = t.listen("peer").await.unwrap();
    let me = Identity::from_seed(&Secrets::generate().view);
    let node = Node::start(ledger.clone(), t, me, Some(listener), config())
        .await
        .unwrap();
    let at = node.address().unwrap();
    let miner = Miner::start(&ledger, Pow::Test, owner(), &[0, 1], Memory::default());
    while ledger.call(|l| l.chain.height()).await.unwrap() < 5 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::task::spawn_blocking(move || drop(miner))
        .await
        .unwrap();
    let tip = ledger.call(|l| l.chain.tip()).await.unwrap();
    let block = ledger
        .call(move |l| encode(&l.chain.block(&tip).unwrap().unwrap()))
        .await
        .unwrap();
    let chain = p.chain_id();
    let live = ledger
        .call(|l| frith_core::digest_bytes(&l.chain.state.tree.root()))
        .await
        .unwrap();
    let all = cases(&block, live);
    let mut report: BTreeMap<&str, BTreeMap<String, usize>> = BTreeMap::new();
    let (mut ran, mut failures) = (0, vec![]);
    for (i, case) in all.into_iter().enumerate().filter(|(i, _)| i % step == 0) {
        ran += 1;
        let (family, expect) = (case.family, case.expect);
        let got = match case.attack {
            Attack::Session(steps) => session(&at, &chain, steps).await,
            other => handshake(&at, other).await,
        };
        let label = match got {
            Some(g) if g == expect => format!("{g:?} as expected"),
            Some(g) => format!("{g:?}, expected {expect:?}"),
            None => "no answer".into(),
        };
        if got != Some(expect) {
            failures.push(format!("case {i} ({family}): {label}"));
        }
        *report.entry(family).or_default().entry(label).or_default() += 1;
    }
    // The node is unharmed: same chain, and an honest peer still gets a normal session.
    assert_eq!(ledger.call(|l| l.chain.tip()).await.unwrap(), tip);
    let healthy = session(&at, &chain, vec![Step::Message(Message::GetPeers)]).await;
    println!("{ran} network cases run\n");
    for (family, results) in &report {
        let n: usize = results.values().sum();
        let list: Vec<String> = results.iter().map(|(r, k)| format!("{r} {k}")).collect();
        println!("| {family} | {n} | {} |", list.join(", "));
    }
    assert_eq!(
        healthy,
        Some(Expect::Kept),
        "the node stopped serving peers"
    );
    assert_eq!(PANICS.load(Ordering::SeqCst), 0, "the node panicked");
    assert!(failures.is_empty(), "{failures:#?}");
    drop(node);
}
