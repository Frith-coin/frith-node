//! What someone watching a computer's connection sees, such as an Internet provider: how
//! many bytes go each way and when. Every link of the watched node runs through a counter.
use frith_core::{
    Hash,
    chain::Chain,
    decode, encode,
    params::{COIN, Params, Pow},
    tx::Tx,
    wallet::{Address, Secrets},
};
use frith_node::{
    channel::{self, Identity},
    ledger::Handle,
    mining::{
        Job, Memory, Message, Miner, Scheme, Terms, Worker, WorkerStats, beat, beat_size, split_pps,
    },
    p2p::{Config, Node, STEM_SIZE},
    registry::{self, Policy, SignedPolicy},
    transport::{PeerAddr, Transport},
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
};

/// Moment, whether sent by the watched computer, and size of every piece of traffic.
type Seen = Arc<Mutex<Vec<(Instant, bool, usize)>>>;

async fn copy(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, up: bool, seen: Seen) {
    let mut buffer = vec![0; 1 << 16];
    while let Ok(n @ 1..) = from.read(&mut buffer).await {
        seen.lock().unwrap().push((Instant::now(), up, n));
        if to.write_all(&buffer[..n]).await.is_err() {
            break;
        }
    }
}
/// A port that leads to `to` and records what passes.
async fn watched(to: u16, seen: &Seen) -> u16 {
    let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = entry.local_addr().unwrap().port();
    let seen = seen.clone();
    tokio::spawn(async move {
        while let Ok((near, _)) = entry.accept().await {
            let Ok(far) = TcpStream::connect(("127.0.0.1", to)).await else {
                continue;
            };
            let ((nr, nw), (fr, fw)) = (near.into_split(), far.into_split());
            tokio::spawn(copy(nr, fw, true, seen.clone()));
            tokio::spawn(copy(fr, nw, false, seen.clone()));
        }
    });
    port
}
/// Sizes of the bursts in one direction, split where nothing passed for a while.
fn bursts(seen: &Seen, up: bool) -> Vec<usize> {
    const GAP: Duration = Duration::from_millis(60);
    let (mut out, mut last) = (vec![], None::<Instant>);
    for (t, _, n) in seen.lock().unwrap().iter().filter(|s| s.1 == up) {
        match last {
            Some(l) if *t - l < GAP => *out.last_mut().unwrap() += n,
            _ => out.push(*n),
        }
        last = Some(*t);
    }
    out
}
fn total(seen: &Seen, up: bool) -> usize {
    let seen = seen.lock().unwrap();
    seen.iter().filter(|s| s.1 == up).map(|s| s.2).sum()
}
fn params() -> Params {
    let owner = || Secrets::generate().address().unwrap().owner;
    Params {
        maturity: 2,
        ..Params::test([owner(), owner(), owner()])
    }
}
fn identity() -> Identity {
    Identity::from_seed(&Secrets::generate().view)
}
fn config(bootstrap: Vec<PeerAddr>, cover: Duration) -> Config {
    Config {
        outbound: 8,
        routes: 2,
        // Quiet enough that the bursts stand apart from the links' own small messages.
        interval: Duration::from_millis(400),
        handshake: Duration::from_secs(5),
        embargo: Duration::from_secs(3),
        book: None,
        bootstrap,
        meetings: false,
        min_work: num_bigint::BigUint::ZERO,
        fresh: Duration::from_secs(1800),
        search: Duration::from_secs(60),
        registry: None,
        stamp_bits: 4,
        puzzle_bits: 12,
        probe: Duration::ZERO,
        cover,
        light: false,
    }
}
async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let start = Instant::now();
    while !f().await {
        assert!(start.elapsed().as_secs() < 60, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
/// Four nodes with one chain. The last one is watched, and its wallet has coins.
struct Net {
    ledgers: Vec<Handle>,
    nodes: Vec<Node>,
    watched: Node,
    seen: Seen,
    to: Address,
}
async fn network(cover: Duration) -> Net {
    let p = params();
    let secrets = Secrets::generate();
    let owner = secrets.address().unwrap().owner;
    let open = || {
        let p = p.clone();
        Handle::start(move || Chain::memory(p)).unwrap()
    };
    let ledgers: Vec<Handle> = (0..4).map(|_| open()).collect();
    for l in [&ledgers[0], &ledgers[3]] {
        let s = secrets.clone();
        l.call(move |l| l.open_wallet(s).map(drop))
            .await
            .unwrap()
            .unwrap();
    }
    let m = Miner::start(&ledgers[0], Pow::Test, owner, &[0], Memory::default());
    until("mining", async || {
        ledgers[0].call(|l| l.chain.height()).await.unwrap() >= 12
    })
    .await;
    tokio::task::spawn_blocking(move || drop(m)).await.unwrap();

    let (mut nodes, mut first) = (vec![], vec![]);
    let seen = Seen::default();
    let mut through = vec![];
    for l in &ledgers[..3] {
        let listener = Transport::Loopback.listen("peer").await.unwrap();
        let cfg = config(first.clone(), Duration::ZERO);
        let n = Node::start(
            l.clone(),
            Transport::Loopback,
            identity(),
            Some(listener),
            cfg,
        );
        let n = n.await.unwrap();
        let at = n.address().unwrap();
        let port = watched(at.port, &seen).await;
        through.push(PeerAddr { port, ..at.clone() });
        first.push(at);
        nodes.push(n);
    }
    let watched = Node::start(
        ledgers[3].clone(),
        Transport::Loopback,
        identity(),
        None,
        config(through, cover),
    );
    let watched = watched.await.unwrap();
    until("links", async || watched.connections() >= 6).await;
    let tip = ledgers[0].call(|l| l.chain.tip()).await.unwrap();
    for l in &ledgers {
        until("same chain", async || {
            l.call(|l| l.chain.tip()).await.unwrap() == tip
        })
        .await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    seen.lock().unwrap().clear();
    Net {
        ledgers,
        nodes,
        watched,
        seen,
        to: Secrets::generate().address().unwrap(),
    }
}
async fn payment(l: &Handle, to: &Address) -> (Tx, usize) {
    let to = to.clone();
    let tx = l.call(move |l| l.create(&to, COIN, 10));
    let tx = tx.await.unwrap().unwrap();
    let size = encode(&tx).len();
    (tx, size)
}
async fn public_everywhere(net: &Net, id: Hash) {
    for l in &net.ledgers {
        until("the payment spreads", async || {
            l.call(move |l| l.is_public(&id)).await.unwrap()
        })
        .await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
}
/// Room for the small messages that links exchange all the time.
const CHATTER: usize = 8_000;

#[tokio::test(flavor = "multi_thread")]
async fn a_payment_leaves_like_a_decoy_and_comes_back_like_anyone_elses() {
    let net = network(Duration::ZERO).await;
    let (tx, size) = payment(&net.ledgers[3], &net.to).await;
    let id = net.watched.submit(tx).await.unwrap().unwrap();
    public_everywhere(&net, id).await;
    let paid: Vec<usize> = bursts(&net.seen, true)
        .into_iter()
        .filter(|n| *n > STEM_SIZE / 2)
        .collect();
    let back = total(&net.seen, false);
    println!("payment of {size} bytes: sent in bursts of {paid:?}, {back} bytes received");
    // The sender asked for its own payment once others announced it, once.
    assert!((size..size + size / 2).contains(&back), "{back}");
    assert_eq!(paid.len(), 1);
    assert!((STEM_SIZE..STEM_SIZE + CHATTER).contains(&paid[0]));

    let quiet = network(Duration::from_millis(1500)).await;
    tokio::time::sleep(Duration::from_secs(15)).await;
    let decoys: Vec<usize> = bursts(&quiet.seen, true)
        .into_iter()
        .filter(|n| *n > STEM_SIZE / 2)
        .collect();
    println!("decoys: bursts of {decoys:?}");
    assert!(!decoys.is_empty());
    for d in &decoys {
        // Two decoys may fall together.
        let many = (d + STEM_SIZE / 2) / STEM_SIZE;
        assert!((many * STEM_SIZE..many * STEM_SIZE + CHATTER).contains(d));
    }
    assert!(
        total(&quiet.seen, false) < size / 2,
        "decoys are not answered"
    );
    assert_eq!(quiet.nodes.len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn each_transaction_is_fetched_once() {
    let net = network(Duration::ZERO).await;
    let (tx, size) = payment(&net.ledgers[0], &net.to).await;
    let id = net.nodes[0].submit(tx).await.unwrap().unwrap();
    public_everywhere(&net, id).await;
    let received = total(&net.seen, false);
    println!("a relayed payment of {size} bytes cost {received} bytes received");
    assert!((size..size + size / 2).contains(&received));
}

/// Traffic of one worker for `time`: bytes sent and received, and shares found. The pool
/// only counts; `bits` sets how rare shares are, like a slower or faster miner.
async fn worker_traffic(bits: u32, time: Duration) -> (usize, usize, usize) {
    let p = params();
    let l = {
        let p = p.clone();
        Handle::start(move || Chain::memory(p)).unwrap()
    };
    let me = identity();
    let terms = Terms {
        operator: Hash([5; 48]),
        fee_ppm: 10_000,
        window: 200,
        ease: 0,
        scheme: Scheme::PpsPlus,
    };
    let policy = Policy {
        chain: p.chain_id(),
        pool: me.id(),
        terms: terms.clone(),
        version: 1,
        from: registry::now(),
        until: registry::now() + registry::POLICY_LIFE,
        next: None,
    };
    let mut listener = Transport::Loopback.listen("pool").await.unwrap();
    let seen = Seen::default();
    let port = watched(listener.port, &seen).await;
    let (chain, pool) = (p.chain_id(), me.id());
    let shares = Arc::new(Mutex::new(0));
    let count = shares.clone();
    let cleared = seen.clone();
    tokio::spawn(async move {
        let s = listener.next().await.unwrap();
        let (mut rx, mut tx, _) = channel::accept(s, &chain, &me).await?;
        let Some(Message::Join { owner, .. }) = decode(&rx.receive().await?) else {
            panic!("expected join");
        };
        let welcome = Message::Welcome {
            policy: Box::new(SignedPolicy::new(policy, &me)),
            prefix: 7 << 8,
            servers: vec![],
        };
        tx.send(&encode(&welcome)).await?;
        let (owed, weights) = (vec![(owner, 1_000)], vec![(owner, 1)]);
        let (o, w, t) = (owed.clone(), weights.clone(), terms.clone());
        let block = l.call(move |l| {
            let subsidy = l.chain.params().subsidy(l.chain.height() + 1);
            l.template(0, &|r| split_pps(&t, &o, &w, subsidy, r))
        });
        let (block, seed) = block.await.unwrap().unwrap();
        let mut header = block.header.clone();
        header.target = [0; 32];
        header.target[(bits / 8) as usize] = 0xff >> (bits % 8);
        let job = Job {
            number: 1,
            seed,
            share: header.target,
            header: header.clone(),
            payouts: block.payouts.clone(),
            txs: vec![],
            weights,
            owed,
            credited: vec![(owner, 1_000)],
            settled: 0,
            targets: vec![header.target; 3],
        };
        tx.send(&encode(&Message::Job(Box::new(job)))).await?;
        rx.receive().await?;
        cleared.lock().unwrap().clear();
        loop {
            let Some(Message::Shares(found)) = decode(&rx.receive().await?) else {
                panic!("expected shares");
            };
            *count.lock().unwrap() += found.len();
            let m = encode(&Message::Accepted(vec![]));
            tx.send_sized(&m, beat_size(&m)).await?;
        }
        #[allow(unreachable_code)]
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
    let s = Transport::Loopback.dial("127.0.0.1", port).await.unwrap();
    let ended = tokio::time::timeout(time, w.run(s)).await;
    assert!(ended.is_err(), "the worker stopped: {ended:?}");
    let found = *shares.lock().unwrap();
    (total(&seen, true), total(&seen, false), found)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_workers_traffic_does_not_show_its_speed() {
    let time = Duration::from_secs(8);
    // Both at once, so that a busy computer delays them alike.
    let (slow, fast) = tokio::join!(worker_traffic(26, time), worker_traffic(11, time));
    let [slow, fast] = [("slow", slow), ("fast", fast)].map(|(miner, (up, down, shares))| {
        println!("{miner} miner: {shares} shares, {up} bytes sent, {down} received");
        (up as f64, down as f64, shares)
    });
    assert!(fast.2 > 20 * slow.2.max(1), "the miners should differ");
    assert!((fast.0 / slow.0 - 1.0).abs() < 0.1);
    assert!((fast.1 / slow.1 - 1.0).abs() < 0.1);
    // What a share needs on the wire fits one Tor cell of 498 bytes.
    let cell = beat_size(&encode(&Message::Shares(vec![(u64::MAX, u64::MAX); 15])));
    assert!(cell + 40 <= 498);
    assert!(beat(Pow::Test) < beat(Pow::Real));
}
