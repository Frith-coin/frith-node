//! What `frith-miner` runs: mining for a pool, or through the owner's own running node.
use crate::{
    cli::{
        ask, bridges, fail, hash_rate, load_params, percent, replace, scheme, unhex, unhex_bytes,
    },
    console::{self, Tone, lane_name},
    mining::{self, Card, HASHES, Job, Memory, Worker, WorkerStats},
    transport::{PeerAddr, Transport},
};
use frith_core::{
    Hash, decode, encode, hex,
    params::{LANES, Params, Pow},
    tx::Header,
};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    io::{Error, ErrorKind, Result},
    path::{Path, PathBuf},
    sync::{Mutex, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};

/// Servers remembered for pools, one `ID@HOST:PORT` per line.
const POOL_SERVERS: &str = "pool-servers.txt";
/// Pause before asking again a node that does not answer or is still catching up.
const RETRY: Duration = Duration::from_secs(3);

/// Who is paid, and what mines.
pub struct Setup {
    /// The wallet key that is paid.
    pub owner: Hash,
    /// The miner's own folder: its Tor state, the pools it knows, and `network.txt`.
    pub dir: PathBuf,
    /// One entry for each lane mined on the processor and for each graphics card.
    pub rigs: Vec<(u8, Option<Card>)>,
    /// Test builds only: loopback, on the fast private chain.
    pub local: bool,
}
impl Setup {
    fn memory(pow: Pow) -> Memory {
        Memory::new(pow == Pow::Real)
    }
}

/// Mines for `pool`, an `ID@HOST:PORT` or the ID of a pool used before, until it breaks its
/// terms.
pub async fn for_pool(setup: Setup, pool: &str, max_fee_ppm: u32, accept: bool) -> Result<()> {
    let params = load_params(&setup.dir, setup.local)?;
    let dir = &setup.dir;
    let file = dir.join(POOL_SERVERS);
    let known: Vec<PeerAddr> = match std::fs::read_to_string(&file) {
        Ok(text) => text.lines().filter_map(|l| l.parse().ok()).collect(),
        Err(e) if e.kind() == ErrorKind::NotFound => vec![],
        Err(e) => return Err(e),
    };
    let (id, given) = match pool.parse::<PeerAddr>() {
        Ok(at) => (at.id, vec![at]),
        Err(_) => (
            unhex(pool).map_err(|_| fail("the pool is given as ID@HOST:PORT, or as its ID"))?,
            vec![],
        ),
    };
    let mut servers = given;
    for s in known.iter().filter(|s| s.id == id) {
        if !servers.contains(s) {
            servers.push(s.clone());
        }
    }
    if servers.is_empty() {
        return Err(fail(format!(
            "no server known for this pool; give one as ID@HOST:PORT (see {POOL_SERVERS})"
        )));
    }
    let transport = match setup.local && crate::cli::TEST_BUILD {
        true => Transport::Loopback,
        false => {
            console::say("Connecting to Tor...");
            Transport::tor(&dir.join("tor"), &bridges(dir)?).await?
        }
    };
    // The pool's terms as last accepted, so a change is noticed across restarts.
    let terms_file = dir.join(format!("pool-terms-{}.bin", &hex(&id)[..16]));
    let saved = accepted_terms(&terms_file, accept)?;
    let stats = WorkerStats::default();
    if let Some(t) = &saved {
        console::say(&format!(
            "Accepted terms: fee {}, {}; a change of payout scheme or fee recipient stops mining",
            percent(t.fee_ppm),
            scheme(t.scheme)
        ));
        *stats.terms.lock().expect("terms") = saved.clone();
    }
    let memory = Setup::memory(params.pow);
    let workers = setup.rigs.iter().map(|(lane, card)| Worker {
        chain: params.chain_id(),
        params: params.clone(),
        pow: params.pow,
        pool: id,
        owner: setup.owner,
        lane: *lane,
        max_fee_ppm,
        memory: memory.clone(),
        card: card.clone(),
        // Each connection keeps its own account of what the pool owes, and its own welcomes.
        stats: WorkerStats {
            pps: Default::default(),
            welcomed: Default::default(),
            ..stats.clone()
        },
    });
    let workers: Vec<Worker> = workers.collect();
    tokio::spawn(show_terms(stats.clone(), saved, terms_file, max_fee_ppm));
    tokio::spawn(progress(stats.clone(), true));
    // Other pools' entries are kept; this pool's are replaced by its current list.
    let keep = |list: &[PeerAddr]| {
        let mut lines: Vec<String> = known
            .iter()
            .filter(|s| s.id != id)
            .map(|s| s.to_string())
            .collect();
        lines.extend(list.iter().map(|s| s.to_string()));
        if let Err(e) = replace(&file, (lines.join("\n") + "\n").as_bytes()) {
            eprintln!("could not save the pool's servers: {e}");
        }
    };
    let report = |lane: u8, server: &PeerAddr, e: &Error| {
        let line = format!("{}: {}:{}: {e}", lane_name(lane), server.host, server.port);
        console::say(&console::paint(Tone::Ochre, &line));
    };
    let pause = Duration::from_secs(10);
    let running = workers.iter().map(|w| {
        let report = move |server: &PeerAddr, e: &Error| report(w.lane, server, e);
        Box::pin(w.mine_for(&transport, servers.clone(), pause, keep, report))
    });
    // One lane's end means the pool broke its terms, which holds for the others too.
    let (end, ..) = futures::future::select_all(running).await;
    Err(end)
}

/// The terms in `file` that this miner is held to: none for a pool new to it, or when its
/// owner accepts whatever the pool has now.
fn accepted_terms(file: &Path, accept: bool) -> Result<Option<mining::Terms>> {
    match std::fs::read(file) {
        _ if accept => Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        read => match read.ok().and_then(|b| decode(&b)) {
            Some(terms) => Ok(Some(terms)),
            None => Err(fail(format!(
                "{} cannot be read, so a change of the pool's terms could not be noticed; \
                 start once with --accept-terms to accept the terms it has now",
                file.display()
            ))),
        },
    }
}
/// Reports the terms this miner has accepted, and keeps them.
async fn show_terms(
    stats: WorkerStats,
    mut kept: Option<mining::Terms>,
    file: PathBuf,
    max_ppm: u32,
) {
    let (mut told, mut failed) = (kept.is_some(), false);
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let now = stats.terms.lock().expect("terms").clone();
        let Some(t) = now.filter(|t| kept.as_ref() != Some(t)) else {
            continue;
        };
        if !std::mem::replace(&mut told, true) {
            console::say(&format!(
                "{} fee {}, {}, maximum accepted {}",
                console::strong(Tone::Lichen, "Joined:"),
                percent(t.fee_ppm),
                scheme(t.scheme),
                percent(max_ppm)
            ));
        }
        match replace(&file, &encode(&t)) {
            Ok(()) => (kept, failed) = (Some(t), false),
            Err(e) => {
                if !std::mem::replace(&mut failed, true) {
                    eprintln!("could not save the pool's terms, trying again: {e}");
                }
            }
        }
    }
}

/// Prints notices, and keeps the status line: the rate over the last half minute in each
/// lane, what was found, and for a pool the shares it accepted.
async fn progress(stats: WorkerStats, pool: bool) {
    let start = Instant::now();
    let mut done: VecDeque<(Instant, [u64; LANES])> = VecDeque::new();
    let mut last = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        for n in std::mem::take(&mut *stats.notices.lock().expect("notices")) {
            console::say(&console::paint(Tone::Ochre, &format!("NOTICE {n}")));
        }
        done.push_back((Instant::now(), hashes()));
        if done.len() > 15 {
            done.pop_front();
        }
        let (first, now) = (done[0], done[done.len() - 1]);
        let secs = now.0.duration_since(first.0).as_secs_f64().max(1.0);
        let state = match (mining::paused(), rates(&first.1, &now.1, secs)) {
            (true, _) => "Paused".to_string(),
            (false, r) if r.is_empty() => "Waiting for work".to_string(),
            (false, r) => r,
        };
        let accepted = stats.accepted.load(Relaxed);
        // The status line shows them where there is one.
        if pool && accepted != last && !console::live() {
            println!("{accepted} shares accepted");
        }
        last = accepted;
        let shares = match pool {
            true => format!("   {accepted} shares"),
            false => String::new(),
        };
        let blocks = match stats.blocks.load(Relaxed) {
            1 => "1 block".to_string(),
            n => format!("{n} blocks"),
        };
        let up = console::span(start.elapsed().as_secs());
        console::footer(&format!("{state}{shares}   {blocks}   {up}"));
    }
}
/// Hashes tried in each lane so far.
pub fn hashes() -> [u64; LANES] {
    std::array::from_fn(|l| HASHES[l].load(Relaxed))
}
/// The rate of each lane that did anything between two counts, `secs` apart.
pub fn rates(from: &[u64; LANES], to: &[u64; LANES], secs: f64) -> String {
    let active = (0..LANES).filter(|l| to[*l] > from[*l]);
    let one = |l: usize| {
        let rate = (to[l] - from[l]) as f64 / secs;
        format!("{} {}", lane_name(l as u8), hash_rate(rate))
    };
    active.map(one).collect::<Vec<_>>().join("  ")
}

/// Mines without a pool, on work from the running node whose folder is `node`; each block
/// found pays the wallet. Returns only if this computer cannot hash.
pub async fn for_node(setup: Setup, node: &Path) -> Result<()> {
    let params = load_params(&setup.dir, setup.local)?;
    let stats = WorkerStats::default();
    tokio::spawn(progress(stats.clone(), false));
    let memory = Setup::memory(params.pow);
    // The last trouble reported, so that lanes do not repeat it.
    let trouble = Mutex::new(String::new());
    let lanes = setup.rigs.iter().map(|(lane, card)| {
        Box::pin(on_node(
            node,
            &params,
            setup.owner,
            *lane,
            card.clone(),
            memory.clone(),
            &stats,
            &trouble,
        ))
    });
    let (end, ..) = futures::future::select_all(lanes).await;
    Err(end)
}
#[allow(clippy::too_many_arguments)]
async fn on_node(
    node: &Path,
    params: &Params,
    owner: Hash,
    lane: u8,
    card: Option<Card>,
    memory: Memory,
    stats: &WorkerStats,
    trouble: &Mutex<String>,
) -> Error {
    let (jobs, watching) = watch::channel::<Option<Job>>(None);
    let (found, mut hits) = mpsc::channel(64);
    let notices = stats.notices.clone();
    let prefix = mining::random() as u32;
    mining::hash(
        params.pow, lane, memory, card, prefix, watching, found, notices,
    );
    let tell = |text: String| {
        let mut last = trouble.lock().expect("trouble");
        if *last != text {
            if !text.is_empty() {
                console::say(&console::paint(Tone::Ochre, &text));
            }
            *last = text;
        }
    };
    let next = |prev: Hash, wait: Duration| async move {
        tokio::time::sleep(wait).await;
        let words = ["json", "work", &lane.to_string(), &hex(&owner), &hex(&prev)];
        work_in(
            &ask(node, &words.map(String::from)).await?,
            lane,
            &params.chain_id(),
        )
    };
    let mut number = 0;
    let mut prev = Hash::ZERO;
    let mut open: HashMap<u64, Header> = HashMap::new();
    let mut asked = Box::pin(next(prev, Duration::ZERO));
    loop {
        tokio::select! {
            work = &mut asked => {
                let wait = match work {
                    Ok(Some((header, seed))) => {
                        tell(String::new());
                        if header.prev != prev {
                            open.clear();
                        }
                        (number, prev) = (number + 1, header.prev);
                        open.insert(number, header.clone());
                        jobs.send_replace(Some(job(number, header, seed)));
                        Duration::ZERO
                    }
                    Ok(None) => {
                        tell("The node is still catching up; mining starts when it is done".into());
                        jobs.send_replace(None);
                        RETRY
                    }
                    // Work from a node that stopped is worth nothing.
                    Err(e) => {
                        tell(e.to_string());
                        jobs.send_replace(None);
                        RETRY
                    }
                };
                if wait > Duration::ZERO {
                    prev = Hash::ZERO;
                }
                asked = Box::pin(next(prev, wait));
            }
            hit = hits.recv() => {
                let Some((number, nonce)) = hit else {
                    return fail("hashing stopped");
                };
                // Out of date, or a block was already found for this height.
                let Some(mut header) = open.remove(&number) else {
                    continue;
                };
                open.clear();
                header.nonce = nonce;
                let words = ["json", "mined", &hex(&encode(&header))].map(String::from);
                let answer = ask(node, &words).await;
                match answer.and_then(|a| answered(&a)) {
                    Ok(_) => {
                        stats.blocks.fetch_add(1, Relaxed);
                        let name = lane_name(lane);
                        let line = format!("Found block {} with {name}", header.height);
                        console::say(&console::strong(Tone::Lichen, &line));
                    }
                    Err(e) => console::say(&format!("Block {} was not added: {e}", header.height)),
                }
            }
        }
    }
}
/// The node's JSON answer, or the error it holds.
fn answered(text: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(text).map_err(|_| fail(text))?;
    match v["error"].as_str() {
        Some(e) => Err(fail(e)),
        None => Ok(v),
    }
}
/// The header and key in a node's answer to `work`; none while it is catching up.
fn work_in(text: &str, lane: u8, chain: &Hash) -> Result<Option<(Header, Hash)>> {
    let v = answered(text)?;
    if !v["catching_up"].is_null() {
        return Ok(None);
    }
    let header = unhex_bytes(v["header"].as_str().unwrap_or_default())?;
    let header: Header = decode(&header).ok_or_else(|| fail("the node sent no work"))?;
    if header.lane != lane || header.chain != *chain {
        return Err(fail("the node sent work for another lane or network"));
    }
    Ok(Some((
        header,
        unhex(v["seed"].as_str().unwrap_or_default())?,
    )))
}
fn job(number: u64, header: Header, seed: Hash) -> Job {
    Job {
        number,
        seed,
        share: header.target,
        header,
        payouts: vec![],
        txs: vec![],
        weights: vec![],
        owed: vec![],
        credited: vec![],
        settled: 0,
        targets: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_name_only_the_lanes_at_work() {
        let r = rates(&[0, 5, 0], &[20_000, 5, 8_000_000], 10.0);
        assert_eq!(r, "RandomX 2.00 kH/s  Autolykos 800.00 kH/s");
        assert_eq!(rates(&[1; LANES], &[1; LANES], 10.0), "");
    }
    #[test]
    fn terms_that_cannot_be_read_are_not_taken_for_none() {
        let file = std::env::temp_dir().join(format!("frith-terms-{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        assert_eq!(accepted_terms(&file, false).unwrap(), None);
        let terms = mining::Terms {
            operator: frith_core::hash("test", &[b"o"]),
            fee_ppm: 5,
            window: 9,
            ease: 6,
            scheme: mining::Scheme::Solo,
        };
        replace(&file, &encode(&terms)).unwrap();
        assert_eq!(accepted_terms(&file, false).unwrap(), Some(terms));
        std::fs::write(&file, b"cut").unwrap();
        let e = accepted_terms(&file, false).unwrap_err().to_string();
        assert!(e.contains("--accept-terms"), "{e}");
        assert_eq!(accepted_terms(&file, true).unwrap(), None);
        std::fs::remove_file(&file).unwrap();
    }
    #[test]
    fn work_for_another_lane_or_network_is_refused() {
        let hash = |b: &[u8]| frith_core::hash("test", &[b]);
        let header = Header {
            version: 1,
            chain: hash(b"c"),
            prev: hash(b"p"),
            height: 1,
            lane: 1,
            time: 1,
            target: [9; 32],
            body: hash(b"b"),
            notes: hash(b"n"),
            nonce: 0,
        };
        let text = serde_json::json!({
            "header": hex(&encode(&header)), "seed": hex(&hash(b"s")),
        });
        let text = text.to_string();
        let got = work_in(&text, 1, &header.chain).unwrap();
        assert_eq!(got, Some((header.clone(), hash(b"s"))));
        assert!(work_in(&text, 0, &header.chain).is_err());
        assert!(work_in(&text, 1, &hash(b"other")).is_err());
        let wait = work_in("{\"catching_up\":7}", 1, &header.chain);
        assert_eq!(wait.unwrap(), None);
        let error = work_in("{\"error\":\"no\"}", 1, &header.chain);
        assert_eq!(error.unwrap_err().to_string(), "no");
    }
}
