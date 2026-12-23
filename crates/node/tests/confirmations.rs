//! Payments become final by the work above them, not by a count of blocks.
use frith_core::{
    Hash,
    chain::{Accepted, Chain},
    encode,
    params::{LANES, Params},
    pow::Hasher,
    tx::Block,
    wallet::Secrets,
};
use frith_node::ledger::{Handle, MIN_DEPTH};

fn owner() -> Hash {
    Secrets::generate().address().unwrap().owner
}
fn params(wallet: &Secrets) -> Params {
    Params::test([wallet.address().unwrap().owner, owner(), owner()])
}
fn start(p: &Params, wallet: &Secrets) -> Handle {
    let p = p.clone();
    let l = Handle::start(move || Chain::memory(p)).unwrap();
    let s = wallet.clone();
    l.call_blocking(move |l| l.open_wallet(s).unwrap()).unwrap();
    l
}
/// Mines one block paying `to`, stamped `time`, on the tip.
fn add(l: &Handle, time: u64, to: Hash) -> Block {
    l.call_blocking(move |l| {
        let lane = (l.chain.height() % LANES as u64) as u8;
        let mut b = l
            .chain
            .template(lane, &[], time, &|r| vec![(to, r)])
            .unwrap();
        let mut h = Hasher::new(l.chain.params().pow, false);
        let seed = l.chain.next_seed();
        while h.hash(b.header.lane, &seed, &encode(&b.header)).unwrap() > b.header.target {
            b.header.nonce += 1;
        }
        assert!(matches!(l.submit_block(&b), Ok(Accepted::Best { .. })));
        b
    })
    .unwrap()
}
/// Blocks well ahead of the schedule carry far more work than blocks behind it.
fn fast(l: &Handle, p: &Params, to: Hash) -> Block {
    let h = l.call_blocking(|l| l.chain.height()).unwrap();
    add(l, p.genesis_time + h + 1, to)
}
fn slow(l: &Handle, p: &Params, to: Hash) -> Block {
    let h = l.call_blocking(|l| l.chain.height()).unwrap();
    add(
        l,
        p.genesis_time + p.spacing * (h + 1) + 50 * p.half_life,
        to,
    )
}
/// The block paying the wallet, then twelve blocks above it.
fn scenario(slow_above: bool) -> (Handle, u64) {
    let wallet = Secrets::generate();
    let p = params(&wallet);
    let l = start(&p, &wallet);
    let miner = owner();
    for _ in 0..200 {
        fast(&l, &p, miner);
    }
    let paid = fast(&l, &p, wallet.address().unwrap().owner).header.height;
    for _ in 0..12 {
        match slow_above {
            true => slow(&l, &p, miner),
            false => fast(&l, &p, miner),
        };
    }
    (l, paid)
}

#[test]
fn slow_blocks_count_for_less() {
    let (l, paid) = scenario(false);
    let (r, pace) = l
        .call_blocking(move |l| (l.received(paid).remove(0), l.pace().recent))
        .unwrap();
    assert!(pace > 0.5, "usual mining");
    // Mining rewards count from maturity, a few blocks after the paying block.
    assert!(r.depth >= MIN_DEPTH && r.settled());
    assert_eq!(r.advised, MIN_DEPTH);

    let (l, paid) = scenario(true);
    let (r, pace) = l
        .call_blocking(move |l| (l.received(paid).remove(0), l.pace().recent))
        .unwrap();
    assert!(pace < 0.1, "twelve slow blocks: {pace}");
    assert!(r.depth >= MIN_DEPTH && !r.settled());
    assert!(r.advised > 30, "far more blocks needed: {}", r.advised);
}

#[test]
fn a_competing_branch_holds_payments_above_its_fork() {
    let wallet = Secrets::generate();
    let p = params(&wallet);
    let (a, b) = (start(&p, &wallet), start(&p, &Secrets::generate()));
    let miner = owner();
    for _ in 0..200 {
        let block = fast(&a, &p, miner);
        b.call_blocking(move |l| l.submit_block(&block).unwrap())
            .unwrap();
    }
    let paid = fast(&a, &p, wallet.address().unwrap().owner).header.height;
    for _ in 0..12 {
        fast(&a, &p, miner);
    }
    assert!(
        a.call_blocking(move |l| l.received(paid)[0].settled())
            .unwrap()
    );
    assert!(a.call_blocking(|l| l.rival().is_none()).unwrap());
    // Headers of blocks a node has yet to fetch, on top of its tip, are no rival.
    let ahead: Vec<_> = a
        .call_blocking(move |l| {
            let c = &l.chain;
            (paid..=c.height())
                .map(|h| c.header(&c.at(h).unwrap()).unwrap().clone())
                .collect()
        })
        .unwrap();
    b.call_blocking(move |l| {
        assert_eq!(
            l.accept_headers(&ahead, frith_node::ledger::now()),
            Ok(true)
        );
        assert!(l.rival().is_none(), "catching up is not a competing branch");
    })
    .unwrap();
    // Three headers forked where mining was easy cost almost nothing. However often they are
    // sent, they hold no payment.
    let other = owner();
    let cheap = start(&p, &Secrets::generate());
    let easy: Vec<_> = (0..3)
        .map(|_| slow(&cheap, &p, other).header.clone())
        .collect();
    a.call_blocking(move |l| {
        for _ in 0..2 {
            let taken = l.accept_headers(&easy, frith_node::ledger::now());
            assert_eq!(taken, Ok(false));
            assert!(l.rival().is_none(), "too little work to compete");
        }
        assert!(l.received(paid)[0].settled());
    })
    .unwrap();
    // Someone mines a private branch from before the payment and shows its headers. It has
    // less work and forks too deep for its blocks to be stored, but it is still reported.
    let branch: Vec<Block> = (0..8).map(|_| fast(&b, &p, other)).collect();
    a.call_blocking(move |l| {
        let headers: Vec<_> = branch.iter().map(|b| b.header.clone()).collect();
        assert_eq!(
            l.accept_headers(&headers, frith_node::ledger::now()),
            Ok(false)
        );
        for block in &branch {
            assert!(l.submit_block(block).is_err());
        }
    })
    .unwrap();
    let (rival, r) = a
        .call_blocking(move |l| (l.rival(), l.received(paid).remove(0)))
        .unwrap();
    let rival = rival.expect("the branch is reported");
    assert_eq!((rival.fork, rival.length), (200, 8));
    assert!(
        r.held && !r.settled(),
        "held until the branch has been gone a while"
    );
}
