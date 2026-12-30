//! Block, work and storage attacks drawn from failures of earlier coins.
use frith_core::{
    Hash,
    chain::{Accepted, Chain, Error},
    encode,
    params::{LANES, Params, Pow},
    pow::Hasher,
    tx::Block,
    vault,
    wallet::Secrets,
};

const NOW: u64 = 2_000_000;

fn params(pow: Pow) -> Params {
    let owner = || Secrets::generate().address().unwrap().owner;
    Params {
        pow,
        ..Params::test([owner(), owner(), owner()])
    }
}
fn template(c: &mut Chain, lane: u8) -> Block {
    let t = c.header(&c.tip()).unwrap().time + c.params().spacing;
    let miner = Hash([7; 48]);
    c.template(lane, &[], t, &|r| vec![(miner, r)]).unwrap()
}
fn work(c: &Chain, b: &Block) -> [u8; 32] {
    let mut h = Hasher::new(c.params().pow, false);
    h.hash(b.header.lane, &c.next_seed(), &encode(&b.header))
        .unwrap()
}
fn solve(c: &Chain, b: &mut Block) {
    while work(c, b) > b.header.target {
        b.header.nonce += 1;
    }
}
fn mine(c: &mut Chain, lane: u8) -> Block {
    let mut b = template(c, lane);
    solve(c, &mut b);
    assert!(matches!(c.accept(&b, NOW), Ok(Accepted::Best { .. })));
    b
}

/// A block whose hash misses its target is refused on every lane, including the
/// graphics-card lane, and the same block with real work is accepted.
#[test]
fn every_lane_checks_real_work() {
    let mut c = Chain::memory(params(Pow::Real)).unwrap();
    for lane in 0..LANES as u8 {
        let mut b = template(&mut c, lane);
        while work(&c, &b) <= b.header.target {
            b.header.nonce += 1;
        }
        assert_eq!(c.accept(&b, NOW), Err(Error::Work), "lane {lane}");
        solve(&c, &mut b);
        assert!(
            matches!(c.accept(&b, NOW), Ok(Accepted::Best { .. })),
            "lane {lane}"
        );
    }
    assert_eq!(c.height(), LANES as u64);
}

/// Work found for one header cannot be reused for another: every field changes the hash.
#[test]
fn work_covers_every_header_field() {
    let mut c = Chain::memory(params(Pow::Real)).unwrap();
    for lane in 0..LANES as u8 {
        let b = template(&mut c, lane);
        let base = work(&c, &b);
        let mut changed: Vec<Block> = vec![b.clone(); 8];
        changed[0].header.prev.0[0] ^= 1;
        changed[1].header.height += 1;
        changed[2].header.time += 1;
        changed[3].header.target[31] ^= 1;
        changed[4].header.body.0[47] ^= 1;
        changed[5].header.notes.0[0] ^= 1;
        changed[6].header.nonce ^= 1 << 40;
        changed[7].header.chain.0[5] ^= 1;
        for (i, x) in changed.iter().enumerate() {
            assert_ne!(work(&c, x), base, "lane {lane}, field {i}");
        }
    }
}

/// The graphics-card lane refuses heights it cannot encode instead of wrapping them.
#[test]
fn graphics_lane_refuses_unencodable_heights() {
    let mut c = Chain::memory(params(Pow::Real)).unwrap();
    let mut b = template(&mut c, 2);
    b.header.height = u64::from(u32::MAX) + 1;
    let mut h = Hasher::new(Pow::Real, false);
    assert!(h.hash(2, &c.next_seed(), &encode(&b.header)).is_err());
}

#[test]
fn malformed_headers_are_refused() {
    let p = params(Pow::Test);
    let mut c = Chain::memory(p.clone()).unwrap();
    mine(&mut c, 0);
    let good = template(&mut c, 1);
    let check = |c: &mut Chain, f: &dyn Fn(&mut Block), want: Error| {
        let mut b = good.clone();
        f(&mut b);
        solve(c, &mut b);
        assert_eq!(c.accept(&b, NOW), Err(want));
    };
    check(&mut c, &|b| b.header.lane = LANES as u8, Error::Lane);
    check(&mut c, &|b| b.header.lane = u8::MAX, Error::Lane);
    check(&mut c, &|b| b.header.height += 1, Error::Height);
    check(&mut c, &|b| b.header.version += 1, Error::Chain);
    // A block from another network, as in replay across a chain split.
    let other = params(Pow::Test).chain_id();
    check(&mut c, &|b| b.header.chain = other, Error::Chain);
    // The difficulty a lane must meet is not the miner's choice.
    check(&mut c, &|b| b.header.target = [0xff; 32], Error::Target);
    let mut ok = good.clone();
    solve(&c, &mut ok);
    assert!(c.accept(&ok, NOW).is_ok());
    // Unknown parents are held as orphans, never connected.
    let mut orphan = template(&mut c, 0);
    orphan.header.prev = Hash([9; 48]);
    assert!(matches!(c.accept(&orphan, NOW), Err(Error::Orphan(_))));
}

/// No depth limit: a branch with more work replaces the chain from any depth.
#[test]
fn a_heavier_branch_replaces_the_chain_from_any_depth() {
    let p = params(Pow::Test);
    let mut main = Chain::memory(p.clone()).unwrap();
    let mut rival = Chain::memory(p).unwrap();
    for i in 0..40 {
        mine(&mut main, (i % LANES) as u8);
    }
    let mut blocks = vec![];
    for i in 0..60 {
        blocks.push(mine(&mut rival, ((i + 1) % LANES) as u8));
    }
    assert!(rival.tip_work() > main.tip_work());
    // Blocks of a branch this deep are stored only after its headers show more work.
    assert_eq!(main.accept(&blocks[0], NOW), Err(Error::Unproven));
    let headers: Vec<_> = blocks.iter().map(|b| b.header.clone()).collect();
    assert_eq!(main.accept_headers(&headers[..30], NOW), Ok(false));
    assert_eq!(main.accept_headers(&headers, NOW), Ok(true));
    for b in &blocks {
        main.accept(b, NOW).unwrap();
    }
    assert_eq!(main.tip(), rival.tip());
}

/// A branch from far back whose overtaking block breaks the rules: the old chain returns
/// exactly, and a good branch from as deep still wins afterwards.
#[test]
fn a_deep_branch_that_fails_leaves_the_chain_as_it_was() {
    let p = params(Pow::Test);
    let new = || Chain::memory(p.clone()).unwrap();
    let (mut main, mut same, mut rival, mut cheat) = (new(), new(), new(), new());
    for i in 0..40 {
        let b = mine(&mut main, (i % LANES) as u8);
        same.accept(&b, NOW).unwrap();
    }
    let blocks: Vec<Block> = (0..60)
        .map(|i| mine(&mut rival, ((i + 1) % LANES) as u8))
        .collect();
    let headers: Vec<_> = blocks.iter().map(|b| b.header.clone()).collect();
    // The block that makes a node change to the branch.
    let old = same.tip();
    assert_eq!(same.accept_headers(&headers, NOW), Ok(true));
    let k = blocks
        .iter()
        .position(|b| {
            same.accept(b, NOW).unwrap();
            same.tip() != old
        })
        .unwrap();
    assert!(k > 30, "a long branch");
    for b in &blocks[..k] {
        cheat.accept(b, NOW).unwrap();
    }
    let mut bad = template(&mut cheat, blocks[k].header.lane);
    bad.payouts[0].1 += 1;
    bad.header.body = bad.body_hash();
    solve(&cheat, &mut bad);
    let before = (main.tip(), main.state.fingerprint());
    let with_bad = [&headers[..k], std::slice::from_ref(&bad.header)].concat();
    assert_eq!(main.accept_headers(&with_bad, NOW), Ok(true));
    for b in &blocks[..k] {
        assert_eq!(main.accept(b, NOW), Ok(Accepted::Side));
    }
    assert!(matches!(main.accept(&bad, NOW), Err(Error::State(_))));
    assert_eq!((main.tip(), main.state.fingerprint()), before);
    for b in &blocks[k..] {
        main.accept(b, NOW).unwrap();
    }
    assert_eq!(main.tip(), rival.tip());
}

/// Headers kept for a branch stay linked when one of its blocks is refused as too deep.
#[test]
fn a_refused_deep_block_keeps_its_branch_linked() {
    let p = params(Pow::Test);
    let mut main = Chain::memory(p.clone()).unwrap();
    let mut rival = Chain::memory(p).unwrap();
    for i in 0..30 {
        mine(&mut main, (i % LANES) as u8);
    }
    let blocks: Vec<Block> = (1..5)
        .map(|i| mine(&mut rival, (i % LANES) as u8))
        .collect();
    let headers: Vec<_> = blocks.iter().map(|b| b.header.clone()).collect();
    assert_eq!(main.accept_headers(&headers[..2], NOW), Ok(false));
    assert_eq!(main.accept(&blocks[0], NOW), Err(Error::Unproven));
    assert_eq!(main.accept_headers(&headers[2..3], NOW), Ok(false));
    assert_eq!(main.work_jobs(&headers[3..]).len(), 1);
}

/// A branch forked far back gets the easiest targets, so its blocks cost almost no work.
/// Each could carry 30 MB that is not checked until the branch wins. Such blocks are
/// refused unstored until their headers show more work than the active chain, while a
/// rival block near the tip is still kept.
#[test]
fn cheap_deep_branches_cannot_fill_the_disk() {
    let p = params(Pow::Test);
    let mut main = Chain::memory(p.clone()).unwrap();
    let mut early = Chain::memory(p).unwrap();
    for i in 0..30 {
        let b = mine(&mut main, (i % LANES) as u8);
        if i < 2 {
            early.accept(&b, NOW).unwrap();
        }
    }
    let before = main.tip();
    for i in 0..20 {
        let b = mine(&mut early, (i % LANES) as u8);
        // The first is refused for its depth, the rest for a parent that was never stored.
        let r = main.accept(&b, NOW);
        assert!(
            r == Err(Error::Unproven) || (i > 0 && matches!(r, Err(Error::Orphan(_)))),
            "block {i}: {r:?}"
        );
        assert!(!main.contains(&b.header.id()));
    }
    let headers: Vec<_> = (3..=22)
        .map(|h| early.header(&early.at(h).unwrap()).unwrap().clone())
        .collect();
    assert_eq!(main.accept_headers(&headers, NOW), Ok(false));
    assert_eq!(main.tip(), before);

    // A rival to the tip itself is kept, as two miners finding blocks at once is ordinary.
    let mut near = Chain::memory(main.params().clone()).unwrap();
    for h in 1..main.height() {
        near.accept(&main.block(&main.at(h).unwrap()).unwrap().unwrap(), NOW)
            .unwrap();
    }
    let rival = mine(&mut near, 1);
    assert_eq!(main.accept(&rival, NOW), Ok(Accepted::Side));
}

/// Wallet files: any change to the file, a wrong password or the wrong use is refused
/// by the AES-256-GCM tag rather than producing a different wallet.
#[test]
fn tampered_wallet_files_do_not_open() {
    let secret = vec![42u8; 100];
    let locked = vault::lock(&secret, b"pass", "wallet").unwrap();
    let open = |b: &[u8], pw: &[u8], ctx| vault::unlock::<Vec<u8>>(b, pw, ctx);
    assert_eq!(open(&locked, b"pass", "wallet"), Some(secret));
    for at in [0, 9, 30, 41, 80, locked.len() - 1] {
        let mut bad = locked.clone();
        bad[at] ^= 1;
        assert_eq!(open(&bad, b"pass", "wallet"), None, "byte {at}");
    }
    assert_eq!(open(&locked[..locked.len() - 1], b"pass", "wallet"), None);
    assert_eq!(open(&locked, b"pasS", "wallet"), None);
    assert_eq!(open(&locked, b"pass", "pool"), None);
    // The same secret locked twice gives unrelated files.
    let again = vault::lock(&vec![42u8; 100], b"pass", "wallet").unwrap();
    assert_ne!(locked[8..40], again[8..40]);
    assert_ne!(locked[40..], again[40..]);
}

/// Work checked in parallel while catching up passes and fails exactly as the one-at-a-time
/// check does, in every lane: a header just over its target is refused either way.
#[test]
fn a_parallel_work_check_agrees_with_the_single_one() {
    use frith_core::pow::{Checker, Hasher, WorkJob};
    let seed = frith_core::hash("parallel-check", &[]);
    let mut single = Hasher::new(Pow::Real, false);
    let (mut good, mut bad) = (vec![], vec![]);
    let mut header = Block::genesis(&params(Pow::Real), Hash::ZERO).header;
    for i in 0..24u8 {
        let lane = i % LANES as u8;
        (header.lane, header.nonce) = (lane, i.into());
        let header = encode(&header);
        let mut target = single.hash(lane, &seed, &header).unwrap();
        let pass = i % 4 != 0;
        if !pass {
            // One below the digest: the smallest possible failure.
            let mut k = 31;
            while target[k] == 0 {
                target[k] = 0xff;
                k -= 1;
            }
            target[k] -= 1;
        }
        let jobs = if pass { &mut good } else { &mut bad };
        jobs.push(WorkJob {
            id: frith_core::hash("job", &[&[i]]),
            lane,
            seed,
            header,
            target,
        });
    }
    let mut checker = Checker::default();
    let mut passed = checker.check(Pow::Real, &good);
    let mut expected: Vec<_> = good.iter().map(|j| j.id).collect();
    passed.sort();
    expected.sort();
    assert_eq!(passed, expected);
    // One at a time: a check ends at the first failure.
    for job in &bad {
        assert!(
            checker
                .check(Pow::Real, std::slice::from_ref(job))
                .is_empty()
        );
    }
}
