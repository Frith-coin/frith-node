//! Blocks and headers in every order: whatever arrives when, a node never stops, and ends
//! on the chain with the most work in exactly the state a clean replay gives.
use frith_core::{
    Hash,
    chain::{Accepted, Chain, Error},
    params::{LANES, Params, Pow},
    tx::{Block, Header},
    wallet::Secrets,
};
use proptest::prelude::*;

fn params() -> Params {
    let owner = || Secrets::generate().address().unwrap().owner;
    Params {
        pow: Pow::Test,
        ..Params::test([owner(), owner(), owner()])
    }
}
/// A chain ending at `tip` of `tree`, which holds each block after its parent.
fn replay(p: &Params, tree: &[Block], tip: Hash, now: u64) -> Chain {
    let mut path = vec![];
    let mut at = tip;
    while let Some(b) = tree.iter().find(|b| b.header.id() == at) {
        path.push(b);
        at = b.header.prev;
    }
    let mut c = Chain::memory(p.clone()).unwrap();
    for b in path.into_iter().rev() {
        assert!(matches!(c.accept(b, now), Ok(Accepted::Best { .. })));
    }
    c
}
/// Grows a tree: each step builds on an earlier block, usually a recent one.
fn grow(p: &Params, steps: &[(u8, u8, u16)]) -> (Vec<Block>, u64) {
    let genesis = Chain::memory(p.clone()).unwrap().tip();
    let mut tree: Vec<Block> = vec![];
    for (i, (back, lane, late)) in steps.iter().enumerate() {
        // Most steps extend the newest block; some go back up to nine.
        let back = usize::from(back.saturating_sub(6));
        let parent = match tree.len().checked_sub(1 + back) {
            Some(at) => tree[at].header.id(),
            None => genesis,
        };
        let mut c = replay(p, &tree, parent, u64::MAX);
        let t = c.header(&parent).unwrap().time + 1 + u64::from(*late);
        let pay = |r| vec![(Hash([i as u8; 48]), r)];
        let mut b = c.template(lane % LANES as u8, &[], t, &pay).unwrap();
        while c.accept(&b, u64::MAX).is_err() {
            b.header.nonce += 1;
        }
        tree.push(b);
    }
    let now = tree.iter().map(|b| b.header.time).max().unwrap_or(0);
    (tree, now)
}

#[derive(Clone, Debug)]
enum Arrival {
    Block(prop::sample::Index),
    /// The headers of a branch: where it ends, how many, and how many of the last to leave out.
    Headers(prop::sample::Index, u8, u8),
    /// A block whose header is right and whose body is not.
    Damaged(prop::sample::Index),
}
fn arrival() -> impl Strategy<Value = Arrival> {
    let at = any::<prop::sample::Index>;
    prop_oneof![
        3 => at().prop_map(Arrival::Block),
        3 => (at(), 1..20u8, 0..4u8).prop_map(|(i, n, skip)| Arrival::Headers(i, n, skip)),
        1 => at().prop_map(Arrival::Damaged),
    ]
}
/// Up to `n` headers of the branch ending at `tree[end]`, oldest first.
fn branch(tree: &[Block], end: usize, n: u8) -> Vec<Header> {
    let mut out = vec![tree[end].header.clone()];
    while out.len() < usize::from(n) {
        let prev = out[out.len() - 1].prev;
        match tree.iter().find(|b| b.header.id() == prev) {
            Some(b) => out.push(b.header.clone()),
            None => break,
        }
    }
    out.reverse();
    out
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 200, ..ProptestConfig::default() })]

    #[test]
    fn any_order_of_arrival_ends_on_the_most_work(
        steps in prop::collection::vec((0..16u8, any::<u8>(), 0..900u16), 1..40),
        arrivals in prop::collection::vec(arrival(), 0..120),
    ) {
        let p = params();
        let (tree, now) = grow(&p, &steps);
        let mut c = Chain::memory(p.clone()).unwrap();
        for a in arrivals {
            let before = (c.tip_work().clone(), c.state.fingerprint());
            let taken = match a {
                Arrival::Block(i) => c.accept(i.get(&tree), now).map(|_| ()),
                Arrival::Headers(i, n, skip) => {
                    let mut run = branch(&tree, i.index(tree.len()), n);
                    run.truncate(run.len().saturating_sub(usize::from(skip)).max(1));
                    c.accept_headers(&run, now).map(|_| ())
                }
                Arrival::Damaged(i) => {
                    let mut b = i.get(&tree).clone();
                    b.payouts[0].1 += 1;
                    let known = c.contains(&b.header.id());
                    let refused = c.accept(&b, now);
                    prop_assert!(known || refused.is_err());
                    refused.map(|_| ())
                }
            };
            if let Err(e) = taken {
                prop_assert!(
                    matches!(e, Error::Orphan(_) | Error::Unproven | Error::Body),
                    "{:?}", e
                );
                prop_assert_eq!((c.tip_work().clone(), c.state.fingerprint()), before);
            } else {
                prop_assert!(*c.tip_work() >= before.0);
            }
        }
        // In the end everything arrives the way a node fetches it: headers, then blocks.
        for i in 0..tree.len() {
            c.accept_headers(&branch(&tree, i, u8::MAX), now).unwrap();
        }
        for b in &tree {
            match c.accept(b, now) {
                Ok(_) | Err(Error::Unproven | Error::Orphan(_)) => {}
                Err(e) => prop_assert!(false, "{:?}", e),
            }
        }
        // A rival branch needs a lead before it wins, so near ties may end on either.
        let work = |b: &Block| replay(&p, &tree, b.header.id(), now).tip_work().clone();
        let most = tree.iter().map(work).max().unwrap();
        let slack = replay(&p, &tree[..1], tree[0].header.id(), now);
        prop_assert!(c.tip_work() + slack.tip_work() >= most);
        let clean = replay(&p, &tree, c.tip(), now);
        prop_assert_eq!(c.state.fingerprint(), clean.state.fingerprint());
        prop_assert_eq!(c.tip_work(), clean.tip_work());
        prop_assert_eq!(c.locator(), clean.locator());
    }
}
