//! Generated attack campaign against block and transaction validation.
//!
//! Each family is one way of attacking the chain, expanded over every position or value
//! it can take: a field, a bit, an amount, a length. Every case must be refused without a
//! panic and leave the chain exactly as it was; the honest block is accepted at the end.
//!
//! The default run takes every 97th case. The full campaign, over 10,000 cases:
//! `FRITH_CAMPAIGN=full cargo test --release -p frith-core --test campaign -- --nocapture`
use frith_core::{
    Hash,
    chain::{Accepted, Chain},
    digest, encode,
    params::{LANES, MAX_PAYOUTS, MAX_TXS, Params},
    pow::Hasher,
    tx::{Block, OneTimeKey, Tx},
    wallet::{Secrets, View, Wallet},
};
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

const NOW: u64 = 2_000_000;
const FEE: u64 = 10;

struct World {
    c: Chain,
    id: Hash,
    tx: Tx,
    key: OneTimeKey,
    /// A second payment from the same note, by another build of the wallet.
    rival: Tx,
    honest: Block,
}
enum Attack {
    Tx(Tx),
    Block(Block),
    Bytes(Vec<u8>),
}
type Make = Box<dyn Fn(&World) -> Attack>;
struct Case {
    family: &'static str,
    make: Make,
}

fn solve(c: &Chain, b: &mut Block) {
    let mut h = Hasher::new(c.params().pow, false);
    while h
        .hash(b.header.lane, &c.next_seed(), &encode(&b.header))
        .unwrap()
        > b.header.target
    {
        b.header.nonce += 1;
    }
}
fn works(c: &Chain, b: &Block) -> bool {
    let mut h = Hasher::new(c.params().pow, false);
    h.hash(b.header.lane, &c.next_seed(), &encode(&b.header))
        .unwrap()
        <= b.header.target
}
fn rescan(c: &Chain, s: &Secrets) -> Wallet {
    let mut w = Wallet::new(s.clone(), c.params()).unwrap();
    for h in 1..=c.height() {
        w.scan(
            c.params(),
            &c.block(&c.at(h).unwrap()).unwrap().unwrap(),
            &c.state.tree,
            c.leaves_added(h),
        );
    }
    w
}
fn world() -> World {
    let founder = Secrets::generate();
    let other = || Secrets::generate().address().unwrap().owner;
    let owners = [founder.address().unwrap().owner, other(), other()];
    let mut c = Chain::memory(Params::test(owners)).unwrap();
    for _ in 0..4 {
        let t = c.header(&c.tip()).unwrap().time + c.params().spacing;
        let lane = (c.height() % LANES as u64) as u8;
        let mut b = c
            .template(lane, &[], t, &|r| vec![(Hash([7; 48]), r)])
            .unwrap();
        solve(&c, &mut b);
        assert!(matches!(c.accept(&b, NOW), Ok(Accepted::Best { .. })));
    }
    let id = c.params().chain_id();
    let to = Secrets::generate().address().unwrap();
    let view = View {
        params: c.params(),
        tree: &c.state.tree,
        spent: &|n| c.state.is_spent(n),
    };
    let wallet = rescan(&c, &founder);
    let (mut tx, key) = wallet.pay_unsigned(&view, &to, 500, FEE).unwrap();
    tx.sign(&id, &key).unwrap();
    let rival = wallet.pay(&view, &to, 700, FEE).unwrap();
    c.check_tx(&tx).unwrap();
    c.check_tx(&rival).unwrap();
    let t = c.header(&c.tip()).unwrap().time + c.params().spacing;
    let lane = (c.height() % LANES as u64) as u8;
    let mut honest = c
        .template(lane, std::slice::from_ref(&tx), t, &|r| {
            vec![(Hash([7; 48]), r)]
        })
        .unwrap();
    assert_eq!(honest.txs.len(), 1);
    solve(&c, &mut honest);
    World {
        c,
        id,
        tx,
        key,
        rival,
        honest,
    }
}

fn flip(h: &mut Hash, bit: usize) {
    h.0[bit / 8] ^= 1 << (bit % 8);
}
/// Amounts an attacker would try: small steps, powers of two and the extremes.
fn amounts() -> Vec<u64> {
    let mut v: Vec<u64> = (1..=32).collect();
    v.extend((6..64).map(|k| 1u64 << k));
    v.extend([u64::MAX, u64::MAX - 1, (1 << 60) - 1, 1 << 60]);
    v
}

/// A transaction mutation, with or without the attacker re-signing it.
fn tx_case(family: &'static str, resign: bool, f: impl Fn(&mut Tx) + 'static) -> Case {
    Case {
        family,
        make: Box::new(move |w| {
            let mut t = w.tx.clone();
            f(&mut t);
            if resign {
                t.sign(&w.id, &w.key).unwrap();
            }
            Attack::Tx(t)
        }),
    }
}
/// A block mutation; the attacker fixes the body hash and redoes the work unless told not to.
fn block_case(
    family: &'static str,
    rebody: bool,
    resolve: bool,
    f: impl Fn(&World, &mut Block) + 'static,
) -> Case {
    Case {
        family,
        make: Box::new(move |w| {
            let mut b = w.honest.clone();
            f(w, &mut b);
            if rebody {
                b.header.body = b.body_hash();
            }
            if resolve {
                solve(&w.c, &mut b);
            }
            Attack::Block(b)
        }),
    }
}

fn tx_families(cases: &mut Vec<Case>) {
    for resign in [true, false] {
        let name = |a: &'static str, b: &'static str| if resign { a } else { b };
        for bit in 0..384 {
            cases.push(tx_case(
                name("signed: anchor bit", "relay: anchor bit"),
                resign,
                move |t| {
                    flip(&mut t.anchor, bit);
                },
            ));
            for i in 0..2 {
                cases.push(tx_case(
                    name("signed: nullifier bit", "relay: nullifier bit"),
                    resign,
                    move |t| flip(&mut t.nullifiers[i], bit),
                ));
                cases.push(tx_case(
                    name("signed: output bit", "relay: output bit"),
                    resign,
                    move |t| flip(&mut t.outputs[i], bit),
                ));
            }
        }
        for d in amounts() {
            for sign in [1i8, -1] {
                cases.push(tx_case(
                    name("signed: fee", "relay: fee"),
                    resign,
                    move |t| {
                        t.fee = if sign > 0 {
                            t.fee.wrapping_add(d)
                        } else {
                            t.fee.wrapping_sub(d)
                        };
                    },
                ));
            }
        }
        for i in 0..2 {
            for k in 0..48 {
                let at = k * 32 + 7;
                cases.push(tx_case(
                    name("signed: sealed key byte", "relay: sealed key byte"),
                    resign,
                    move |t| {
                        t.sealed[i].kem[at] ^= 0x5a;
                    },
                ));
            }
            for at in 0..frith_core::tx::BODY_LEN {
                cases.push(tx_case(
                    name("signed: sealed body byte", "relay: sealed body byte"),
                    resign,
                    move |t| {
                        t.sealed[i].body[at] ^= 0x01;
                    },
                ));
            }
            for len in [0, 1, 100, 1567, 1569, 3136] {
                cases.push(tx_case(
                    name("signed: sealed key length", "relay: sealed key length"),
                    resign,
                    move |t| {
                        t.sealed[i].kem.resize(len, 0);
                    },
                ));
                cases.push(tx_case(
                    name("signed: sealed body length", "relay: sealed body length"),
                    resign,
                    move |t| {
                        t.sealed[i].body.resize(len.min(200), 0);
                    },
                ));
            }
        }
        for k in 0..512 {
            cases.push(tx_case(
                name("signed: proof byte", "relay: proof byte"),
                resign,
                move |t| {
                    let at = (k * 7919) % t.proof.len();
                    t.proof[at] ^= 1 << (k % 8);
                },
            ));
        }
        for k in 0..64 {
            cases.push(tx_case(
                name("signed: proof truncated", "relay: proof truncated"),
                resign,
                move |t| {
                    let len = t.proof.len() * k / 64;
                    t.proof.truncate(len);
                },
            ));
        }
        for extra in [1, 2, 7, 64, 1000, frith_shield::PROOF_LIMIT] {
            cases.push(tx_case(
                name("signed: proof extended", "relay: proof extended"),
                resign,
                move |t| {
                    t.proof.extend(std::iter::repeat_n(0xa5, extra));
                },
            ));
        }
        // The rival payment's valid proof, on this payment's fields.
        cases.push(Case {
            family: name(
                "signed: proof of another payment",
                "relay: proof of another payment",
            ),
            make: Box::new(move |w| {
                let mut t = w.tx.clone();
                t.proof = w.rival.proof.clone();
                if resign {
                    t.sign(&w.id, &w.key).unwrap();
                }
                Attack::Tx(t)
            }),
        });
    }
    for k in 0..16 {
        cases.push(Case {
            family: "fresh one-time key",
            make: Box::new(move |w| {
                let mut t = w.tx.clone();
                let (signer, key) = Tx::one_time_key().unwrap();
                t.signer = signer;
                if k % 2 == 0 {
                    t.proof = w.rival.proof.clone();
                }
                t.sign(&w.id, &key).unwrap();
                Attack::Tx(t)
            }),
        });
    }
    // Every length but the right ones: 2,592 for keys and 4,627 for signatures.
    for len in [0, 1, 32, 2591, 2593, 4626, 4628, 4629] {
        cases.push(tx_case("signer or signature length", false, move |t| {
            if len < 3000 {
                t.signer.resize(len, 0);
            } else {
                t.signature.resize(len, 0);
            }
        }));
    }
    for k in 0..64 {
        cases.push(tx_case("signature byte", false, move |t| {
            let at = (k * 73) % t.signature.len();
            t.signature[at] ^= 0x80;
        }));
    }
}

fn header_families(cases: &mut Vec<Case>) {
    for v in (0..64u32).chain([u32::MAX, u32::MAX / 2, 1 << 31]) {
        cases.push(block_case("header: version", false, true, move |_, b| {
            if v != frith_core::params::VERSION {
                b.header.version = v;
            } else {
                b.header.version = v + 1000;
            }
        }));
    }
    for bit in 0..384 {
        cases.push(block_case(
            "header: network bit",
            false,
            true,
            move |_, b| {
                flip(&mut b.header.chain, bit);
            },
        ));
        cases.push(block_case(
            "header: parent bit",
            false,
            true,
            move |_, b| {
                flip(&mut b.header.prev, bit);
            },
        ));
        cases.push(block_case(
            "header: body hash bit",
            false,
            true,
            move |_, b| {
                flip(&mut b.header.body, bit);
            },
        ));
        cases.push(block_case(
            "header: note root bit",
            false,
            true,
            move |_, b| {
                flip(&mut b.header.notes, bit);
            },
        ));
    }
    for d in (1..=64u64).chain([1000, 1 << 32, u64::MAX / 2]) {
        for up in [true, false] {
            cases.push(block_case("header: height", false, true, move |_, b| {
                b.header.height = if up {
                    b.header.height.wrapping_add(d)
                } else {
                    b.header.height.wrapping_sub(d)
                };
            }));
        }
    }
    for lane in LANES as u8..=255 {
        cases.push(block_case("header: lane", false, false, move |_, b| {
            b.header.lane = lane;
        }));
    }
    for bit in 0..256 {
        cases.push(block_case(
            "header: target bit",
            false,
            false,
            move |_, b| {
                b.header.target[bit / 8] ^= 1 << (bit % 8);
            },
        ));
    }
    for k in 0..100u64 {
        cases.push(block_case(
            "header: time at or before the median",
            false,
            true,
            move |w, b| {
                let mut times: Vec<u64> = (0..=w.c.height())
                    .rev()
                    .take(11)
                    .map(|h| w.c.header(&w.c.at(h).unwrap()).unwrap().time)
                    .collect();
                times.sort_unstable();
                b.header.time = times[times.len() / 2].saturating_sub(k * k);
            },
        ));
        cases.push(block_case(
            "header: time too far ahead",
            false,
            true,
            move |w, b| {
                b.header.time = NOW + w.c.params().max_future + 1 + k * k * 37;
            },
        ));
    }
    for k in 0..64u64 {
        cases.push(block_case(
            "header: nonce without work",
            false,
            false,
            move |w, b| {
                b.header.nonce = k * 1_000_003;
                while works(&w.c, b) {
                    b.header.nonce += 1;
                }
            },
        ));
    }
}

fn body_families(cases: &mut Vec<Case>) {
    for d in amounts() {
        cases.push(block_case(
            "payout: more than earned",
            true,
            true,
            move |_, b| {
                b.payouts[0].1 = b.payouts[0].1.wrapping_add(d);
            },
        ));
        cases.push(block_case(
            "payout: less than earned",
            true,
            true,
            move |_, b| {
                let paid = b.payouts[0].1;
                b.payouts[0].1 = paid - (d % paid).max(1);
            },
        ));
        cases.push(block_case(
            "payout: extra recipient",
            true,
            true,
            move |_, b| {
                b.payouts.push((Hash([9; 48]), d));
            },
        ));
    }
    // Up to MAX_PAYOUTS entries that add up to the reward are valid.
    for n in [
        0usize,
        MAX_PAYOUTS + 1,
        MAX_PAYOUTS + 2,
        2 * MAX_PAYOUTS,
        1000,
    ] {
        cases.push(block_case(
            "payout: recipient count",
            true,
            true,
            move |_, b| {
                let total = b.payouts[0].1;
                b.payouts = (0..n)
                    .map(|i| {
                        (
                            Hash([7; 48]),
                            total / n as u64 + u64::from((i as u64) < total % n as u64),
                        )
                    })
                    .collect();
            },
        ));
    }
    for k in 1..=32usize {
        cases.push(block_case(
            "payout: zero-amount entries",
            true,
            true,
            move |_, b| {
                for _ in 0..k {
                    b.payouts.push((Hash([8; 48]), 0));
                }
            },
        ));
    }
    let mut bad_owners = vec![];
    let mut x = 1u64;
    while bad_owners.len() < 64 {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let mut h = Hash([0; 48]);
        for (i, b) in h.0.iter_mut().enumerate() {
            *b = (x >> ((i % 8) * 8)) as u8 ^ (i as u8).wrapping_mul(31);
        }
        h.0[0] = 0xff;
        h.0[7] = 0xff;
        if digest(&h).is_none() {
            bad_owners.push(h);
        }
    }
    for owner in bad_owners {
        cases.push(block_case(
            "payout: unencodable recipient",
            true,
            true,
            move |_, b| {
                b.payouts[0].0 = owner;
            },
        ));
    }
    for n in [2usize, 3, MAX_TXS, MAX_TXS + 1, MAX_TXS + 8] {
        cases.push(block_case(
            "transactions: one payment repeated",
            true,
            true,
            move |w, b| {
                b.txs = vec![w.tx.clone(); n];
            },
        ));
    }
    cases.push(block_case(
        "transactions: two spends of one note",
        true,
        true,
        |w, b| {
            b.txs.push(w.rival.clone());
        },
    ));
    cases.push(block_case(
        "transactions: rival first",
        true,
        true,
        |w, b| {
            b.txs.insert(0, w.rival.clone());
        },
    ));
    cases.push(block_case(
        "transactions: payment removed, fee kept",
        true,
        true,
        |_, b| {
            b.txs.clear();
        },
    ));
    // A block carrying each kind of altered payment, signed by its creator.
    for k in 0..256usize {
        cases.push(block_case(
            "transactions: altered payment inside",
            true,
            true,
            move |w, b| {
                let mut t = w.tx.clone();
                match k % 4 {
                    0 => flip(&mut t.nullifiers[k % 2], k),
                    1 => flip(&mut t.outputs[k % 2], k),
                    2 => t.fee += k as u64 + 1,
                    _ => {
                        let at = (k * 7919) % t.proof.len();
                        t.proof[at] ^= 1;
                    }
                }
                t.sign(&w.id, &w.key).unwrap();
                b.txs = vec![t];
            },
        ));
    }
}

fn byte_families(cases: &mut Vec<Case>) {
    for k in 0..1000usize {
        cases.push(Case {
            family: "bytes: truncated block",
            make: Box::new(move |w| {
                let mut bytes = encode(&w.honest);
                bytes.truncate(bytes.len() * k / 1000);
                Attack::Bytes(bytes)
            }),
        });
        cases.push(Case {
            family: "bytes: one byte changed",
            make: Box::new(move |w| {
                let mut bytes = encode(&w.honest);
                let at = (k * 104_729) % bytes.len();
                bytes[at] = bytes[at].wrapping_add(1 + (k % 255) as u8);
                Attack::Bytes(bytes)
            }),
        });
    }
    for k in 1..=64usize {
        cases.push(Case {
            family: "bytes: trailing data",
            make: Box::new(move |w| {
                let mut bytes = encode(&w.honest);
                bytes.extend((0..k).map(|i| i as u8));
                Attack::Bytes(bytes)
            }),
        });
    }
    for k in 0..32usize {
        cases.push(Case {
            family: "bytes: oversized block",
            make: Box::new(move |_| {
                Attack::Bytes(vec![k as u8; frith_core::chain::MAX_BLOCK + 1 + k])
            }),
        });
    }
}

fn reason(e: &str) -> String {
    // Drops transaction indexes and hashes so the reasons group.
    let mut s: String = e.chars().filter(|c| !c.is_ascii_digit()).collect();
    if let Some(i) = s.find("Orphan(") {
        s.truncate(i + 6);
    }
    s
}

#[test]
fn every_generated_attack_is_refused() {
    let full = std::env::var("FRITH_CAMPAIGN").is_ok_and(|v| v == "full");
    let step = if full { 1 } else { 97 };
    let mut w = world();
    let mut cases = vec![];
    tx_families(&mut cases);
    header_families(&mut cases);
    body_families(&mut cases);
    byte_families(&mut cases);
    let tip = w.c.tip();
    let root = w.c.state.note_root();
    let mut report: BTreeMap<&str, BTreeMap<String, usize>> = BTreeMap::new();
    let (mut ran, mut failures) = (0, vec![]);
    for (i, case) in cases.iter().enumerate().filter(|(i, _)| i % step == 0) {
        ran += 1;
        let attack = (case.make)(&w);
        let c = &mut w.c;
        let outcome = catch_unwind(AssertUnwindSafe(|| match attack {
            Attack::Tx(t) => c.check_tx(&t).map_err(|e| format!("{e:?}")),
            Attack::Block(b) => c.accept(&b, NOW).map(|_| ()).map_err(|e| format!("{e:?}")),
            Attack::Bytes(b) => c
                .accept_bytes(&b, NOW)
                .map(|_| ())
                .map_err(|e| format!("{e:?}")),
        }));
        let result = match outcome {
            Err(_) => "PANIC".to_string(),
            Ok(Ok(())) => "ACCEPTED".to_string(),
            Ok(Err(e)) => reason(&e),
        };
        if result == "PANIC"
            || result == "ACCEPTED"
            || w.c.tip() != tip
            || w.c.state.note_root() != root
        {
            failures.push(format!("case {i} ({}): {result}", case.family));
            assert!(w.c.tip() == tip, "{failures:?} changed the chain; stopping");
        }
        *report
            .entry(case.family)
            .or_default()
            .entry(result)
            .or_default() += 1;
    }
    println!("{} cases generated, {ran} run\n", cases.len());
    for (family, results) in &report {
        let n: usize = results.values().sum();
        let list: Vec<String> = results.iter().map(|(r, k)| format!("{r} {k}")).collect();
        println!("| {family} | {n} | {} |", list.join(", "));
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(full || ran > 100);
    assert!(cases.len() >= 10_000, "{} cases", cases.len());
    // The honest block is still accepted after all of it.
    assert!(matches!(
        w.c.accept(&w.honest, NOW),
        Ok(Accepted::Best { .. })
    ));
}
