//! Exchange wallets opened to one exchange, and proofs of where a payment's coins came from.
use frith_core::{
    Hash,
    chain::{Accepted, Chain},
    encode,
    origin::{self, Flaw, MAX_STEPS, Recorded, Source},
    params::{LANES, Params},
    pow::Hasher,
    share::{self, Link},
    tx::{Block, Tx},
    wallet::{Address, Error, Kind, Secrets, View, Wallet},
};

const NOW: u64 = 2_000_000;
const FEE: u64 = 10;

fn mine(c: &mut Chain, miner: Hash, txs: &[Tx]) -> Block {
    let time = c.header(&c.tip()).unwrap().time + c.params().spacing;
    let lane = (c.height() % LANES as u64) as u8;
    let pay = |reward| vec![(miner, reward)];
    let mut b = c.template(lane, txs, time, &pay).unwrap();
    assert_eq!(b.txs.len(), txs.len(), "a transaction was left out");
    let seed = c.next_seed();
    let mut h = Hasher::new(c.params().pow, false);
    while h.hash(b.header.lane, &seed, &encode(&b.header)).unwrap() > b.header.target {
        b.header.nonce += 1;
    }
    assert!(matches!(c.accept(&b, NOW), Ok(Accepted::Best { .. })));
    b
}
fn start(founder: &Secrets) -> Chain {
    let other = || owner(&Secrets::generate());
    Chain::memory(Params::test([owner(founder), other(), other()])).unwrap()
}
fn owner(s: &Secrets) -> Hash {
    s.address().unwrap().owner
}
fn scanned(c: &Chain, s: &Secrets) -> Wallet {
    let mut w = Wallet::new(s.clone(), c.params()).unwrap();
    for h in 1..=c.height() {
        let r = recorded(c, h).unwrap();
        w.scan_leaves(c.params(), &r.block, &r.leaves, r.first);
    }
    w
}
fn balance(c: &Chain, s: &Secrets) -> u64 {
    scanned(c, s).balance(&|n| c.state.is_spent(n))
}
fn recorded(c: &Chain, height: u64) -> Option<Recorded> {
    let block = c.block(&c.at(height)?).ok()??;
    let added = c.leaves_added(height);
    Some(Recorded {
        block,
        first: added.start,
        leaves: c.state.tree.leaves().get(added)?.to_vec(),
    })
}
fn pay(c: &Chain, from: &Secrets, to: &Address, amount: u64) -> Tx {
    let v = View {
        params: c.params(),
        tree: &c.state.tree,
        spent: &|n| c.state.is_spent(n),
    };
    scanned(c, from).pay(&v, to, amount, FEE).unwrap()
}
fn deposit(exchange: &Secrets, customer: u64) -> Address {
    Address {
        exchange: true,
        reference: Some(customer.to_be_bytes()),
        ..exchange.address().unwrap()
    }
}
fn plan(c: &Chain, s: &Secrets, tx: &Tx, height: u64) -> Result<origin::Plan, Error> {
    let chain = *c.chain_id();
    scanned(c, s).origins(chain, tx.id(&chain), height, &|h, id| {
        let txs = recorded(c, h)?.block.txs;
        txs.into_iter().find(|t| t.id(&chain) == *id)
    })
}

#[test]
fn a_link_shows_one_wallet_to_one_exchange_and_moves_nothing() {
    let (founder, customer, exchange) = (
        Secrets::generate(),
        Secrets::generate_as(Kind::Exchange, ""),
        Secrets::generate(),
    );
    let mut c = start(&founder);
    let nobody = owner(&Secrets::generate());
    for _ in 0..4 {
        mine(&mut c, nobody, &[]);
    }
    let tx = pay(&c, &founder, &customer.address().unwrap(), 5_000);
    mine(&mut c, nobody, &[tx]);
    let out = pay(&c, &customer, &deposit(&exchange, 42), 1_200);
    mine(&mut c, nobody, &[out]);

    let sealed = Link::seal(&customer, *c.chain_id(), &deposit(&exchange, 42)).unwrap();
    let link = Link::open(&exchange, &sealed).expect("the exchange reads it");
    assert_eq!(link.reference, 42u64.to_be_bytes());
    assert_eq!(link.chain, *c.chain_id());
    assert!(link.wallet.spend.is_none());
    assert_eq!(balance(&c, &link.wallet), 3_800 - FEE);
    // The deposit shows the exchange which wallet sent it, and it is the linked one.
    let got = scanned(&c, &exchange);
    assert_eq!(got.notes[0].origin.sender, Some(owner(&link.wallet)));
    // Its movements add up without the ledger.
    let mut sum = 0i64;
    let mut w = Wallet::new(link.wallet.clone(), c.params()).unwrap();
    for h in 1..=c.height() {
        let r = recorded(&c, h).unwrap();
        w.scan_leaves(c.params(), &r.block, &r.leaves, r.first);
        for m in w.movements(c.chain_id(), &r.block) {
            sum += if m.credit { 1 } else { -1 } * m.value as i64;
        }
    }
    assert_eq!(sum, 3_800 - FEE as i64);

    // A viewing copy cannot pay.
    let v = View {
        params: c.params(),
        tree: &c.state.tree,
        spent: &|n| c.state.is_spent(n),
    };
    let stolen = scanned(&c, &link.wallet).pay(&v, &exchange.address().unwrap(), 1, FEE);
    assert_eq!(stolen.err(), Some(Error::KeyMissing));

    // Nobody else reads it, and a changed byte anywhere spoils it.
    assert!(Link::open(&customer, &sealed).is_none());
    assert!(Link::open(&Secrets::generate(), &sealed).is_none());
    for at in [0, 8, 900, 1_576, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert!(Link::open(&exchange, &bad).is_none(), "byte {at}");
    }
    assert!(Link::open(&exchange, &sealed[..1_000]).is_none());
    assert!(Link::open(&exchange, &[]).is_none());
    // A spend key left in by a changed wallet is dropped, not kept.
    let mut careless = Link::open(&exchange, &sealed).unwrap();
    careless.wallet = customer.clone();
    let careless = share::seal(&deposit(&exchange, 42), "link 1", &careless).unwrap();
    let opened = Link::open(&exchange, &careless).unwrap();
    assert!(opened.wallet.spend.is_none());
    // Sealed as something else, it is not a link.
    assert!(origin::open(&exchange, &sealed).is_none());

    // Only an exchange's numbered deposit address can be linked to.
    let plain = exchange.address().unwrap();
    let unnumbered = Address {
        reference: None,
        ..deposit(&exchange, 1)
    };
    for to in [plain, unnumbered] {
        assert!(Link::seal(&customer, *c.chain_id(), &to).is_err());
    }
}

/// An exchange wallet stays one: its file and its words say so, and no other reading of
/// them gives an ordinary wallet with its coins.
#[test]
fn an_exchange_wallet_never_becomes_an_ordinary_one() {
    let w = Secrets::generate_as(Kind::Exchange, "");
    let file = w.lock(b"a password").unwrap();
    let opened = Secrets::unlock(&file, b"a password").unwrap();
    assert!(opened.is_exchange() && owner(&opened) == owner(&w));
    assert!(Secrets::unlock(&file, b"another one").is_none());
    let watching = w.watch_only().lock(b"a password").unwrap();
    let watching = Secrets::unlock(&watching, b"a password").unwrap();
    assert!(watching.is_exchange() && watching.spend.is_none());

    let words = opened.words().unwrap().join(" ");
    let again = Secrets::restore(&words, "").unwrap();
    assert!(again.is_exchange() && owner(&again) == owner(&w));

    // The same random bits as an ordinary wallet are another wallet.
    let ordinary = Secrets::recover(w.entropy.unwrap().0, Kind::Ordinary, "");
    assert_ne!(owner(&ordinary), owner(&w));
    let ordinary = Secrets::restore(&ordinary.words().unwrap().join(" "), "").unwrap();
    assert!(!ordinary.is_exchange());
}

/// Exchange addresses take deposits only from exchange wallets. The paid exchange sees the
/// kind of wallet; another exchange and strangers learn nothing.
#[test]
fn an_exchange_accepts_only_exchange_wallets() {
    let [founder, exchange, rival] = [0; 3].map(|_| Secrets::generate());
    let trade = Secrets::generate_as(Kind::Exchange, "");
    let to = deposit(&exchange, 7);
    let mut c = start(&founder);
    let nobody = owner(&Secrets::generate());
    for _ in 0..4 {
        mine(&mut c, nobody, &[]);
    }
    // An ordinary wallet pays the exchange wallet like any other, and is not named to it.
    let tx = pay(&c, &founder, &trade.address().unwrap(), 2_000);
    mine(&mut c, nobody, &[tx]);
    assert_eq!(scanned(&c, &trade).notes[0].origin.sender, None);

    // An ordinary wallet refuses, alone, in a batch and when only planning.
    let friend = rival.address().unwrap();
    let tx = {
        let v = View {
            params: c.params(),
            tree: &c.state.tree,
            spent: &|n| c.state.is_spent(n),
        };
        let w = scanned(&c, &founder);
        let refused = Some(Error::NotForExchange);
        assert_eq!(w.pay(&v, &to, 500, FEE).err(), refused);
        let batch = [(friend.clone(), 5), (to.clone(), 5)];
        assert_eq!(w.pay_many(&v, &batch, FEE).err(), refused);
        assert_eq!(w.pay_request(&v, &batch, FEE).err(), refused);
        // A changed program pays anyway, and the exchange sees that the mark is missing.
        let mut plan = w.pay_request(&v, &[(friend.clone(), 300)], FEE).unwrap();
        plan.outputs[0].0 = to.to_string();
        w.sign_request(c.params(), &plan).unwrap()
    };
    mine(&mut c, nobody, &[tx]);
    let tx = pay(&c, &trade, &to, 500);
    mine(&mut c, nobody, &[tx]);
    // An exchange wallet pays anyone else as privately as any other.
    let tx = pay(&c, &trade, &friend, 400);
    mine(&mut c, nobody, &[tx]);

    let seen = |s: &Secrets| -> Vec<_> {
        let notes = scanned(&c, s).notes;
        let each = notes.iter().map(|n| (n.note.value, n.origin));
        each.map(|(v, o)| (v, o.sender, o.exchange_wallet))
            .collect()
    };
    assert_eq!(
        seen(&exchange),
        [
            (300, Some(owner(&founder)), false),
            (500, Some(owner(&trade)), true)
        ]
    );
    assert_eq!(seen(&rival), [(400, None, false)]);
    let sealed = Link::seal(&trade, *c.chain_id(), &to).unwrap();
    assert!(Link::open(&exchange, &sealed).is_some());
    for other in [&rival, &trade, &founder] {
        assert!(Link::open(other, &sealed).is_none());
    }
}

/// A founder allocation pays a friend and leaves change; the change and a mining reward
/// then go to an exchange.
#[test]
fn an_origin_report_proves_the_coins_behind_a_payment() {
    let me = Secrets::generate_as(Kind::Exchange, "");
    let exchange = Secrets::generate();
    let mut c = start(&me);
    let nobody = owner(&Secrets::generate());
    for _ in 0..4 {
        mine(&mut c, owner(&me), &[]);
    }
    let friend = Secrets::generate().address().unwrap();
    let to_friend = pay(&c, &me, &friend, 700);
    mine(&mut c, nobody, &[to_friend]);
    let all = balance(&c, &me);
    // More than any one note holds, so it takes two.
    let w = scanned(&c, &me);
    let mut values: Vec<u64> = w
        .unspent(&|n| c.state.is_spent(n))
        .iter()
        .map(|o| o.note.value)
        .collect();
    values.sort_unstable_by_key(|v| std::cmp::Reverse(*v));
    assert!(values.len() > 1 && all > values[0]);
    let amount = values[0] + 1;
    let tx = pay(&c, &me, &deposit(&exchange, 7), amount);
    let height = mine(&mut c, nobody, std::slice::from_ref(&tx))
        .header
        .height;

    let plan = plan(&c, &me, &tx, height).unwrap();
    assert!(plan.complete && plan.steps.len() >= 2 && plan.hidden == 0);
    // The payment to the friend took one note; its other input is shown to be empty.
    assert!(!plan.empty.is_empty() && plan.empty.iter().all(|e| e.tx != plan.tx));
    let to = exchange.address().unwrap();
    let sealed = origin::prove(&me, &plan, &to).unwrap();
    let report = origin::open(&exchange, &sealed).expect("the exchange reads it");
    assert!(origin::open(&me, &sealed).is_none());
    let at = |h| recorded(&c, h);
    let p = c.params();
    let seen = origin::verify(&report, p, &to.owner, &at).unwrap();
    assert!(seen.covered >= amount, "{} of {amount}", seen.covered);
    assert_eq!(seen.hidden, 0);
    let ends = seen.steps.iter().map(|s| s.source);
    for s in ends.clone() {
        assert!(
            matches!(
                s,
                Source::Reward(_)
                    | Source::Allocation
                    | Source::Payment {
                        explained: true,
                        ..
                    }
            ),
            "{s:?}"
        );
    }
    assert!(ends.clone().any(|s| !matches!(s, Source::Payment { .. })));

    // It convinces nobody it was not made for, and on no other network.
    let other = owner(&Secrets::generate());
    let flaw = |r: &origin::Report| origin::verify(r, p, &to.owner, &at).err();
    assert_eq!(
        origin::verify(&report, p, &other, &at).err(),
        Some(Flaw::Proof(0))
    );
    let mut r = report.clone();
    r.chain = other;
    assert_eq!(flaw(&r), Some(Flaw::Network));
    // Claims that the chain or the proofs do not bear out.
    let change = |f: &dyn Fn(&mut origin::Report)| {
        let mut r = report.clone();
        f(&mut r);
        flaw(&r)
    };
    assert_eq!(change(&|r| r.steps.clear()), Some(Flaw::Shape));
    assert_eq!(
        change(&|r| r.steps.push(r.steps[0].clone())),
        Some(Flaw::Shape)
    );
    assert_eq!(
        change(&|r| r.steps = vec![r.steps[0].clone(); MAX_STEPS + 1]),
        Some(Flaw::Shape)
    );
    assert_eq!(
        change(&|r| r.steps[0].coin.value += 1),
        Some(Flaw::Chain(0))
    );
    assert_eq!(change(&|r| r.steps[0].height -= 1), Some(Flaw::Chain(0)));
    assert_eq!(
        change(&|r| r.steps[0].nullifier = other),
        Some(Flaw::Chain(0))
    );
    assert_eq!(change(&|r| r.steps[0].tx = other), Some(Flaw::Unrelated(0)));
    assert_eq!(change(&|r| r.tx = other), Some(Flaw::Unrelated(0)));
    // Two true notes of the payment, each with the other's nullifier; then one used twice.
    let of_payment: Vec<usize> = (0..report.steps.len())
        .filter(|i| report.steps[*i].tx == report.tx)
        .collect();
    assert_eq!(of_payment.len(), 2);
    let (a, b) = (of_payment[0], of_payment[1]);
    let swapped = change(&|r| {
        r.steps[a].nullifier = report.steps[b].nullifier;
        r.steps[b].nullifier = report.steps[a].nullifier;
    });
    assert_eq!(swapped, Some(Flaw::Proof(a)));
    let twice = change(&|r| r.steps[a].nullifier = report.steps[b].nullifier);
    assert_eq!(twice, Some(Flaw::Shape));

    // Leaving a source out shows, and it cannot be passed off as an empty input.
    let mut r = report.clone();
    let left_out = r.steps.remove(b);
    let fewer = origin::verify(&r, p, &to.owner, &at);
    if let Ok(v) = fewer {
        assert!(v.covered < amount && v.hidden >= 1);
        r.empty[0].tx = left_out.tx;
        r.empty[0].nullifier = left_out.nullifier;
        assert_eq!(flaw(&r), Some(Flaw::Empty(0)));
    } else {
        // The rest of the history hung on it.
        assert!(matches!(fewer, Err(Flaw::Unrelated(_) | Flaw::Empty(_))));
    }
    let mut r = report.clone();
    r.empty.clear();
    let silent = origin::verify(&r, p, &to.owner, &at).unwrap();
    assert_eq!(silent.hidden, report.empty.len());
    assert_eq!(
        change(&|r| r.empty.push(r.empty[0].clone())),
        Some(Flaw::Shape)
    );
    assert_eq!(
        change(&|r| r.empty[0].nullifier = other),
        Some(Flaw::Empty(0))
    );
    assert_eq!(change(&|r| r.empty[0].tx = r.tx), Some(Flaw::Empty(0)));
    // Whole payment, one source shown: what it covers and what is hidden say so.
    let mut r = report.clone();
    r.empty.clear();
    r.steps.retain(|s| s.nullifier == report.steps[a].nullifier);
    let one = origin::verify(&r, p, &to.owner, &at).unwrap();
    assert!(one.covered < amount);
    assert_eq!(one.hidden, 1);
    // Someone else's payment has no history here.
    assert_eq!(
        self::plan(&c, &Secrets::generate(), &tx, height).err(),
        Some(Error::Unknown)
    );
}
