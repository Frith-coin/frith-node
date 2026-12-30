//! Mutation fuzzing of every decoder and validator that reads untrusted bytes.
//!
//! The default run is short. For a longer campaign:
//! `FRITH_FUZZ_ROUNDS=200000 FRITH_FUZZ_SEED=7 cargo test --release -p frith-core --test fuzz`
//! The payment and block it alters hold fresh keys each time, so a failure saves the input
//! that caused it. `FRITH_FUZZ_INPUT=FILE` gives that to the same reader again.
use frith_core::{
    Hash,
    chain::{Accepted, Chain},
    decode, encode, hash,
    params::{LANES, Params},
    pow::Hasher,
    tx::{Block, Header, Tx},
    wallet::{Address, Secrets, View, Wallet},
};

const NOW: u64 = 2_000_000;

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
/// Deterministic byte stream: one seed always makes the same choices.
struct Stream {
    seed: u64,
    counter: u64,
    buf: Vec<u8>,
}
impl Stream {
    fn new(seed: u64) -> Self {
        Self {
            seed,
            counter: 0,
            buf: vec![],
        }
    }
    fn byte(&mut self) -> u8 {
        if self.buf.is_empty() {
            self.counter += 1;
            let h = hash(
                "fuzz",
                &[&self.seed.to_le_bytes(), &self.counter.to_le_bytes()],
            );
            self.buf = h.0.to_vec();
        }
        self.buf.pop().expect("refilled")
    }
    fn below(&mut self, n: usize) -> usize {
        let v = u32::from_le_bytes([self.byte(), self.byte(), self.byte(), self.byte()]);
        v as usize % n.max(1)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    /// Bit flips, byte changes, cuts, insertions and splices, as fuzzers make them.
    fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
        let mut v = input.to_vec();
        for _ in 0..1 + self.below(4) {
            let at = self.below(v.len() + 1);
            match self.below(6) {
                0 if !v.is_empty() => {
                    let i = at.min(v.len() - 1);
                    v[i] ^= 1 << self.below(8);
                }
                1 if !v.is_empty() => {
                    let i = at.min(v.len() - 1);
                    v[i] = [0, 0xff, 0x7f, 0x80, 1][self.below(5)];
                }
                2 => v.truncate(at),
                3 => {
                    let n = 1 + self.below(16);
                    let extra = self.bytes(n);
                    v.splice(at..at, extra);
                }
                4 if v.len() > 1 => {
                    let end = (at + 1 + self.below(64)).min(v.len());
                    v.drain(at.min(end)..end);
                }
                _ => {
                    // Repeat a slice, as length-field confusion often does.
                    let end = (at + self.below(32)).min(v.len());
                    let copy = v[at.min(end)..end].to_vec();
                    v.splice(at..at, copy);
                }
            }
        }
        v
    }
}

fn mine(c: &mut Chain, miner: Hash, txs: &[Tx]) -> Block {
    let t = c.header(&c.tip()).unwrap().time + c.params().spacing;
    let lane = (c.height() % LANES as u64) as u8;
    let mut b = c.template(lane, txs, t, &|r| vec![(miner, r)]).unwrap();
    let seed = c.next_seed();
    let mut h = Hasher::new(c.params().pow, false);
    while h.hash(b.header.lane, &seed, &encode(&b.header)).unwrap() > b.header.target {
        b.header.nonce += 1;
    }
    assert!(matches!(c.accept(&b, NOW), Ok(Accepted::Best { .. })));
    b
}
fn rescan(c: &Chain, s: &Secrets) -> Wallet {
    let mut w = Wallet::new(s.clone(), c.params()).unwrap();
    for h in 1..=c.height() {
        let b = c.block(&c.at(h).unwrap()).unwrap().unwrap();
        w.scan(c.params(), &b, &c.state.tree, c.leaves_added(h));
    }
    w
}

/// A chain whose tip holds a real private payment, and a second valid payment not yet
/// mined. Any valid variant of the tip block can only be a side branch.
fn sample() -> (Chain, Tx, Block) {
    let (a, b) = (Secrets::generate(), Secrets::generate());
    let c = Secrets::generate().address().unwrap().owner;
    let owners = [a.address().unwrap().owner, b.address().unwrap().owner, c];
    let mut c = Chain::memory(Params::test(owners)).unwrap();
    let miner = Secrets::generate().address().unwrap().owner;
    for _ in 0..4 {
        mine(&mut c, miner, &[]);
    }
    let pay = |c: &Chain, s: &Secrets| {
        let view = View {
            params: c.params(),
            tree: &c.state.tree,
            spent: &|n| c.state.is_spent(n),
        };
        let to = Secrets::generate().address().unwrap();
        rescan(c, s).pay(&view, &to, 500, 10).unwrap()
    };
    let first = pay(&c, &a);
    let block = mine(&mut c, miner, &[first]);
    let second = pay(&c, &b);
    (c, second, block)
}

/// Gives `input`, altered from `original`, to one reader: of transactions, blocks, headers,
/// addresses, or all but the last for bytes that were never any of them.
fn feed(chain: &mut Chain, kind: u8, input: &[u8], original: &[u8]) {
    match kind {
        0..=2 if input == original => {}
        0 => {
            if let Some(t) = decode::<Tx>(input) {
                // Anything that still decodes must be refused, or be the same payment.
                assert!(
                    chain.check_tx(&t).is_err() || encode(&t) == original,
                    "mutated transaction accepted"
                );
            }
        }
        1 => {
            let r = chain.accept_bytes(input, NOW);
            assert!(
                !matches!(r, Ok(Accepted::Best { .. })),
                "mutated block became the tip"
            );
        }
        2 => {
            let _ = decode::<Header>(input).map(|h| h.id());
        }
        3 => {
            let text = input.iter().filter(|b| b.is_ascii());
            let text: String = text.map(|b| char::from(*b)).collect();
            assert!(
                text.as_bytes() == original || text.parse::<Address>().is_err(),
                "mutated address parsed"
            );
        }
        _ => {
            assert!(decode::<Tx>(input).is_none_or(|t| chain.check_tx(&t).is_err()));
            let _ = decode::<Block>(input);
            assert!(chain.accept_bytes(input, NOW).is_err());
        }
    }
}

#[test]
fn mutated_inputs_never_panic_or_change_state() {
    let seed = setting("FRITH_FUZZ_SEED", 1);
    let rounds = setting("FRITH_FUZZ_ROUNDS", 1_500);
    let (mut chain, tx, block) = sample();
    if let Ok(file) = std::env::var("FRITH_FUZZ_INPUT") {
        let saved = std::fs::read(file).unwrap();
        let (kind, input) = saved.split_first().expect("a saved input");
        return feed(&mut chain, *kind, input, &[]);
    }
    let (tx_bytes, block_bytes) = (encode(&tx), encode(&block));
    let header_bytes = encode(&block.header);
    let address = Secrets::generate().address().unwrap().to_string();
    let state = (chain.tip(), chain.state.issued(), chain.height());
    let mut s = Stream::new(seed);
    for round in 0..rounds {
        let kind = (round % 5) as u8;
        let original = match kind {
            0 => &tx_bytes[..],
            1 => &block_bytes,
            2 => &header_bytes,
            3 => address.as_bytes(),
            _ => &[],
        };
        let input = match kind {
            0..=3 => s.mutate(original),
            _ => {
                let len = s.below(512);
                s.bytes(len)
            }
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            feed(&mut chain, kind, &input, original)
        }));
        if outcome.is_err() {
            let file = std::env::temp_dir().join(format!("frith-fuzz-{seed}-{round}.bin"));
            let saved = std::fs::write(&file, [&[kind], &input[..]].concat());
            panic!(
                "failed at seed {seed} round {round}; input in {}: {saved:?}",
                file.display()
            );
        }
    }
    assert_eq!(
        (chain.tip(), chain.state.issued(), chain.height()),
        state,
        "fuzzing changed the chain"
    );
    // The unmutated inputs are still good, so the harness was testing real inputs.
    chain.check_tx(&tx).unwrap();
}

#[test]
fn damaged_wallet_files_never_open() {
    let mut s = Stream::new(setting("FRITH_FUZZ_SEED", 1));
    let secrets = Secrets::generate();
    let locked = secrets.lock(b"fuzzing password").unwrap();
    // Each attempt that reaches the key derivation costs about a second, so few are run.
    for _ in 0..4 {
        let bytes = s.mutate(&locked);
        if bytes != locked {
            let opened = Secrets::unlock(&bytes, b"fuzzing password");
            assert!(opened.is_none(), "damaged wallet opened");
        }
    }
    for len in [0, 7, 8, 64, 4096] {
        let junk = s.bytes(len);
        assert!(Secrets::unlock(&junk, b"fuzzing password").is_none());
    }
}
