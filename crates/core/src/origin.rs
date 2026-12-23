//! Origin reports: an owner's proof, for one exchange, of where the coins in a payment
//! came from.
//!
//! The report follows the payment back through the owner's own transactions to the mining
//! rewards and payments that funded it. Each step opens one spent note and proves which
//! transaction spent it, without the key that would reveal the wallet's other spending.
//!
//! The proof is an ordinary transfer proof over a tree that holds only that note:
//! - its public fee is the note's value, so an input must carry that value, and only a
//!   note in the tree can have any;
//! - it states that the second input holds nothing, so the first nullifier is that of the
//!   note shown.
//!
//! A transaction always has two inputs, and one may have held nothing. The owner proves that
//! too, with a proof of fee zero whose outputs are opened as worth zero. Otherwise it could
//! hide a second source, and the reader is told how many inputs stay unaccounted for.
//!
//! Such a proof is no transaction: its tree is not the chain's, and what it is bound to
//! carries another hash domain.
use crate::{
    Hash, digest, digest_bytes, hash,
    params::Params,
    share,
    state::{allocation_notes, reward_notes},
    tx::{Block, Tx},
    wallet::{Address, Error, Secrets, Wallet},
};
use frith_shield::{
    Digest, Input, Keys, Note, OUTPUTS, Path, Statement, Terms, Witness,
    hash::{hash_bytes, random_digest},
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

/// Most inputs one report proves: each takes seconds to prove and about 480 KB.
/// shortcut: a longer history stops here and says so; split it over several reports.
pub const MAX_STEPS: usize = 32;
const KIND: &str = "origin 1";

/// A note opened to the reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coin {
    pub owner: Hash,
    pub value: u64,
    pub blind: Hash,
    pub position: u32,
    /// The block that recorded it.
    pub entered: u64,
}
impl Coin {
    fn note(&self) -> Option<Note> {
        Some(Note {
            owner: digest(&self.owner)?,
            value: self.value,
            blind: digest(&self.blind)?,
        })
    }
}
/// One note that the transaction `tx`, recorded at `height`, spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub tx: Hash,
    pub height: u64,
    pub coin: Coin,
    /// The receiving address of the owner's wallet the note was paid to.
    pub address: u32,
    /// What kind of income the note was. Only the owner is told this way; a reader works
    /// it out from the chain.
    pub reward: bool,
    pub own: bool,
}
/// An input of the transaction `tx`, recorded at `height`, that held nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Empty {
    pub tx: Hash,
    pub height: u64,
    /// The receiving address whose keys signed, and the nullifier of its one real note.
    pub address: u32,
    pub first: Hash,
}
/// What a report would show, before anything is proven.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub chain: Hash,
    pub tx: Hash,
    pub steps: Vec<Step>,
    pub empty: Vec<Empty>,
    /// Inputs that can be neither shown nor proven empty.
    pub hidden: usize,
    /// False when [`MAX_STEPS`] cut the history short.
    pub complete: bool,
}
impl Wallet {
    /// Follows the payment `tx`, recorded at `height`, back through this wallet. `find`
    /// reads a transaction of the best chain.
    pub fn origins(
        &self,
        chain: Hash,
        tx: Hash,
        height: u64,
        find: &dyn Fn(u64, &Hash) -> Option<Tx>,
    ) -> Result<Plan, Error> {
        let mut plan = Plan {
            chain,
            tx,
            steps: vec![],
            empty: vec![],
            hidden: 0,
            complete: true,
        };
        let mut seen = HashSet::from([tx]);
        let mut queue = VecDeque::from([(tx, height)]);
        while let Some((tx, height)) = queue.pop_front() {
            let spent = find(height, &tx).ok_or(Error::Unknown)?.nullifiers;
            let mine = self.notes.iter().filter(|o| spent.contains(&o.nullifier));
            let mine: Vec<_> = mine.collect();
            // Whole transactions only, so none looks as if it hid an input.
            if !mine.is_empty() && plan.steps.len() + plan.empty.len() + spent.len() > MAX_STEPS {
                plan.complete = false;
                break;
            }
            if let [o] = mine[..] {
                let keys = self.secrets.keys_at(o.origin.address)?;
                let empty = Empty {
                    tx,
                    height,
                    address: o.origin.address,
                    first: o.nullifier,
                };
                let padding = empty.input(&keys).ok_or(Error::Unknown)?;
                let padding = padding
                    .note
                    .nullifier(&keys.nullifier, padding.path.position);
                match spent.contains(&digest_bytes(&padding)) {
                    true => plan.empty.push(empty),
                    false => plan.hidden += 1,
                }
            }
            for o in mine {
                plan.steps.push(Step {
                    tx,
                    height,
                    coin: Coin {
                        owner: digest_bytes(&o.note.owner),
                        value: o.note.value,
                        blind: digest_bytes(&o.note.blind),
                        position: o.position,
                        entered: o.height,
                    },
                    address: o.origin.address,
                    reward: o.origin.reward,
                    own: o.origin.own,
                });
                if o.origin.own && seen.insert(o.origin.tx) {
                    queue.push_back((o.origin.tx, o.height));
                }
            }
        }
        // Nothing here: another wallet made that payment.
        if plan.steps.is_empty() {
            return Err(Error::Unknown);
        }
        Ok(plan)
    }
}

impl Empty {
    fn input(&self, keys: &Keys) -> Option<Input> {
        let filler = keys.filler(&digest(&self.first)?);
        Some(Input::padding(keys.owner(), filler))
    }
}

/// A step with its proof.
#[derive(Clone, Serialize, Deserialize)]
pub struct Shown {
    pub tx: Hash,
    pub height: u64,
    pub coin: Coin,
    pub nullifier: Hash,
    /// Nullifier of the second input.
    second: Hash,
    outputs: [Hash; OUTPUTS],
    seal: Hash,
    proof: Vec<u8>,
}
/// Proof that an input held nothing.
#[derive(Clone, Serialize, Deserialize)]
pub struct ShownEmpty {
    pub tx: Hash,
    pub height: u64,
    pub nullifier: Hash,
    second: Hash,
    owner: Hash,
    /// Blindings of the two outputs, both worth nothing.
    blinds: [Hash; OUTPUTS],
    seal: Hash,
    proof: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Report {
    pub chain: Hash,
    /// The payment whose coins are explained.
    pub tx: Hash,
    pub steps: Vec<Shown>,
    pub empty: Vec<ShownEmpty>,
}
/// Ties a proof to one exchange, payment and network, so a reader cannot pass it on as
/// made for someone else.
fn binding(chain: &Hash, exchange: &Hash, tx: &Hash) -> Digest {
    hash_bytes(&hash("frith/origin", &[chain, exchange, tx]))
}
fn terms(coin: &Coin, note: &Note) -> Terms {
    Terms {
        anchor: Path::alone(coin.position).root(&note.commitment()),
        fee: coin.value,
        sole: true,
    }
}
/// Nothing in, nothing out, no fee.
fn empty_terms() -> Terms {
    Terms {
        anchor: Digest::default(),
        fee: 0,
        sole: true,
    }
}
/// Proves that `input` goes into a transfer with these terms, next to a worthless one.
/// Returns the outputs, the statement and the proof.
fn show(
    secrets: &Secrets,
    keys: Keys,
    input: Input,
    terms: Terms,
    binding: Digest,
) -> Result<(Vec<Note>, Statement, Vec<u8>), Error> {
    let owner = keys.owner();
    let w = Witness {
        secret: secrets.spend_secret()?,
        keys,
        inputs: [input, Input::padding(owner, random_digest())],
        outputs: vec![Note::new(owner, 0), Note::new(owner, 0)],
        salt: random_digest(),
    };
    let st = w.statement(terms, binding, Digest::default());
    let proof = frith_shield::prove(&w, &st).map_err(|_| Error::Proof)?;
    Ok((w.outputs, st, proof))
}
/// Proves every step of `plan` for the exchange behind `to`, and seals the report to it.
pub fn prove(secrets: &Secrets, plan: &Plan, to: &Address) -> Result<Vec<u8>, Error> {
    let binding = binding(&plan.chain, &to.owner, &plan.tx);
    let steps = plan.steps.iter().map(|s| {
        let note = s.coin.note().ok_or(Error::Amount)?;
        let keys = secrets.keys_at(s.address)?;
        let input = Input::new(note, Path::alone(s.coin.position));
        let (_, st, proof) = show(secrets, keys, input, terms(&s.coin, &note), binding)?;
        Ok(Shown {
            tx: s.tx,
            height: s.height,
            coin: s.coin,
            nullifier: digest_bytes(&st.nullifiers[0]),
            second: digest_bytes(&st.nullifiers[1]),
            outputs: [0, 1].map(|i: usize| digest_bytes(&st.outputs[i])),
            seal: digest_bytes(&st.seal),
            proof,
        })
    });
    let empty = plan.empty.iter().map(|e| {
        let keys = secrets.keys_at(e.address)?;
        let input = e.input(&keys).ok_or(Error::Unknown)?;
        let (outputs, st, proof) = show(secrets, keys, input, empty_terms(), binding)?;
        Ok(ShownEmpty {
            tx: e.tx,
            height: e.height,
            nullifier: digest_bytes(&st.nullifiers[0]),
            second: digest_bytes(&st.nullifiers[1]),
            owner: digest_bytes(&keys.owner()),
            blinds: [0, 1].map(|i: usize| digest_bytes(&outputs[i].blind)),
            seal: digest_bytes(&st.seal),
            proof,
        })
    });
    let report = Report {
        chain: plan.chain,
        tx: plan.tx,
        steps: steps.collect::<Result<_, Error>>()?,
        empty: empty.collect::<Result<_, Error>>()?,
    };
    share::seal(to, KIND, &report)
}
/// Opens a report sealed to the exchange holding `secrets`. Nothing in it is checked yet.
pub fn open(secrets: &Secrets, bytes: &[u8]) -> Option<Report> {
    share::open(secrets, KIND, bytes)
}

/// A block of the best chain with the note tree leaves it recorded.
pub struct Recorded {
    pub block: Block,
    pub leaves: Vec<Digest>,
    /// The tree position of the first of them.
    pub first: usize,
}
/// How a note came into being, read from the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Mined in the block at this height.
    Reward(u64),
    /// One of the network's public founder allocations.
    Allocation,
    /// An output of this transaction, and whether the report explains that one too.
    Payment { tx: Hash, explained: bool },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proven {
    pub tx: Hash,
    pub height: u64,
    pub coin: Coin,
    pub source: Source,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub steps: Vec<Proven>,
    /// Coins proven to have gone into the payment, less its fee.
    pub covered: u64,
    /// Inputs of the explained transactions that were neither shown nor proven empty. Each
    /// may hide another source.
    pub hidden: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flaw {
    /// For another network.
    Network,
    /// No steps, too many, or one shown twice.
    Shape,
    /// Input `0..` of those said to be empty is not part of the history, or not proven.
    Empty(usize),
    /// Step `0..` names something the best chain does not contain.
    Chain(usize),
    /// Step `0..` does not belong to the payment's history.
    Unrelated(usize),
    /// Step `0..` has no valid proof for this exchange.
    Proof(usize),
}
fn source(p: &Params, coin: &Coin, at: &dyn Fn(u64) -> Option<Recorded>) -> Option<Source> {
    let note = coin.note()?;
    let here = at(coin.entered)?;
    let place = (coin.position as usize).checked_sub(here.first)?;
    if *here.leaves.get(place)? != note.commitment() {
        return None;
    }
    let commitment = digest_bytes(&note.commitment());
    if let Some(tx) = here
        .block
        .txs
        .iter()
        .find(|t| t.outputs.contains(&commitment))
    {
        return Some(Source::Payment {
            tx: tx.id(&p.chain_id()),
            explained: false,
        });
    }
    if let Some(mined) = coin.entered.checked_sub(p.maturity)
        && let Some(r) = at(mined)
        && reward_notes(&r.block)?.contains(&note)
    {
        return Some(Source::Reward(mined));
    }
    let given = allocation_notes(p)?;
    given
        .contains(&(coin.entered, note))
        .then_some(Source::Allocation)
}
fn proves(s: &Shown, binding: Digest) -> Option<()> {
    let note = s.coin.note()?;
    let statement = Statement {
        terms: terms(&s.coin, &note),
        nullifiers: [digest(&s.nullifier)?, digest(&s.second)?],
        outputs: s.outputs.iter().map(digest).collect::<Option<_>>()?,
        binding,
        seal: digest(&s.seal)?,
        signer: Digest::default(),
    };
    // Without a value the note need not be in the tree.
    (s.coin.value > 0 && frith_shield::verify(&statement, &s.proof).is_ok()).then_some(())
}
fn proves_empty(s: &ShownEmpty, binding: Digest) -> Option<()> {
    let owner = digest(&s.owner)?;
    let out = |blind: &Hash| {
        Some(Note {
            owner,
            value: 0,
            blind: digest(blind)?,
        })
    };
    let outputs = s.blinds.iter().map(out).collect::<Option<Vec<Note>>>()?;
    let statement = Statement {
        terms: empty_terms(),
        nullifiers: [digest(&s.nullifier)?, digest(&s.second)?],
        outputs: outputs.iter().map(Note::commitment).collect(),
        binding,
        seal: digest(&s.seal)?,
        signer: Digest::default(),
    };
    frith_shield::verify(&statement, &s.proof).ok()
}
/// Checks every step against the best chain and its proof, for the exchange whose owner
/// code is `exchange`. `at` reads the block at a height.
pub fn verify(
    r: &Report,
    p: &Params,
    exchange: &Hash,
    at: &dyn Fn(u64) -> Option<Recorded>,
) -> Result<Verified, Flaw> {
    let chain = p.chain_id();
    if r.chain != chain {
        return Err(Flaw::Network);
    }
    let mut shown = HashSet::new();
    let inputs = r.steps.iter().map(|s| s.nullifier);
    let once = inputs
        .chain(r.empty.iter().map(|e| e.nullifier))
        .all(|n| shown.insert(n));
    if r.steps.is_empty() || r.steps.len().saturating_add(r.empty.len()) > MAX_STEPS || !once {
        return Err(Flaw::Shape);
    }
    let binding = binding(&chain, exchange, &r.tx);
    let mut related = HashSet::from([r.tx]);
    // The inputs of every explained transaction.
    let mut explained: HashMap<Hash, [Hash; 2]> = HashMap::new();
    let mut covered = 0u64;
    let mut fee = 0;
    let mut steps: Vec<Proven> = vec![];
    for (i, s) in r.steps.iter().enumerate() {
        if !related.contains(&s.tx) {
            return Err(Flaw::Unrelated(i));
        }
        let block = at(s.height).ok_or(Flaw::Chain(i))?.block;
        let tx = block.txs.iter().find(|t| t.id(&chain) == s.tx);
        let tx = tx
            .filter(|t| t.nullifiers.contains(&s.nullifier))
            .ok_or(Flaw::Chain(i))?;
        let source = source(p, &s.coin, at).ok_or(Flaw::Chain(i))?;
        proves(s, binding).ok_or(Flaw::Proof(i))?;
        if let Source::Payment { tx, .. } = source {
            related.insert(tx);
        }
        if s.tx == r.tx {
            covered = covered.saturating_add(s.coin.value);
            fee = tx.fee;
        }
        explained.insert(s.tx, tx.nullifiers);
        steps.push(Proven {
            tx: s.tx,
            height: s.height,
            coin: s.coin,
            source,
        });
    }
    for (i, e) in r.empty.iter().enumerate() {
        let known = explained
            .get(&e.tx)
            .is_some_and(|n| n.contains(&e.nullifier));
        if !known || proves_empty(e, binding).is_none() {
            return Err(Flaw::Empty(i));
        }
    }
    for s in &mut steps {
        if let Source::Payment { tx, explained: e } = &mut s.source {
            *e = explained.contains_key(tx);
        }
    }
    let inputs = explained.values().flatten();
    Ok(Verified {
        hidden: inputs.filter(|n| !shown.contains(*n)).count(),
        covered: covered.saturating_sub(fee),
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The payer knows the zero-value padding its payment spent. Claiming a note it never
    /// spent, with the padding's nullifier in front, must not pass.
    #[test]
    fn a_note_that_was_not_spent_cannot_stand_behind_padding() {
        let s = Secrets::generate();
        let keys = s.keys_at(0).unwrap();
        let note = Note::new(keys.owner(), 500);
        let coin = Coin {
            owner: digest_bytes(&note.owner),
            value: note.value,
            blind: digest_bytes(&note.blind),
            position: 3,
            entered: 9,
        };
        let real = Input::new(note, Path::alone(3));
        let bind = binding(&Hash::ZERO, &Hash::ZERO, &Hash::ZERO);
        let show = |inputs: [Input; 2], sole| {
            let w = Witness {
                secret: s.spend_secret().unwrap(),
                keys,
                inputs,
                outputs: vec![Note::new(note.owner, 0); 2],
                salt: random_digest(),
            };
            let terms = Terms {
                sole,
                ..terms(&coin, &note)
            };
            let st = w.statement(terms, bind, Digest::default());
            let proof = frith_shield::prove(&w, &st).expect("a valid transfer proof");
            frith_shield::verify(&st, &proof).expect("valid as a transfer");
            Shown {
                tx: Hash::ZERO,
                height: 0,
                coin,
                nullifier: digest_bytes(&st.nullifiers[0]),
                second: digest_bytes(&st.nullifiers[1]),
                outputs: [0, 1].map(|i: usize| digest_bytes(&st.outputs[i])),
                seal: digest_bytes(&st.seal),
                proof,
            }
        };
        let padding = Input::padding(note.owner, random_digest());
        let honest = show([real, padding], true);
        assert!(proves(&honest, bind).is_some());
        assert!(proves(&honest, binding(&Hash::ZERO, &honest.seal, &Hash::ZERO)).is_none());
        // The field's order added to a number gives the same commitment.
        let mut wrapped = honest.clone();
        wrapped.coin.value += frith_shield::hash::MODULUS;
        assert_eq!(wrapped.coin.note().unwrap().commitment(), note.commitment());
        assert!(proves(&wrapped, bind).is_none());
        // The same relation with the padding first: its nullifier is in the payment, the
        // note's is not.
        assert!(proves(&show([padding, real], false), bind).is_none());
        // A proof that does not say the second input was empty is not enough.
        let mut silent = show([real, padding], false);
        assert!(proves(&silent, bind).is_none());
        silent.coin.value = 0;
        assert!(proves(&silent, bind).is_none());
    }
    #[test]
    fn only_an_input_without_value_is_proven_empty() {
        let s = Secrets::generate();
        let keys = s.keys_at(0).unwrap();
        let bind = binding(&Hash::ZERO, &Hash::ZERO, &Hash::ZERO);
        let padding = Input::padding(keys.owner(), random_digest());
        let made = show(&s, keys, padding, empty_terms(), bind).unwrap();
        let shown = |(outputs, st, proof): (Vec<Note>, Statement, Vec<u8>)| ShownEmpty {
            tx: Hash::ZERO,
            height: 0,
            nullifier: digest_bytes(&st.nullifiers[0]),
            second: digest_bytes(&st.nullifiers[1]),
            owner: digest_bytes(&keys.owner()),
            blinds: [0, 1].map(|i: usize| digest_bytes(&outputs[i].blind)),
            seal: digest_bytes(&st.seal),
            proof,
        };
        let empty = shown(made);
        assert!(proves_empty(&empty, bind).is_some());
        let mut other = empty.clone();
        other.nullifier = other.seal;
        assert!(proves_empty(&other, bind).is_none());
        // A note with a value cannot go in without its value coming out.
        let note = Note::new(keys.owner(), 500);
        let real = Input::new(note, Path::alone(3));
        let anchored = Terms {
            anchor: Path::alone(3).root(&note.commitment()),
            ..empty_terms()
        };
        assert!(show(&s, keys, real, empty_terms(), bind).is_err());
        assert!(show(&s, keys, real, anchored, bind).is_err());
    }
}
