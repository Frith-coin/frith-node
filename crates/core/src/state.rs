//! Ledger state with exact undo. A rejected block leaves no trace.
use crate::{
    Hash, digest, digest_bytes, hash,
    params::{CAP, MAX_PAYOUTS, MAX_TXS, Params},
    tx::{Block, Tx, TxError},
};
use frith_shield::{Digest, Note, Tree, hash::hash_bytes};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    Tx(usize, TxError),
    TooLarge,
    Anchor(usize),
    Spent(usize),
    Reward,
    Owner,
    NoteRoot,
    Supply,
}
/// Set changes in execution order; undone strictly in reverse.
#[derive(Clone, Debug)]
enum Op {
    Spent(Hash),
    Published([u8; 32]),
}
#[derive(Clone, Debug)]
pub struct Undo {
    leaves: usize,
    ops: Vec<Op>,
    matured: Option<Vec<Digest>>,
    queued: Option<(u64, usize)>,
    root: Option<Hash>,
    issued: u64,
}
impl Undo {
    /// Note tree size before the block.
    pub fn leaves(&self) -> usize {
        self.leaves
    }
}
pub struct State {
    pub tree: Tree,
    roots: HashSet<Hash>,
    spent: HashSet<Hash>,
    maturing: BTreeMap<u64, Vec<Digest>>,
    /// Published addresses by directory key ([`crate::tx::directory_id`]).
    directory: HashMap<[u8; 32], Vec<u8>>,
    issued: u64,
    height: u64,
}

/// Public opening of a reward or allocation note. `tag` makes each one unique.
pub fn public_note(owner: &Hash, value: u64, tag: &str, context: &[&[u8]]) -> Option<Note> {
    Some(Note {
        owner: digest(owner)?,
        value,
        blind: hash_bytes(&hash(tag, context)),
    })
}
pub fn reward_notes(block: &Block) -> Option<Vec<Note>> {
    let h = &block.header;
    let note = |(i, (owner, value)): (usize, &(Hash, u64))| {
        let place = [h.height, i as u64].map(u64::to_le_bytes).concat();
        public_note(owner, *value, "frith/reward-note", &[&h.prev, &place])
    };
    block.payouts.iter().enumerate().map(note).collect()
}
pub fn allocation_notes(p: &Params) -> Option<Vec<(u64, Note)>> {
    let chain = p.chain_id();
    p.vesting()
        .enumerate()
        .map(|(i, (height, owner, value))| {
            let index = (i as u64).to_le_bytes();
            let note = public_note(&owner, value, "frith/allocation-note", &[&chain, &index])?;
            Some((height, note))
        })
        .collect()
}

impl State {
    pub fn genesis(p: &Params) -> Option<Self> {
        let mut maturing: BTreeMap<u64, Vec<Digest>> = BTreeMap::new();
        let mut issued = 0;
        for (height, note) in allocation_notes(p)? {
            maturing.entry(height).or_default().push(note.commitment());
            issued += note.value;
        }
        let tree = Tree::default();
        Some(Self {
            roots: HashSet::from([digest_bytes(&tree.root())]),
            tree,
            spent: HashSet::new(),
            maturing,
            directory: HashMap::new(),
            issued,
            height: 0,
        })
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn issued(&self) -> u64 {
        self.issued
    }
    pub fn is_spent(&self, nullifier: &Hash) -> bool {
        self.spent.contains(nullifier)
    }
    /// The address published under a short address's directory key.
    pub fn published(&self, id: &[u8; 32]) -> Option<&[u8]> {
        self.directory.get(id).map(Vec::as_slice)
    }
    pub fn note_root(&self) -> Hash {
        digest_bytes(&self.tree.root())
    }
    /// Contextual admission for one transaction at the next height, without its proof.
    pub fn admissible(&self, tx: &Tx, i: usize) -> Result<(), Invalid> {
        if !self.roots.contains(&tx.anchor) {
            return Err(Invalid::Anchor(i));
        }
        if tx.nullifiers.iter().any(|n| self.spent.contains(n)) {
            return Err(Invalid::Spent(i));
        }
        Ok(())
    }
    /// `verified` skips proofs already checked by this node, keyed by full contents.
    pub fn connect(
        &mut self,
        p: &Params,
        block: &Block,
        check_root: bool,
        verified: &dyn Fn(&Tx) -> bool,
    ) -> Result<Undo, Invalid> {
        let mut undo = Undo {
            leaves: self.tree.len(),
            ops: vec![],
            matured: None,
            queued: None,
            root: None,
            issued: self.issued,
        };
        match self.stage(p, block, check_root, verified, &mut undo) {
            Ok(()) => {
                self.height += 1;
                Ok(undo)
            }
            Err(e) => {
                self.revert(undo);
                Err(e)
            }
        }
    }
    fn stage(
        &mut self,
        p: &Params,
        block: &Block,
        check_root: bool,
        verified: &dyn Fn(&Tx) -> bool,
        undo: &mut Undo,
    ) -> Result<(), Invalid> {
        let chain = p.chain_id();
        let height = self.height + 1;
        if block.txs.len() > MAX_TXS {
            return Err(Invalid::TooLarge);
        }
        let mut fees = 0u64;
        let mut leaves: Vec<Digest> = vec![];

        if let Some(notes) = self.maturing.remove(&height) {
            leaves.extend(&notes);
            undo.matured = Some(notes);
        }
        for (i, tx) in block.txs.iter().enumerate() {
            if !verified(tx) {
                tx.check(p, &chain).map_err(|e| Invalid::Tx(i, e))?;
            }
            self.admissible(tx, i)?;
            for n in tx.nullifiers {
                self.spent.insert(n);
                undo.ops.push(Op::Spent(n));
            }
            if !tx.publish.is_empty() {
                let id = crate::tx::directory_id(&tx.publish);
                if let std::collections::hash_map::Entry::Vacant(e) = self.directory.entry(id) {
                    e.insert(tx.publish.clone());
                    undo.ops.push(Op::Published(id));
                }
            }
            leaves.extend(tx.outputs.iter().filter_map(digest));
            fees = fees.checked_add(tx.fee).ok_or(Invalid::TooLarge)?;
        }
        for note in leaves {
            self.tree.append(note).ok_or(Invalid::TooLarge)?;
        }
        let subsidy = p.subsidy(height);
        let paid = block
            .payouts
            .iter()
            .try_fold(0u64, |sum, (_, v)| sum.checked_add(*v));
        // Only a block without reward and fees, possible once rewards have ended, pays nobody.
        if block.payouts.len() > MAX_PAYOUTS
            || block.payouts.iter().any(|(_, v)| *v == 0)
            || paid.is_none()
            || subsidy.checked_add(fees) != paid
        {
            return Err(Invalid::Reward);
        }
        self.issued += subsidy;
        if self.issued > CAP {
            return Err(Invalid::Supply);
        }
        let note = reward_notes(block).ok_or(Invalid::Owner)?;
        let when = height + p.maturity;
        self.maturing
            .entry(when)
            .or_default()
            .extend(note.iter().map(Note::commitment));
        undo.queued = Some((when, note.len()));

        let root = self.note_root();
        if check_root && root != block.header.notes {
            return Err(Invalid::NoteRoot);
        }
        if self.roots.insert(root) {
            undo.root = Some(root);
        }
        Ok(())
    }
    pub fn disconnect(&mut self, undo: Undo) {
        self.height -= 1;
        self.revert(undo);
    }
    fn revert(&mut self, u: Undo) {
        self.issued = u.issued;
        if let Some(root) = u.root {
            self.roots.remove(&root);
        }
        if let Some((when, count)) = u.queued {
            let queue = self.maturing.get_mut(&when).expect("queued by this block");
            queue.truncate(queue.len() - count);
            if queue.is_empty() {
                self.maturing.remove(&when);
            }
        }
        self.tree.truncate(u.leaves);
        for op in u.ops.into_iter().rev() {
            match op {
                Op::Spent(n) => {
                    self.spent.remove(&n);
                }
                Op::Published(id) => {
                    self.directory.remove(&id);
                }
            }
        }
        if let Some(notes) = u.matured {
            self.maturing.insert(self.height + 1, notes);
        }
    }
    /// Digest of the complete state, used to show that rollback is exact.
    pub fn fingerprint(&self) -> Hash {
        let sorted = |s: &HashSet<Hash>| {
            let mut v: Vec<Hash> = s.iter().copied().collect();
            v.sort_unstable();
            v.concat()
        };
        let mut directory: Vec<&[u8; 32]> = self.directory.keys().collect();
        directory.sort_unstable();
        let maturing: Vec<_> = self
            .maturing
            .iter()
            .map(|(h, n)| (*h, n.iter().map(digest_bytes).collect::<Vec<_>>()))
            .collect();
        hash(
            "frith/state",
            &[
                &self.note_root(),
                &self.height.to_le_bytes(),
                &self.issued.to_le_bytes(),
                &sorted(&self.roots),
                &sorted(&self.spent),
                format!("{maturing:?}{directory:?}").as_bytes(),
            ],
        )
    }
}
