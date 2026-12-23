//! Append-only note commitment tree.
use crate::hash::{Digest, F, compress};
use p3_field::PrimeCharacteristicRing;
use std::sync::OnceLock;

pub const DEPTH: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    pub position: u32,
    pub siblings: [Digest; DEPTH],
}
impl Path {
    /// The path of the only leaf in a tree, at `position`.
    pub fn alone(position: u32) -> Self {
        Self {
            position,
            siblings: std::array::from_fn(empty),
        }
    }
    pub fn root(&self, leaf: &Digest) -> Digest {
        let mut node = *leaf;
        for (level, sibling) in self.siblings.iter().enumerate() {
            node = if self.position >> level & 1 == 0 {
                compress(&node, sibling)
            } else {
                compress(sibling, &node)
            };
        }
        node
    }
}

fn empty(level: usize) -> Digest {
    static E: OnceLock<Vec<Digest>> = OnceLock::new();
    E.get_or_init(|| {
        let mut nodes = vec![[F::ZERO; crate::hash::RATE]];
        for i in 0..DEPTH {
            nodes.push(compress(&nodes[i], &nodes[i]));
        }
        nodes
    })[level]
}

/// Keeps every node, so paths are cheap and the tree can be rolled back exactly.
#[derive(Clone, Debug)]
pub struct Tree {
    levels: Vec<Vec<Digest>>,
}
impl Default for Tree {
    fn default() -> Self {
        Self {
            levels: vec![vec![]; DEPTH + 1],
        }
    }
}
impl Tree {
    pub fn len(&self) -> usize {
        self.levels[0].len()
    }
    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }
    pub fn leaves(&self) -> &[Digest] {
        &self.levels[0]
    }
    fn node(&self, level: usize, index: usize) -> Digest {
        self.levels[level]
            .get(index)
            .copied()
            .unwrap_or_else(|| empty(level))
    }
    pub fn append(&mut self, leaf: Digest) -> Option<u32> {
        let position = u32::try_from(self.len()).ok()?;
        self.levels[0].push(leaf);
        self.refresh(position as usize);
        Some(position)
    }
    fn refresh(&mut self, mut index: usize) {
        for level in 0..DEPTH {
            index /= 2;
            let node = compress(
                &self.node(level, index * 2),
                &self.node(level, index * 2 + 1),
            );
            self.levels[level + 1].truncate(index);
            self.levels[level + 1].push(node);
        }
    }
    pub fn truncate(&mut self, len: usize) {
        if len >= self.len() {
            return;
        }
        if len == 0 {
            *self = Self::default();
            return;
        }
        self.levels[0].truncate(len);
        self.refresh(len - 1);
    }
    pub fn root(&self) -> Digest {
        self.node(DEPTH, 0)
    }
    pub fn path(&self, position: u32) -> Option<Path> {
        ((position as usize) < self.len()).then(|| Path {
            position,
            siblings: std::array::from_fn(|l| self.node(l, (position as usize >> l) ^ 1)),
        })
    }
}
