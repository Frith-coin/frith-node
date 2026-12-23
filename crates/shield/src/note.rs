//! Notes, addresses and the keys that control them.
use crate::hash::{Digest, Domain, F, RATE, duplex, random_digest, sponge};
use p3_field::PrimeCharacteristicRing;

pub const VALUE_BITS: usize = 56;
/// Eighteen of these plus a fee stay below the field modulus, so sums cannot wrap even in
/// a batch payment. The whole supply needs 51 bits.
pub const MAX_VALUE: u64 = (1 << VALUE_BITS) - 1;

/// Commitment to a sending wallet. Every transaction carries one; only someone given
/// `salt` can open it, so a payer reveals itself to an exchange and to nobody else.
pub fn sender_seal(owner: &Digest, salt: &Digest) -> Digest {
    sponge(Domain::Sender, 0, &[*owner, *salt])
}
/// Public half of a spend key.
pub fn spend_key(secret: &Digest) -> Digest {
    sponge(Domain::Key, 0, &[*secret])
}

/// Public half of the spend key plus the nullifier key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys {
    pub spend: Digest,
    pub nullifier: Digest,
}
impl Keys {
    pub fn new(spend: &Digest, nullifier: Digest) -> Self {
        Self {
            spend: spend_key(spend),
            nullifier,
        }
    }
    pub fn owner(&self) -> Digest {
        sponge(Domain::Owner, 0, &[self.spend, self.nullifier])
    }
    /// What fills the unused input of a payment whose only note has nullifier `first`. The
    /// wallet can work it out again and so prove that the input held nothing.
    pub fn filler(&self, first: &Digest) -> Digest {
        sponge(Domain::Filler, 0, &[self.owner(), self.nullifier, *first])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub owner: Digest,
    pub value: u64,
    pub blind: Digest,
}
impl Note {
    pub fn new(owner: Digest, value: u64) -> Self {
        Self {
            owner,
            value,
            blind: random_digest(),
        }
    }
    pub(crate) fn blocks(&self) -> [Digest; 3] {
        [self.blind, self.owner, scalar(self.value)]
    }
    /// Also the note's leaf in the tree.
    pub fn commitment(&self) -> Digest {
        duplex(Domain::Note, 0, NOTE_BLOCKS, &self.blocks())[2]
    }
    /// Continues the commitment's sponge, so it depends on the secret blinding, on the
    /// owner's nullifier key and on the tree position.
    pub fn nullifier(&self, key: &Digest, position: u32) -> Digest {
        let [a, b, c] = self.blocks();
        let blocks = [a, b, c, *key, scalar(position.into())];
        duplex(Domain::Note, 0, NOTE_BLOCKS, &blocks)[4]
    }
}
/// Blinding, owner and value give the commitment; key and position then the nullifier.
pub(crate) const NOTE_BLOCKS: usize = 5;
pub(crate) fn scalar(v: u64) -> Digest {
    let mut d = [F::ZERO; RATE];
    d[0] = F::from_u64(v);
    d
}
