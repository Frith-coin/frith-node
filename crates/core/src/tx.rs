//! Wire transactions, blocks and the checks that need no chain state.
use crate::{
    Hash, Target, digest, digest_bytes, encode, hash,
    params::{Params, VERSION},
};
use fips204::{
    ml_dsa_87 as dsa,
    traits::{SerDes as _, Signer as _, Verifier as _},
};
use frith_shield::{BATCH, Digest, OUTPUTS, PROOF_LIMIT, Statement, Terms, hash::hash_bytes};
use serde::{Deserialize, Serialize};

pub const KEM_LEN: usize = 1568;
/// ML-DSA-87 (FIPS 204) public key and signature sizes.
pub const SIGNER_LEN: usize = dsa::PK_LEN;
pub const SIGNATURE_LEN: usize = dsa::SIG_LEN;
const SIGNATURE_CONTEXT: &[u8] = b"frith-tx";
/// Payment reference length: chosen by the recipient, readable only by the recipient.
pub const REFERENCE_LEN: usize = 8;
/// The sending wallet and the salt that opens the transaction's sender seal. Filled only
/// in outputs paid to an exchange address, zero elsewhere; sealed like the rest.
pub const SENDER_LEN: usize = 2 * crate::HASH_LEN;
/// A published address: owner code and ML-KEM-1024 key, the full address without flags.
pub const ADDRESS_LEN: usize = crate::HASH_LEN + KEM_LEN;
/// Publishing an address costs this many minimum fees: it stays in every node's directory.
pub const PUBLISH_FEES: u64 = 10;
/// Amount, blinding, payment reference, sender and authentication tag.
pub const BODY_LEN: usize = 8 + crate::HASH_LEN + REFERENCE_LEN + SENDER_LEN + 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub kem: Vec<u8>,
    pub body: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tx {
    pub anchor: Hash,
    pub nullifiers: [Hash; 2],
    /// Two commitments, or sixteen for a batch payment.
    pub outputs: Vec<Hash>,
    pub fee: u64,
    /// One per output.
    pub sealed: Vec<Sealed>,
    /// Commitment to the sending wallet, proven by `proof`. Only a recipient given its
    /// salt, which wallets do for exchange addresses alone, can open it.
    pub seal: Hash,
    /// Empty, or an address published so payers can find it from its short form.
    pub publish: Vec<u8>,
    pub proof: Vec<u8>,
    /// A one-time ML-DSA-87 key made for this transaction alone, so it links nothing.
    /// The proof statement commits to it, so only the prover could have chosen it.
    pub signer: Vec<u8>,
    /// ML-DSA-87 signature by `signer` over the identity and the proof.
    pub signature: Vec<u8>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxError {
    Shape,
    Encoding,
    Fee,
    Proof,
    Signature,
}
/// The signed message, from the transaction's identity and its proof's hash.
pub(crate) fn signed(id: &Hash, proof: &Hash) -> Hash {
    hash("frith/tx-signed", &[id, proof])
}
/// A one-time key as the proof states it.
pub fn signer_digest(signer: &[u8]) -> Digest {
    hash_bytes(&hash("frith/signer", &[signer]))
}
impl Tx {
    /// Commits to every field the proof statement does not already contain.
    pub fn binding(&self, chain: &Hash) -> Digest {
        hash_bytes(&hash(
            "frith/binding",
            &[
                chain,
                &self.fee.to_le_bytes(),
                &encode(&self.sealed),
                &self.signer,
                &self.publish,
            ],
        ))
    }
    /// Excludes the proof, so re-randomizing a proof does not change the identity.
    pub fn id(&self, chain: &Hash) -> Hash {
        hash(
            "frith/tx",
            &[
                &digest_bytes(&self.binding(chain)),
                &self.anchor,
                &self.nullifiers.concat(),
                &self.outputs.concat(),
                &self.seal,
            ],
        )
    }
    /// What the one-time key signs: everything, proof included.
    pub fn signed(&self, chain: &Hash) -> Hash {
        signed(&self.id(chain), &hash("frith/proof", &[&self.proof]))
    }
    /// Makes a one-time key; set it before proving, then call `sign` after.
    pub fn one_time_key() -> Result<(Vec<u8>, OneTimeKey), TxError> {
        use fips204::traits::KeyGen as _;
        let (public, secret) = dsa::KG::try_keygen().map_err(|_| TxError::Signature)?;
        Ok((public.into_bytes().to_vec(), OneTimeKey(secret)))
    }
    pub fn sign(&mut self, chain: &Hash, key: &OneTimeKey) -> Result<(), TxError> {
        self.signature = key.sign(&self.signed(chain))?;
        Ok(())
    }
    fn signature_ok(&self, chain: &Hash) -> bool {
        let (Ok(public), Ok(sig)) = (
            <[u8; SIGNER_LEN]>::try_from(self.signer.as_slice()),
            <[u8; SIGNATURE_LEN]>::try_from(self.signature.as_slice()),
        ) else {
            return false;
        };
        dsa::PublicKey::try_from_bytes(public)
            .is_ok_and(|k| k.verify(&self.signed(chain), &sig, SIGNATURE_CONTEXT))
    }
    /// Commits to the whole transaction, proof included.
    pub fn content(&self) -> Hash {
        hash("frith/tx-content", &[&encode(self)])
    }
    pub fn statement(&self, chain: &Hash) -> Option<Statement> {
        let outputs = self
            .outputs
            .iter()
            .map(digest)
            .collect::<Option<Vec<_>>>()?;
        Some(Statement {
            terms: Terms {
                anchor: digest(&self.anchor)?,
                fee: self.fee,
                sole: false,
            },
            nullifiers: [digest(&self.nullifiers[0])?, digest(&self.nullifiers[1])?],
            outputs,
            binding: self.binding(chain),
            seal: digest(&self.seal)?,
            signer: signer_digest(&self.signer),
        })
    }
    pub fn check(&self, p: &Params, chain: &Hash) -> Result<(), TxError> {
        self.check_without_proof(p, chain)?;
        let statement = self.statement(chain).ok_or(TxError::Encoding)?;
        frith_shield::verify(&statement, &self.proof).map_err(|_| TxError::Proof)
    }
    /// Every rule of [`Tx::check`] except the zero-knowledge proof, which is most of its
    /// cost. Light nodes use it for transactions in blocks, trusting the proofs to the
    /// work built on them.
    pub fn check_without_proof(&self, p: &Params, chain: &Hash) -> Result<(), TxError> {
        if ![OUTPUTS, BATCH].contains(&self.outputs.len())
            || self.sealed.len() != self.outputs.len()
            || self.proof.len() > PROOF_LIMIT
            || self.signer.len() != SIGNER_LEN
            || self.signature.len() != SIGNATURE_LEN
            || self.nullifiers[0] == self.nullifiers[1]
            || self
                .sealed
                .iter()
                .any(|s| s.kem.len() != KEM_LEN || s.body.len() != BODY_LEN)
        {
            return Err(TxError::Shape);
        }
        if !self.publish.is_empty() && !publishable(&self.publish) {
            return Err(TxError::Shape);
        }
        let least = match self.publish.is_empty() {
            true => p.min_fee,
            false => p.min_fee.saturating_mul(PUBLISH_FEES),
        };
        // The proof refuses a larger fee too; a light node checks no proof.
        if self.fee < least || self.fee > frith_shield::note::MAX_VALUE {
            return Err(TxError::Fee);
        }
        if !self.signature_ok(chain) {
            return Err(TxError::Signature);
        }
        self.statement(chain).map(|_| ()).ok_or(TxError::Encoding)
    }
}

/// Directory key of a published address, which its short form names. It commits to the
/// owner code and key together, so nobody can publish another key under it.
pub fn directory_id(published: &[u8]) -> [u8; 32] {
    let h = hash("frith/directory", &[published]);
    h[..32].try_into().expect("48-byte hash")
}
/// A well-formed address published by a payment: a valid owner code and ML-KEM key.
fn publishable(bytes: &[u8]) -> bool {
    use fips203::{ml_kem_1024 as kem, traits::SerDes};
    let Some((owner, key)) = bytes.split_at_checked(crate::HASH_LEN) else {
        return false;
    };
    bytes.len() == ADDRESS_LEN
        && Hash::try_from(owner).is_ok_and(|o| digest(&o).is_some())
        && <[u8; KEM_LEN]>::try_from(key).is_ok_and(|k| kem::EncapsKey::try_from_bytes(k).is_ok())
}
/// The secret half of a transaction's one-time key, used once and dropped.
pub struct OneTimeKey(dsa::PrivateKey);
impl OneTimeKey {
    pub(crate) fn sign(&self, message: &Hash) -> Result<Vec<u8>, TxError> {
        let sig = self.0.try_sign(message, SIGNATURE_CONTEXT);
        sig.map(|s| s.to_vec()).map_err(|_| TxError::Signature)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub version: u32,
    pub chain: Hash,
    pub prev: Hash,
    pub height: u64,
    pub lane: u8,
    pub time: u64,
    pub target: Target,
    pub body: Hash,
    /// Note tree root after this block.
    pub notes: Hash,
    pub nonce: u64,
}
impl Header {
    pub fn id(&self) -> Hash {
        hash("frith/header", &[&encode(self)])
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: Header,
    /// Reward recipients and amounts, which must add up to subsidy plus fees.
    pub payouts: Vec<(Hash, u64)>,
    pub txs: Vec<Tx>,
}
/// Lets a pool worker check its payout against the header without the transactions.
pub fn body_hash(payouts: &[(Hash, u64)], txs: &[Hash]) -> Hash {
    hash("frith/body", &[&encode(&payouts), &txs.concat()])
}
impl Block {
    pub fn body_hash(&self) -> Hash {
        let txs: Vec<Hash> = self.txs.iter().map(Tx::content).collect();
        body_hash(&self.payouts, &txs)
    }
    pub fn genesis(p: &Params, notes: Hash) -> Self {
        let mut b = Self {
            header: Header {
                version: VERSION,
                chain: p.chain_id(),
                prev: Hash::ZERO,
                height: 0,
                lane: 0,
                time: p.genesis_time,
                target: p.easiest[0],
                body: Hash::ZERO,
                notes,
                nonce: 0,
            },
            payouts: vec![],
            txs: vec![],
        };
        b.header.body = b.body_hash();
        b
    }
}
