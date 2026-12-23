//! Trace generation, proving and verification for the transfer relation.
#![allow(clippy::needless_range_loop)]
use crate::{
    air::*,
    hash::{Digest, Domain, F, RATE, STATE, capacity, permute},
    note::{Keys, MAX_VALUE, NOTE_BLOCKS, Note, VALUE_BITS, scalar, spend_key},
    tree::{DEPTH, Path},
};
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{PrimeCharacteristicRing, PrimeField64, coset::TwoAdicMultiplicativeCoset};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL as RC_END,
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL as RC_START,
    GOLDILOCKS_POSEIDON2_RC_12_INTERNAL as RC_MID, GenericPoseidon2LinearLayersGoldilocks,
};
use p3_keccak::KeccakF;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2_air::{RoundConstants, generate_trace_rows};
use p3_symmetric::{
    CompressionFunctionFromHasher, CryptographicHasher, PaddingFreeSponge, SerializingHasher,
};
use p3_uni_stark::{
    AirLayout, OpeningShape, Proof, ProvenSecurity, StarkConfig, StarkSecurityParams,
};
use rand::{SeedableRng, rngs::StdRng};
use sha3::{Digest as _, Sha3_384};

/// Degree-5 extension: challenges drawn from about 2^320 values.
type Ext = BinomialExtensionField<F, 5>;
/// Keccak-f[1600] with a 512-bit capacity and 384-bit Merkle digests.
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 6>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 6>;
type ValMmcs = MerkleTreeHidingMmcs<
    [F; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    SerializingHasher<U64Hash>,
    Compress,
    StdRng,
    2,
    6,
    4,
>;
type ExtMmcs = ExtensionMmcs<F, Ext, ValMmcs>;
type Pcs = HidingFriPcs<F, Radix2DitParallel<F>, ValMmcs, ExtMmcs, StdRng>;
type Challenger = SerializingChallenger64<F, HashChallenger<u8, Transcript, 48>>;
type Config = StarkConfig<Pcs, Ext, Challenger>;

/// SHA3-384 for the Fiat-Shamir transcript.
#[derive(Clone, Copy, Debug)]
pub struct Transcript;
impl CryptographicHasher<u8, [u8; 48]> for Transcript {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 48] {
        let bytes: Vec<u8> = input.into_iter().collect();
        Sha3_384::digest(bytes).into()
    }
    fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [u8]>>(&self, input: I) -> [u8; 48] {
        let mut h = Sha3_384::new();
        for chunk in input {
            h.update(chunk);
        }
        h.finalize().into()
    }
}

/// Pins the circuit, field, hash and parameter set. Changing any of them needs a new tag.
const SUITE: &[u8] = b"frith/transfer/goldilocks5/poseidon2-12/keccak384/sha3-384/fri-v8";
/// Blowup 64 with 84 queries: 22% smaller proofs than 32 and 100, at the same proven level.
const LOG_BLOWUP: usize = 6;
/// Zero knowledge needs 2 * (queries + 5 * points) mask rows, under the 256 available.
const QUERIES: usize = 84;
const QUERY_GRINDING: usize = 16;
/// FRI stops at a degree-128 polynomial sent in the clear, saving four folding layers.
const LOG_FINAL_POLY: usize = 7;
/// Random codewords for zero knowledge: at least the extension degree.
const MASKS: usize = 5;
/// Larger encodings are rejected before any parsing.
pub const PROOF_LIMIT: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Value,
    Balance,
    Owner,
    Anchor,
    Statement,
    Encoding,
    Proof,
}

/// The public conditions of a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    pub anchor: Digest,
    pub fee: u64,
    /// The second input holds nothing. Transactions never say so; origin reports do.
    pub sole: bool,
}

/// Everything a verifier sees. `binding` must commit to all other transaction data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub terms: Terms,
    pub nullifiers: [Digest; 2],
    /// `OUTPUTS` commitments, or `BATCH` for a batch payment.
    pub outputs: Vec<Digest>,
    pub binding: Digest,
    /// Commitment to the signing wallet, opened only by those given the salt.
    pub seal: Digest,
    /// The transaction's one-time signing key, hashed.
    pub signer: Digest,
}
impl Statement {
    fn air(&self) -> Result<TransferAir, Error> {
        TransferAir::new(self.outputs.len()).ok_or(Error::Statement)
    }
    fn publics(&self) -> Result<Vec<F>, Error> {
        let air = self.air()?;
        let t = &self.terms;
        // A fee at or above the field's order would stand for a smaller one.
        if t.fee > MAX_VALUE || self.nullifiers[0] == self.nullifiers[1] {
            return Err(Error::Statement);
        }
        let mut p = Vec::with_capacity(air.0.publics());
        p.extend(t.anchor);
        p.extend(self.nullifiers.concat());
        p.extend(self.outputs.concat());
        p.extend([F::from_u64(t.fee), F::from_bool(t.sole)]);
        p.extend(self.binding);
        p.extend(self.seal);
        p.extend(self.signer);
        Ok(p)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Input {
    pub note: Note,
    pub path: Path,
}
impl Input {
    pub fn new(note: Note, path: Path) -> Self {
        Self { note, path }
    }
    /// Padding for transfers that need only one real input. `filler` must be secret and
    /// used for one payment only; see [`Keys::filler`].
    pub fn padding(owner: Digest, filler: Digest) -> Self {
        let path = Path {
            position: (integer(filler[0]) >> 32) as u32,
            siblings: [filler; DEPTH],
        };
        let note = Note {
            blind: filler,
            ..Note::new(owner, 0)
        };
        Self::new(note, path)
    }
}
/// Deliberately has no `Debug`: it contains a secret key.
pub struct Witness {
    pub secret: Digest,
    /// The signing wallet.
    pub keys: Keys,
    pub inputs: [Input; 2],
    /// `OUTPUTS` notes, or `BATCH` for a batch payment.
    pub outputs: Vec<Note>,
    /// Opens the sender seal. Given only to an exchange being paid.
    pub salt: Digest,
}
impl Witness {
    pub fn nullifiers(&self) -> [Digest; 2] {
        self.inputs
            .map(|i| i.note.nullifier(&self.keys.nullifier, i.path.position))
    }
    /// `signer` is the transaction's one-time key as a leaf ([`crate::hash::hash_bytes`]).
    pub fn statement(&self, terms: Terms, binding: Digest, signer: Digest) -> Statement {
        Statement {
            terms,
            nullifiers: self.nullifiers(),
            outputs: self.outputs.iter().map(Note::commitment).collect(),
            binding,
            seal: crate::note::sender_seal(&self.keys.owner(), &self.salt),
            signer,
        }
    }
    fn check(&self, s: &Statement) -> Result<(), Error> {
        let t = &s.terms;
        if self.outputs.len() != s.outputs.len() || TransferAir::new(s.outputs.len()).is_none() {
            return Err(Error::Statement);
        }
        let owner = self.keys.owner();
        if self.keys.spend != spend_key(&self.secret)
            || self.inputs.iter().any(|i| i.note.owner != owner)
        {
            return Err(Error::Owner);
        }
        if t.sole && self.inputs[1].note.value != 0 {
            return Err(Error::Statement);
        }
        let ins = [self.inputs[0].note.value, self.inputs[1].note.value];
        let outs = self.outputs.iter().map(|o| o.value);
        if ins.iter().chain(&[t.fee]).any(|v| *v > MAX_VALUE) || outs.clone().any(|v| v > MAX_VALUE)
        {
            return Err(Error::Value);
        }
        if ins[0] + ins[1] != outs.sum::<u64>() + t.fee {
            return Err(Error::Balance);
        }
        if self
            .inputs
            .iter()
            .any(|i| i.note.value != 0 && i.path.root(&i.note.commitment()) != t.anchor)
        {
            return Err(Error::Anchor);
        }
        Ok(())
    }
}

/// Builds the trace without checking the witness, so tests can attempt forgeries.
#[doc(hidden)]
pub fn trace(w: &Witness) -> RowMajorMatrix<F> {
    let lay = Layout {
        outs: w.outputs.len(),
    };
    let mut rows = vec![[F::ZERO; STATE]; ROWS];
    let mut sponge = |start: usize, domain, blocks: &[Digest]| -> Digest {
        let mut state = [F::ZERO; STATE];
        state[RATE..].copy_from_slice(&capacity(domain, 0, blocks.len()));
        for (i, block) in blocks.iter().enumerate() {
            state[..RATE].copy_from_slice(block);
            rows[start + i] = state;
            state = permute(state);
        }
        state[..RATE].try_into().expect("rate elements")
    };
    let key = sponge(R_KEY, Domain::Key, &[w.secret]);
    let nk = w.keys.nullifier;
    let owner = sponge(R_OWNER, Domain::Owner, &[w.keys.spend, nk]);
    let _ = sponge(sender_row(lay.outs), Domain::Sender, &[owner, w.salt]);
    for (i, input) in w.inputs.iter().enumerate() {
        let [a, b, c] = input.note.blocks();
        let blocks = [a, b, c, nk, scalar(input.path.position.into())];
        let _ = sponge(note_row(i), Domain::Note, &blocks);
    }
    for (i, o) in w.outputs.iter().enumerate() {
        let mut state = [F::ZERO; STATE];
        state[RATE..].copy_from_slice(&capacity(Domain::Note, 0, NOTE_BLOCKS));
        for (k, block) in o.blocks().iter().enumerate() {
            state[..RATE].copy_from_slice(block);
            rows[output_row(i) + k] = state;
            state = permute(state);
        }
    }
    let commitments = w.inputs.map(|i| i.note.commitment());
    let mut bits = [(F::ZERO, F::ZERO); ROWS];
    for (i, input) in w.inputs.iter().enumerate() {
        let mut node = commitments[i];
        for level in 0..DEPTH {
            let row = merkle_row(i) + level;
            let sibling = input.path.siblings[level];
            let bit = input.path.position >> level & 1;
            let (left, right) = if bit == 0 {
                (node, sibling)
            } else {
                (sibling, node)
            };
            rows[row][..RATE].copy_from_slice(&left);
            rows[row][RATE..].copy_from_slice(&right);
            node = crate::hash::compress(&left, &right);
            let low = u64::from(input.path.position) & ((2u64 << level) - 1);
            bits[row] = (F::from_bool(bit == 1), F::from_u64(low));
        }
    }
    let constants = RoundConstants::new(RC_START, RC_MID, RC_END);
    let perms = generate_trace_rows::<F, GenericPoseidon2LinearLayersGoldilocks, STATE, 7, 1, 4, 22>(
        rows, &constants, 0,
    );
    let number = F::from_u64;
    let mut values: Vec<F> = w.inputs.iter().map(|i| number(i.note.value)).collect();
    values.extend(w.outputs.iter().map(|o| number(o.value)));
    let mut shared = Vec::with_capacity(lay.bit() - PERM);
    shared.extend(key);
    shared.extend(owner);
    shared.extend(nk);
    shared.extend(commitments.concat());
    shared.extend(&values);
    shared.extend(w.inputs.map(|i| F::from_u32(i.path.position)));
    let checked: Vec<u64> = values.iter().map(|v| v.as_canonical_u64()).collect();
    let mut cells = Vec::with_capacity(ROWS * lay.width());
    for (row, perm) in perms.values.as_chunks::<PERM>().0.iter().enumerate() {
        cells.extend_from_slice(perm);
        cells.extend_from_slice(&shared);
        cells.extend([bits[row].0, bits[row].1]);
        let (place, at) = (row / VALUE_BITS, row % VALUE_BITS);
        let value = |g: usize| match place < RANGES {
            true => checked.get(RANGES * g + place).copied().unwrap_or(0),
            false => 0,
        };
        cells.extend((0..lay.pairs()).map(|g| number(value(g) >> at & 1)));
        cells.extend((0..lay.pairs()).map(|g| number(value(g) & ((2u64 << at) - 1))));
    }
    RowMajorMatrix::new(cells, lay.width())
}

fn rng() -> StdRng {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).expect("operating system randomness");
    StdRng::from_seed(seed)
}
fn fri(mmcs: ExtMmcs) -> FriParameters<ExtMmcs> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY,
        max_log_arity: 3,
        num_queries: QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: QUERY_GRINDING,
        mmcs,
    }
}
fn mmcs() -> ValMmcs {
    let hash = U64Hash::new(KeccakF {});
    ValMmcs::new(SerializingHasher::new(hash), Compress::new(hash), 0, rng())
}
/// Each relation has its own transcript tag, so a proof for one never checks as the other.
fn config(air: &TransferAir) -> Config {
    let values = mmcs();
    let params = fri(ExtMmcs::new(values.clone()));
    let pcs = Pcs::new(Radix2DitParallel::default(), values, params, MASKS, rng());
    let tag = [SUITE, b"/outputs-", air.0.outs.to_string().as_bytes()].concat();
    Config::new(pcs, Challenger::new(HashChallenger::new(tag, Transcript)))
}

/// Classical collision resistance of the 384-bit Merkle digests.
pub const COLLISION_BITS: usize = 192;
/// Proven (not conjectured) interactive soundness of the pinned parameters, in bits.
/// The weaker of the two relations.
pub fn security() -> ProvenSecurity {
    let all = [OUTPUTS, BATCH]
        .map(|o| security_with(o, LOG_BLOWUP, QUERIES, QUERY_GRINDING, COLLISION_BITS));
    all.into_iter()
        .min_by_key(|s| s.security_bits())
        .expect("two relations")
}
/// The same bound without the digest cap: the interactive protocol alone.
pub fn interactive_soundness() -> ProvenSecurity {
    let all =
        [OUTPUTS, BATCH].map(|o| security_with(o, LOG_BLOWUP, QUERIES, QUERY_GRINDING, 1 << 16));
    all.into_iter()
        .min_by_key(|s| s.security_bits())
        .expect("two relations")
}
#[doc(hidden)]
pub fn security_with(
    outs: usize,
    blowup: usize,
    queries: usize,
    grinding: usize,
    collision: usize,
) -> ProvenSecurity {
    let air = TransferAir::new(outs).expect("a supported number of outputs");
    let mut params = fri(ExtMmcs::new(mmcs()));
    (
        params.log_blowup,
        params.num_queries,
        params.query_proof_of_work_bits,
    ) = (blowup, queries, grinding);
    let log_height = ROWS.ilog2() as usize + 1;
    let bundle = StarkSecurityParams::from_air::<F, Ext, _>(
        params.security_regime(),
        &air,
        AirLayout::from_air::<F>(&air),
        TwoAdicMultiplicativeCoset::new(F::ONE, log_height).expect("supported height"),
        // Challenges come from the quintic extension, just under 5 * 64 bits.
        319,
        collision,
        2,
        OpeningShape::hiding(MASKS),
        params.grinding_sites(),
    );
    ProvenSecurity::compute(&bundle, 1 << log_height)
}

#[doc(hidden)]
pub fn prove_unchecked(w: &Witness, s: &Statement) -> Result<Vec<u8>, Error> {
    prove_trace(trace(w), s)
}
#[doc(hidden)]
pub fn prove_trace(cells: RowMajorMatrix<F>, s: &Statement) -> Result<Vec<u8>, Error> {
    let (air, publics) = (s.air()?, s.publics()?);
    let proof =
        p3_uni_stark::prove(&config(&air), &air, cells, &publics).map_err(|_| Error::Proof)?;
    postcard::to_allocvec(&proof).map_err(|_| Error::Encoding)
}

pub fn prove(w: &Witness, s: &Statement) -> Result<Vec<u8>, Error> {
    w.check(s)?;
    if *s != w.statement(s.terms, s.binding, s.signer) {
        return Err(Error::Statement);
    }
    let bytes = prove_unchecked(w, s)?;
    verify(s, &bytes)?;
    Ok(bytes)
}

pub fn verify(s: &Statement, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > PROOF_LIMIT {
        return Err(Error::Encoding);
    }
    let (air, publics) = (s.air()?, s.publics()?);
    // A panic inside the proof library must reject the input, not stop a node.
    std::panic::catch_unwind(|| verify_bounded(&air, &publics, bytes)).unwrap_or(Err(Error::Proof))
}
fn verify_bounded(air: &TransferAir, publics: &[F], bytes: &[u8]) -> Result<(), Error> {
    let (proof, rest): (Proof<Config>, _) =
        postcard::take_from_bytes(bytes).map_err(|_| Error::Encoding)?;
    // The trace height is part of the relation, not the prover's choice.
    if !rest.is_empty() || proof.degree_bits != ROWS.ilog2() as usize + 1 {
        return Err(Error::Encoding);
    }
    // One encoding per proof keeps transaction identifiers unambiguous.
    if postcard::to_allocvec(&proof).map_err(|_| Error::Encoding)? != bytes {
        return Err(Error::Encoding);
    }
    p3_uni_stark::verify(&config(air), air, &proof, publics).map_err(|_| Error::Proof)
}
