//! Circuit for one private transfer with two inputs and two outputs, or sixteen for a
//! batch payment.
//!
//! Every row holds one Poseidon2 permutation. A fixed public schedule assigns the
//! first rows to key, owner, note, Merkle and nullifier hashes. Values shared between
//! rows live in columns that are constrained to stay constant over the whole trace.
//!
//! Every transfer also commits to its sending wallet under a secret salt (the sender seal).
#![allow(clippy::needless_range_loop)]
use crate::{
    hash::{Domain, F, RATE, STATE, capacity},
    note::{NOTE_BLOCKS, VALUE_BITS},
    tree::DEPTH,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL as RC_END,
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL as RC_START,
    GOLDILOCKS_POSEIDON2_RC_12_INTERNAL as RC_MID,
    GenericPoseidon2LinearLayersGoldilocks as Linear,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::{Poseidon2Cols, num_cols};
use std::{borrow::Borrow, borrow::Cow, sync::OnceLock};

pub const ROWS: usize = 256;
pub type Perm<T> = Poseidon2Cols<T, STATE, 7, 1, 4, 22>;
pub const PERM: usize = num_cols::<STATE, 7, 1, 4, 22>();
/// Outputs of an ordinary transfer, and of a batch payment.
pub const OUTPUTS: usize = 2;
pub const BATCH: usize = 16;
/// Range checks that follow each other in one pair of columns.
pub const RANGES: usize = 4;
const _: () = assert!(RANGES * VALUE_BITS <= ROWS);

// Columns constant over the trace.
pub const KEY: usize = PERM;
pub const OWNER: usize = KEY + RATE;
pub const NK: usize = OWNER + RATE;
pub const CM: usize = NK + RATE; // two input commitments
pub const VALUE: usize = CM + 2 * RATE; // two inputs, then the outputs

// Public values that do not depend on the number of outputs.
pub const P_ANCHOR: usize = 0;
pub const P_NF: usize = P_ANCHOR + RATE;
pub const P_CM: usize = P_NF + 2 * RATE;

// Row schedule.
pub const R_KEY: usize = 0;
pub const R_OWNER: usize = R_KEY + 1;
pub const R_INPUT: usize = R_OWNER + 2;
pub const INPUT_ROWS: usize = NOTE_BLOCKS + DEPTH;
pub const R_OUTPUT: usize = R_INPUT + 2 * INPUT_ROWS;
/// Three rows for the commitment, then two more for the nullifier.
pub const fn note_row(i: usize) -> usize {
    R_INPUT + i * INPUT_ROWS
}
pub const fn merkle_row(i: usize) -> usize {
    note_row(i) + NOTE_BLOCKS
}
pub const fn output_row(i: usize) -> usize {
    R_OUTPUT + 3 * i
}
pub const fn sender_row(outs: usize) -> usize {
    output_row(outs)
}

// Selectors, one per sponge row.
const S_KEY: usize = 0;
const S_OWNER: usize = 1;
const fn s_note(i: usize) -> usize {
    3 + NOTE_BLOCKS * i
}
const fn s_output(i: usize) -> usize {
    s_note(2) + 3 * i
}

/// Positions that depend on the number of outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub outs: usize,
}
impl Layout {
    pub const fn pos(self) -> usize {
        VALUE + 2 + self.outs
    }
    const fn const_end(self) -> usize {
        self.pos() + 2
    }
    pub const fn bit(self) -> usize {
        self.const_end()
    }
    pub const fn acc(self) -> usize {
        self.bit() + 1
    }
    /// Values to check.
    pub const fn ranges(self) -> usize {
        2 + self.outs
    }
    /// Pairs of columns needed to check them, [`RANGES`] in each.
    pub const fn pairs(self) -> usize {
        self.ranges().div_ceil(RANGES)
    }
    pub const fn rbit(self) -> usize {
        self.acc() + 1
    }
    pub const fn racc(self) -> usize {
        self.rbit() + self.pairs()
    }
    pub const fn width(self) -> usize {
        self.racc() + self.pairs()
    }
    pub const fn p_fee(self) -> usize {
        P_CM + self.outs * RATE
    }
    /// Whether the second input must hold nothing, which an origin report shows.
    pub const fn p_sole(self) -> usize {
        self.p_fee() + 1
    }
    pub const fn p_bind(self) -> usize {
        self.p_sole() + 1
    }
    /// The sender seal: a commitment to the signing wallet.
    pub const fn p_seal(self) -> usize {
        self.p_bind() + RATE
    }
    /// The transaction's one-time signing key, hashed. Like the binding, it is held only
    /// by the challenges, which hash every public value.
    pub const fn p_signer(self) -> usize {
        self.p_seal() + RATE
    }
    pub const fn publics(self) -> usize {
        self.p_signer() + RATE
    }
    pub const fn used_rows(self) -> usize {
        sender_row(self.outs) + 2
    }
    const fn s_sender(self) -> usize {
        s_output(self.outs)
    }
    const fn fixed(self) -> usize {
        self.s_sender() + 2
    }
    const fn s_chain(self) -> usize {
        self.fixed()
    }
    const fn s_merkle_next(self) -> usize {
        self.fixed() + 1
    }
    const fn s_pos_weight(self) -> usize {
        self.fixed() + 2
    }
    const fn s_merkle_first(self) -> usize {
        self.fixed() + 3 // two
    }
    const fn s_merkle_last(self) -> usize {
        self.fixed() + 5 // two
    }
    const fn s_range_first(self) -> usize {
        self.fixed() + 7
    }
    const fn s_range_next(self) -> usize {
        self.fixed() + 8
    }
    const fn s_range_weight(self) -> usize {
        self.fixed() + 9
    }
    const fn s_range_last(self) -> usize {
        self.fixed() + 10 // one per place in a pair of columns
    }
    const fn selectors(self) -> usize {
        self.s_range_last() + RANGES
    }
}
const _: () = assert!(Layout { outs: BATCH }.used_rows() <= ROWS);

/// Sponge rows that need their own selector.
fn fixed_rows(l: Layout) -> Vec<usize> {
    let mut r = vec![0; l.fixed()];
    for (i, x) in r.iter_mut().enumerate().take(3) {
        *x = R_KEY + i;
    }
    for i in 0..2 {
        for k in 0..NOTE_BLOCKS {
            r[s_note(i) + k] = note_row(i) + k;
        }
    }
    for i in 0..l.outs {
        for k in 0..3 {
            r[s_output(i) + k] = output_row(i) + k;
        }
    }
    for k in 0..2 {
        r[l.s_sender() + k] = sender_row(l.outs) + k;
    }
    r
}

fn build_schedule(l: Layout) -> Vec<Vec<F>> {
    let mut s = vec![vec![F::ZERO; ROWS]; l.selectors()];
    for (column, row) in fixed_rows(l).into_iter().enumerate() {
        s[column][row] = F::ONE;
    }
    // The next row continues the same sponge.
    let mut chains = vec![(R_OWNER, 2), (sender_row(l.outs), 2)];
    chains.extend((0..2).map(|i| (note_row(i), NOTE_BLOCKS)));
    chains.extend((0..l.outs).map(|i| (output_row(i), 3)));
    for (start, len) in chains {
        for row in start..start + len - 1 {
            s[l.s_chain()][row] = F::ONE;
        }
    }
    for i in 0..2 {
        let first = merkle_row(i);
        s[l.s_merkle_first() + i][first] = F::ONE;
        s[l.s_merkle_last() + i][first + DEPTH - 1] = F::ONE;
        for level in 1..DEPTH {
            s[l.s_merkle_next()][first + level - 1] = F::ONE;
            s[l.s_pos_weight()][first + level - 1] = F::from_u64(1 << level);
        }
    }
    for k in 0..RANGES {
        let first = k * VALUE_BITS;
        s[l.s_range_first()][first] = F::ONE;
        for bit in 1..VALUE_BITS {
            s[l.s_range_next()][first + bit - 1] = F::ONE;
            s[l.s_range_weight()][first + bit - 1] = F::from_u64(1 << bit);
        }
        s[l.s_range_last() + k][first + VALUE_BITS - 1] = F::ONE;
    }
    s
}
fn schedule(l: Layout) -> &'static [Vec<F>] {
    static S: [OnceLock<Vec<Vec<F>>>; 2] = [OnceLock::new(), OnceLock::new()];
    let slot = usize::from(l.outs == BATCH);
    S[slot].get_or_init(|| build_schedule(l))
}

/// The transfer relation for a fixed number of outputs: `OUTPUTS` or `BATCH`.
#[derive(Clone, Copy, Debug)]
pub struct TransferAir(pub Layout);
impl TransferAir {
    pub fn new(outs: usize) -> Option<Self> {
        [OUTPUTS, BATCH]
            .contains(&outs)
            .then_some(Self(Layout { outs }))
    }
}

impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        self.0.width()
    }
    fn num_public_values(&self) -> usize {
        self.0.publics()
    }
    fn num_periodic_columns(&self) -> usize {
        self.0.selectors()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(schedule(self.0))
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TransferAir {
    fn eval(&self, b: &mut AB) {
        let lay = self.0;
        let (pos, bit, acc, rbit, racc) = (lay.pos(), lay.bit(), lay.acc(), lay.rbit(), lay.racc());
        let main = b.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let l = |i: usize| -> AB::Expr { local[i].into() };
        let n = |i: usize| -> AB::Expr { next[i].into() };
        let pubs: Vec<AB::Expr> = b.public_values().iter().map(|&x| x.into()).collect();
        let sel: Vec<AB::Expr> = b.periodic_values().iter().map(|&x| x.into()).collect();
        let constant = |x: F| -> AB::Expr { x.into() };

        let perm: &Perm<AB::Var> = local[..PERM].borrow();
        permutation(b, perm);
        let out: [AB::Expr; RATE] =
            std::array::from_fn(|k| perm.ending_full_rounds[3].post[k].into());
        let cap_out: [AB::Expr; RATE] =
            std::array::from_fn(|k| perm.ending_full_rounds[3].post[RATE + k].into());

        for c in PERM..lay.const_end() {
            b.when_transition().assert_eq(l(c), n(c));
        }
        for k in 0..RATE {
            b.when_transition()
                .assert_zero(sel[lay.s_chain()].clone() * (n(RATE + k) - cap_out[k].clone()));
        }

        // Helpers over one-row selectors: absorb, initialize capacity, check digest.
        let absorb = |b: &mut AB, s: usize, values: [AB::Expr; RATE]| {
            for (k, v) in values.into_iter().enumerate() {
                b.assert_zero(sel[s].clone() * (l(k) - v));
            }
        };
        let init = |b: &mut AB, s: usize, domain: Domain, blocks: usize| {
            for (k, v) in capacity(domain, 0, blocks).into_iter().enumerate() {
                b.assert_zero(sel[s].clone() * (l(RATE + k) - constant(v)));
            }
        };
        let digest = |b: &mut AB, s: usize, target: [AB::Expr; RATE]| {
            for (k, t) in target.into_iter().enumerate() {
                b.assert_zero(sel[s].clone() * (out[k].clone() - t));
            }
        };
        let column = |start: usize| -> [AB::Expr; RATE] { std::array::from_fn(|k| l(start + k)) };
        let public =
            |start: usize| -> [AB::Expr; RATE] { std::array::from_fn(|k| pubs[start + k].clone()) };
        let scalar = |v: AB::Expr| -> [AB::Expr; RATE] {
            std::array::from_fn(|k| if k == 0 { v.clone() } else { AB::Expr::ZERO })
        };

        // The spend key hashes a secret.
        init(b, S_KEY, Domain::Key, 1);
        digest(b, S_KEY, column(KEY));
        // The child on the path, where a row hashes two.
        let chosen = |k: usize| l(k) + l(bit) * (l(RATE + k) - l(k));
        init(b, S_OWNER, Domain::Owner, 2);
        absorb(b, S_OWNER, column(KEY));
        absorb(b, S_OWNER + 1, column(NK));
        digest(b, S_OWNER + 1, column(OWNER));
        // The seal commits to that owner; its salt is a free witness.
        init(b, lay.s_sender(), Domain::Sender, 2);
        absorb(b, lay.s_sender(), column(OWNER));
        digest(b, lay.s_sender() + 1, public(lay.p_seal()));

        for i in 0..2 {
            let note = s_note(i);
            init(b, note, Domain::Note, NOTE_BLOCKS);
            absorb(b, note + 1, column(OWNER));
            absorb(b, note + 2, scalar(l(VALUE + i)));
            digest(b, note + 2, column(CM + RATE * i));
            absorb(b, note + 3, column(NK));
            absorb(b, note + 4, scalar(l(pos + i)));
            digest(b, note + 4, public(P_NF + RATE * i));

            let first = sel[lay.s_merkle_first() + i].clone();
            for k in 0..RATE {
                b.assert_zero(first.clone() * (chosen(k) - l(CM + RATE * i + k)));
            }
            b.assert_zero(first * (l(acc) - l(bit)));
            let last = sel[lay.s_merkle_last() + i].clone();
            b.assert_zero(last.clone() * (l(acc) - l(pos + i)));
            // Zero-value inputs are padding and may skip membership.
            for k in 0..RATE {
                let root = out[k].clone() + l(k) - pubs[P_ANCHOR + k].clone();
                b.assert_zero(last.clone() * l(VALUE + i) * root);
            }
        }
        b.assert_zero(pubs[lay.p_sole()].clone() * l(VALUE + 1));

        for i in 0..lay.outs {
            let output = s_output(i);
            init(b, output, Domain::Note, NOTE_BLOCKS);
            absorb(b, output + 2, scalar(l(VALUE + 2 + i)));
            digest(b, output + 2, public(P_CM + RATE * i));
        }

        b.assert_bool(l(bit));
        for k in 0..RATE {
            let chosen = n(k) + n(bit) * (n(RATE + k) - n(k));
            b.when_transition()
                .assert_zero(sel[lay.s_merkle_next()].clone() * (chosen - out[k].clone() - l(k)));
        }
        b.when_transition().assert_zero(
            sel[lay.s_merkle_next()].clone() * (n(acc) - l(acc))
                - sel[lay.s_pos_weight()].clone() * n(bit),
        );

        for g in 0..lay.pairs() {
            b.assert_bool(l(rbit + g));
            b.assert_zero(sel[lay.s_range_first()].clone() * (l(racc + g) - l(rbit + g)));
            b.when_transition().assert_zero(
                sel[lay.s_range_next()].clone() * (n(racc + g) - l(racc + g))
                    - sel[lay.s_range_weight()].clone() * n(rbit + g),
            );
        }
        let checked = |i: usize| {
            (
                sel[lay.s_range_last() + i % RANGES].clone(),
                l(racc + i / RANGES),
            )
        };
        for i in 0..lay.ranges() {
            let (last, sum) = checked(i);
            b.assert_zero(last * (sum - l(VALUE + i)));
        }
        let paid = (0..lay.outs).fold(pubs[lay.p_fee()].clone(), |s, i| s + l(VALUE + 2 + i));
        b.when_first_row().assert_eq(l(VALUE) + l(VALUE + 1), paid);
    }
}

fn permutation<AB: AirBuilder<F = F>>(b: &mut AB, p: &Perm<AB::Var>) {
    let mut s: [AB::Expr; STATE] = p.inputs.map(Into::into);
    Linear::external_linear_layer(&mut s);
    let full = |b: &mut AB, s: &mut [AB::Expr; STATE], start: bool, r: usize| {
        let (round, rc) = if start {
            (&p.beginning_full_rounds[r], &RC_START[r])
        } else {
            (&p.ending_full_rounds[r], &RC_END[r])
        };
        for i in 0..STATE {
            s[i] = sbox(b, s[i].clone() + AB::Expr::from(rc[i]), round.sbox[i].0[0]);
        }
        Linear::external_linear_layer(s);
        for i in 0..STATE {
            b.assert_eq(s[i].clone(), round.post[i]);
            s[i] = round.post[i].into();
        }
    };
    for r in 0..4 {
        full(b, &mut s, true, r);
    }
    for (round, rc) in p.partial_rounds.iter().zip(RC_MID) {
        let y = sbox(b, s[0].clone() + AB::Expr::from(rc), round.sbox.0[0]);
        b.assert_eq(y, round.post_sbox);
        s[0] = round.post_sbox.into();
        Linear::internal_linear_layer(&mut s);
    }
    for r in 0..4 {
        full(b, &mut s, false, r);
    }
}
fn sbox<AB: AirBuilder<F = F>>(b: &mut AB, x: AB::Expr, cube: AB::Var) -> AB::Expr {
    let c: AB::Expr = cube.into();
    b.assert_eq(c.clone(), x.cube());
    c.square() * x
}

/// Canonical integer view used by trace generation and tests.
pub fn integer(x: F) -> u64 {
    x.as_canonical_u64()
}
