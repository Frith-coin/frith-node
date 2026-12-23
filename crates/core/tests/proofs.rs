//! Exhaustive checks of the facts that supply, spending and payouts rest on.
use frith_core::{
    Hash,
    params::{ALLOCATED, CAP, MINING, Params},
};
use frith_shield::{BATCH, MAX_VALUE, hash::MODULUS};

/// Proof 1: the reward of every height, added one by one, never passes the mining supply,
/// and equals the schedule's closed form. No height is skipped.
#[test]
fn every_height_sums_to_the_schedule() {
    let main = Params::testnet([1, 2, 3].map(|b| Hash([b; 48])));
    for p in [main.clone(), Params::test(main.allocations)] {
        let last = p.halving * p.eras;
        let mut total: u128 = 0;
        for height in 0..=last {
            total += u128::from(p.subsidy(height));
            assert!(total <= u128::from(MINING), "height {height}");
        }
        assert_eq!(total, p.scheduled());
        for height in [last + 1, last + p.halving, u64::MAX] {
            assert_eq!(p.subsidy(height), 0);
        }
        assert!(total + u128::from(ALLOCATED) <= u128::from(CAP));
    }
}

/// Proof 2: the largest sum on either side of a payment's balance, sixteen outputs and the
/// fee or two inputs, stays below the field's order, so equality in the field is equality
/// of integers.
#[test]
fn a_balance_cannot_wrap_the_field() {
    let widest = u128::from(MAX_VALUE) * (BATCH as u128 + 1);
    assert!(widest < u128::from(MODULUS));
    assert!(2 * u128::from(MAX_VALUE) < u128::from(MODULUS));
    // The whole supply fits in a range-checked value.
    assert!(u128::from(CAP) <= u128::from(MAX_VALUE));
}
