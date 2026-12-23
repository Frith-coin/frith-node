//! Replays of historic counterfeiting and double-spend bugs, in the form each would take
//! against the shielded pool. A forger here controls the whole witness and bypasses the
//! honest prover's checks; debug builds stop a bad trace before a proof exists, release
//! builds produce a proof the verifier must refuse. Run both.
use frith_shield::{
    Digest, Error, Input, Keys, Note, Statement, Terms, Tree, Witness,
    hash::{self, F, random_digest},
    proof::{interactive_soundness, prove_unchecked, security},
    prove, verify,
};
use p3_field::{PrimeCharacteristicRing, PrimeField64};

struct Setup {
    keys: Keys,
    spend: Digest,
    tree: Tree,
    witness: Witness,
}
/// Two notes of 700 and 305 among unrelated leaves, paying 900 and 100 with fee 5.
fn setup() -> Setup {
    let spend = random_digest();
    let keys = Keys::new(&spend, random_digest());
    let mut tree = Tree::default();
    for _ in 0..5 {
        tree.append(random_digest());
    }
    let notes = [Note::new(keys.owner(), 700), Note::new(keys.owner(), 305)];
    let positions = notes.map(|n| tree.append(n.commitment()).unwrap());
    tree.append(random_digest());
    let input = |i: usize| Input::new(notes[i], tree.path(positions[i]).unwrap());
    let to = random_digest();
    let witness = Witness {
        secret: spend,
        keys,
        inputs: [input(0), input(1)],
        outputs: vec![Note::new(to, 900), Note::new(keys.owner(), 100)],
        salt: random_digest(),
    };
    Setup {
        keys,
        spend,
        tree,
        witness,
    }
}
fn statement(s: &Setup, w: &Witness, fee: u64) -> Statement {
    let terms = Terms {
        anchor: s.tree.root(),
        fee,
        sole: false,
    };
    w.statement(terms, Digest::default(), Digest::default())
}
/// `Witness` is not `Clone`, so secrets are never copied by accident; tests copy on purpose.
fn copy(w: &Witness) -> Witness {
    Witness {
        secret: w.secret,
        keys: w.keys,
        inputs: w.inputs,
        outputs: w.outputs.clone(),
        salt: w.salt,
    }
}
/// True only if a forged witness yields a proof that the verifier accepts.
/// Reports whether the forger got as far as a proof, which the verifier then judged.
fn forged(w: &Witness, s: &Statement) -> bool {
    let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove_unchecked(w, s)));
    match made {
        Ok(Ok(proof)) => {
            let accepted = verify(s, &proof).is_ok();
            println!("forged proof produced; verifier accepted it: {accepted}");
            accepted
        }
        Ok(Err(e)) => {
            println!("no proof produced: {e:?}");
            false
        }
        Err(_) => {
            println!("no proof produced: the trace breaks the circuit");
            false
        }
    }
}

/// Bitcoin CVE-2018-17144: a transaction spending the same coin twice. Here: one note in
/// both inputs, which would double its value.
#[test]
fn bitcoin_2018_one_note_in_both_inputs() {
    let s = setup();
    let mut w = copy(&s.witness);
    w.inputs[1] = w.inputs[0];
    w.outputs = vec![
        Note::new(random_digest(), 1_395),
        Note::new(s.keys.owner(), 0),
    ];
    let st = statement(&s, &w, 5);
    assert_eq!(
        st.nullifiers[0], st.nullifiers[1],
        "same note, same nullifier"
    );
    assert_eq!(prove(&w, &st).unwrap_err(), Error::Statement);
    assert!(!forged(&w, &st));
    // Even with a valid proof for something else, equal nullifiers never verify.
    let honest = statement(&s, &s.witness, 5);
    let proof = prove(&s.witness, &honest).unwrap();
    let mut doubled = honest.clone();
    doubled.nullifiers[1] = doubled.nullifiers[0];
    assert_eq!(verify(&doubled, &proof).unwrap_err(), Error::Statement);
}

/// Monero, 2017: one output could yield several valid key images, so it could be spent
/// several times. Here a second nullifier for one note would do the same. The nullifier
/// is fixed by the owner's nullifier key, the note commitment and its tree position.
#[test]
fn monero_2017_one_note_has_exactly_one_nullifier() {
    let s = setup();
    let honest = statement(&s, &s.witness, 5);
    assert!(verify(&honest, &prove(&s.witness, &honest).unwrap()).is_ok());
    // Another nullifier key: the owner commits to the real one.
    let mut w = copy(&s.witness);
    w.keys.nullifier = random_digest();
    let st = statement(&s, &w, 5);
    assert_ne!(st.nullifiers[0], honest.nullifiers[0]);
    assert!(!forged(&w, &st), "nullifier key swap");
    // Another position for the same note: the Merkle path fixes it.
    let mut w = copy(&s.witness);
    w.inputs[0].path.position ^= 1;
    let st = statement(&s, &w, 5);
    assert_ne!(st.nullifiers[0], honest.nullifiers[0]);
    assert!(!forged(&w, &st), "position swap");
    // Another blinding: a different commitment, not in the tree.
    let mut w = copy(&s.witness);
    w.inputs[0].note.blind = random_digest();
    let st = statement(&s, &w, 5);
    assert!(!forged(&w, &st), "commitment swap");
    // The nullifier as the verifier sees it: field elements with one byte encoding each.
    let order = F::ORDER_U64;
    for _ in 0..1_000 {
        let d = random_digest();
        let bytes = hash::to_bytes(&d);
        assert_eq!(hash::from_bytes(&bytes), Some(d));
        for limb in 0..bytes.len() / 8 {
            let v = u64::from_le_bytes(bytes[limb * 8..limb * 8 + 8].try_into().unwrap());
            if let Some(alias) = v.checked_add(order) {
                let mut other = bytes;
                other[limb * 8..limb * 8 + 8].copy_from_slice(&alias.to_le_bytes());
                assert_eq!(hash::from_bytes(&other), None, "second encoding accepted");
            }
        }
    }
    let mut edge = hash::to_bytes(&[F::ZERO; hash::RATE]);
    edge[..8].copy_from_slice(&order.to_le_bytes());
    assert_eq!(hash::from_bytes(&edge), None);
}

/// Zcash, 2018: a flaw in the proof system's setup let anyone prove false statements
/// and create coins unseen. This proof system has no setup; the replay tries every way
/// to make a transfer worth more than its inputs.
#[test]
fn zcash_2018_counterfeiting_attempts_fail() {
    let s = setup();
    let honest = statement(&s, &s.witness, 5);
    let proof = prove(&s.witness, &honest).unwrap();
    // Outputs worth more than inputs.
    let mut w = copy(&s.witness);
    w.outputs[0].value += 1_000_000;
    let st = statement(&s, &w, 5);
    assert_eq!(prove(&w, &st).unwrap_err(), Error::Balance);
    assert!(!forged(&w, &st), "unbalanced outputs");
    // A real proof reused for a richer output.
    let mut richer = honest;
    richer.outputs[0] = Note::new(random_digest(), 1_000_900).commitment();
    assert!(verify(&richer, &proof).is_err(), "proof transplant");
    // A padding input claiming value that was never in the tree.
    let mut w = copy(&s.witness);
    w.inputs[1] = Input::padding(s.keys.owner(), random_digest());
    w.inputs[1].note.value = 1_000_000;
    w.outputs[0].value = 1_000_595;
    let st = statement(&s, &w, 5);
    assert_eq!(prove(&w, &st).unwrap_err(), Error::Anchor);
    assert!(!forged(&w, &st), "valued padding");
    // A note bought with someone else's key.
    let mut w = copy(&s.witness);
    w.secret = random_digest();
    let st = statement(&s, &w, 5);
    assert!(!forged(&w, &st), "wrong spend key");
    let _ = s.spend;
    // A fee that wraps around the field: inputs + X = outputs.
    let wrap = F::ORDER_U64 - 1_000_000;
    let mut w = copy(&s.witness);
    w.outputs[0].value += 1_000_005;
    let st = statement(&s, &w, wrap);
    assert_eq!(prove(&w, &st).unwrap_err(), Error::Value);
    assert!(verify(&st, &proof).is_err(), "wrapping fee");
    assert!(!forged(&w, &st), "wrapping fee");
}

/// Bitcoin CVE-2010-5139: two outputs whose sum overflowed created 184 billion coins.
/// Here the balance is checked in a 64-bit prime field, so the attempt is an output so
/// large that the sum wraps around the field modulus.
#[test]
fn bitcoin_2010_overflowing_outputs_fail() {
    let s = setup();
    let order = F::ORDER_U64;
    let biggest = (1u64 << frith_shield::note::VALUE_BITS) - 1;
    // 700 + 305 = huge + biggest + 5 (mod p), with huge far above the value range.
    let huge = order - biggest + 1_000;
    let mut w = copy(&s.witness);
    w.outputs = vec![
        Note::new(random_digest(), huge),
        Note::new(s.keys.owner(), biggest),
    ];
    let st = statement(&s, &w, 5);
    let sum = |a: u64, b: u64| (u128::from(a) + u128::from(b)) % u128::from(order);
    assert_eq!(
        sum(sum(huge, biggest) as u64, 5),
        1_005,
        "balances in the field"
    );
    assert_eq!(prove(&w, &st).unwrap_err(), Error::Value);
    assert!(!forged(&w, &st), "field wraparound");
    // Largest legal values: no wraparound is possible even with sixteen outputs.
    assert!(19 * u128::from(biggest) < u128::from(order));
}

/// The bound behind every replay above: a forger's chance per attempt.
#[test]
fn proof_security_bounds() {
    let (s, rbr) = (security(), interactive_soundness());
    println!(
        "proven security {} bits; interactive soundness {} bits",
        s.security_bits(),
        rbr.security_bits()
    );
    assert!(s.security_bits() >= 192);
    assert!(rbr.security_bits() >= 256);
}
