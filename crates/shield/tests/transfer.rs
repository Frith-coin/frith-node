use frith_shield::{
    Digest, Error, Input, Keys, MAX_VALUE, Note, Statement, Terms, Tree, Witness,
    hash::{self, F, random_digest},
    proof::{COLLISION_BITS, interactive_soundness, prove_unchecked, security},
    prove, sender_seal, verify,
};
use p3_field::PrimeCharacteristicRing;
use std::time::Instant;

struct Wallet {
    secret: Digest,
    keys: Keys,
}
fn wallet() -> Wallet {
    let secret = random_digest();
    let keys = Keys::new(&secret, random_digest());
    Wallet { secret, keys }
}
/// Two notes of 700 and 305 among unrelated leaves, paying 900 and 100 with fee 5.
fn setup() -> (Wallet, Tree, Witness, Statement) {
    let (w, to) = (wallet(), wallet());
    let me = w.keys.owner();
    let anywhere = Input::padding(me, random_digest()).path;
    let mut witness = Witness {
        secret: w.secret,
        keys: w.keys,
        inputs: [700, 305].map(|value| Input::new(Note::new(me, value), anywhere)),
        outputs: vec![Note::new(to.keys.owner(), 900), Note::new(me, 100)],
        salt: random_digest(),
    };
    let tree = plant(&mut witness);
    let terms = Terms {
        anchor: tree.root(),
        fee: 5,
        sole: false,
    };
    let statement = witness.statement(terms, random_digest(), random_digest());
    (w, tree, witness, statement)
}
/// Puts a witness's inputs into a fresh tree among unrelated leaves.
fn plant(w: &mut Witness) -> Tree {
    let mut tree = Tree::default();
    for _ in 0..5 {
        tree.append(random_digest());
    }
    let at = w.inputs.map(|i| tree.append(i.note.commitment()).unwrap());
    tree.append(random_digest());
    for (i, p) in w.inputs.iter_mut().zip(at) {
        i.path = tree.path(p).unwrap();
    }
    tree
}
/// Forgery attempts bypass the honest prover's checks. Debug builds panic on a bad
/// trace before a proof exists, which also counts as rejection.
fn forged(w: &Witness, s: &Statement) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove_unchecked(w, s).is_ok_and(|p| verify(s, &p).is_ok())
    }))
    .unwrap_or(false)
}

#[test]
fn parameters_have_proven_security_margin() {
    // Classical: limited by 384-bit digest collisions. Interactive soundness of at
    // least 256 bits keeps about 128 bits under the square-root quantum loss.
    let (s, rbr) = (security(), interactive_soundness());
    println!("{s:?} {rbr:?}");
    assert!(s.security_bits() >= COLLISION_BITS, "{s:?}");
    assert!(rbr.security_bits() >= 256, "{rbr:?}");
}
/// Quantum soundness by Chiesa, Manohar and Spooner (TCC 2019): a proof compiled from an
/// interactive proof with round-by-round soundness error e, using a random oracle with
/// lambda-bit outputs, resists a quantum forger making t oracle queries except with
/// probability O(t^2 e + t^3 / 2^lambda). A forger needs about 2^(bits/2) queries for the
/// first term and 2^(lambda/3) for the second; the constant inside O is not given.
#[test]
fn quantum_soundness_meets_the_target() {
    // The Merkle digests and the transcript hash both give 384-bit outputs.
    let lambda = 384;
    let rbr = interactive_soundness().list_decoding_bits;
    let quantum = (rbr / 2).min(lambda / 3);
    println!("round-by-round {rbr} bits; quantum queries needed about 2^{quantum}");
    assert!(quantum >= 128, "{rbr}");
}
#[test]
fn a_transfer_proves_and_verifies() {
    let (_, _, w, s) = setup();
    let t = Instant::now();
    let p = prove_unchecked(&w, &s).unwrap();
    let proving = t.elapsed();
    let t = Instant::now();
    verify(&s, &p).unwrap();
    println!(
        "prove {proving:?}, verify {:?}, {} bytes",
        t.elapsed(),
        p.len()
    );
    assert_eq!(prove(&w, &s).map(|_| ()), Ok(()));
}
/// A report that the second input held nothing needs it to hold nothing.
#[test]
fn only_an_empty_second_input_is_called_empty() {
    let (_, _, mut w, mut s) = setup();
    s.terms.sole = true;
    assert_eq!(prove(&w, &s), Err(Error::Statement));
    assert!(!forged(&w, &s));
    // Hiding the note in first place behind padding does not help.
    let real = w.inputs[0];
    let padding = Input::padding(w.keys.owner(), random_digest());
    (w.outputs[0].value, w.outputs[1].value) = (695, 0);
    w.inputs = [padding, real];
    let s1 = w.statement(s.terms, s.binding, s.signer);
    assert!(!forged(&w, &s1));
    w.inputs = [real, padding];
    let s2 = w.statement(s.terms, s.binding, s.signer);
    let p = prove(&w, &s2).unwrap();
    let mut silent = s2;
    silent.terms.sole = false;
    assert_eq!(verify(&silent, &p), Err(Error::Proof));
}
#[test]
fn padding_input_is_allowed_only_with_zero_value() {
    let (_, _, mut w, s) = setup();
    w.inputs[1] = Input::padding(w.keys.owner(), random_digest());
    w.outputs[1].value = 0;
    w.outputs[0].value = 695;
    let s1 = w.statement(s.terms, s.binding, s.signer);
    prove(&w, &s1).unwrap();
    // Same padding, but claiming money that was never in the tree.
    w.inputs[1].note.value = 1_000;
    w.outputs[0].value = 1_695;
    let s2 = w.statement(s.terms, s.binding, s.signer);
    assert_eq!(prove(&w, &s2).unwrap_err(), Error::Anchor);
    assert!(!forged(&w, &s2));
}
#[test]
fn changing_any_public_field_invalidates_the_proof() {
    let (_, _, w, s) = setup();
    let p = prove(&w, &s).unwrap();
    let bump = |d: &mut Digest| d[2] += F::ONE;
    let mut variants = vec![s.clone(); 10];
    bump(&mut variants[0].terms.anchor);
    bump(&mut variants[1].nullifiers[0]);
    bump(&mut variants[2].nullifiers[1]);
    bump(&mut variants[3].outputs[0]);
    bump(&mut variants[4].outputs[1]);
    bump(&mut variants[5].binding);
    variants[6].terms.fee += 1;
    variants[7].nullifiers.swap(0, 1);
    bump(&mut variants[8].signer);
    bump(&mut variants[9].seal);
    for v in variants {
        assert_eq!(verify(&v, &p), Err(Error::Proof), "{v:?}");
    }
    let mut same = s;
    same.nullifiers[1] = same.nullifiers[0];
    assert_eq!(verify(&same, &p), Err(Error::Statement));
}
#[test]
fn forged_witnesses_are_rejected() {
    // Inflation.
    let (_, _, mut w, s) = setup();
    w.outputs[0].value += 1;
    assert!(!forged(&w, &w.statement(s.terms, s.binding, s.signer)));
    // Output that wraps the field to look like a negative amount.
    let (_, _, mut w, s) = setup();
    w.outputs[0].value = 2_000;
    w.outputs[1].value = hash::MODULUS - 1_000;
    assert!(!forged(&w, &w.statement(s.terms, s.binding, s.signer)));
    // Wrong spend secret.
    let (_, _, mut w, s) = setup();
    w.secret = random_digest();
    assert!(!forged(&w, &s));
    // Someone else's note.
    let (_, _, mut w, s) = setup();
    let thief = wallet();
    w.keys = thief.keys;
    w.secret = thief.secret;
    assert!(!forged(&w, &w.statement(s.terms, s.binding, s.signer)));
    // A second nullifier for one note through a false position.
    let (_, _, mut w, s) = setup();
    w.inputs[0].path.position ^= 1 << 20;
    assert!(!forged(&w, &w.statement(s.terms, s.binding, s.signer)));
}
#[test]
fn malformed_encodings_are_rejected() {
    let (_, _, w, s) = setup();
    let p = prove(&w, &s).unwrap();
    let mut long = p.clone();
    long.push(0);
    assert_eq!(verify(&s, &long), Err(Error::Encoding));
    assert!(verify(&s, &[]).is_err());
    assert!(verify(&s, &vec![0xff; 1 << 21]).is_err());
    for i in (0..p.len()).step_by(p.len() / 60) {
        assert!(verify(&s, &p[..i]).is_err());
        let mut bad = p.clone();
        bad[i] ^= 0x15;
        assert!(verify(&s, &bad).is_err(), "byte {i}");
    }
}
#[test]
fn honest_prover_reports_bad_requests() {
    let (_, tree, mut w, s) = setup();
    w.outputs[0].value = MAX_VALUE + 1;
    assert_eq!(prove(&w, &s), Err(Error::Value));
    w.outputs[0].value = 901;
    assert_eq!(prove(&w, &s), Err(Error::Balance));
    let mut other = tree.clone();
    other.append(random_digest());
    let (_, _, w, mut s) = setup();
    s.terms.anchor = other.root();
    assert_eq!(prove(&w, &s), Err(Error::Anchor));
}
#[test]
fn proofs_are_randomized() {
    let (_, _, w, s) = setup();
    assert_ne!(prove(&w, &s).unwrap(), prove(&w, &s).unwrap());
}
#[test]
fn tree_rolls_back_exactly() {
    let mut t = Tree::default();
    let mut roots = vec![t.root()];
    let leaves: Vec<_> = (0..70).map(|_| random_digest()).collect();
    for l in &leaves {
        t.append(*l);
        roots.push(t.root());
    }
    for (i, l) in leaves.iter().enumerate() {
        assert_eq!(t.path(i as u32).unwrap().root(l), t.root());
    }
    for n in [69, 64, 63, 33, 8, 1, 0] {
        let mut u = t.clone();
        u.truncate(n);
        assert_eq!(u.root(), roots[n], "{n}");
        for l in &leaves[n..] {
            u.append(*l);
        }
        assert_eq!(u.root(), t.root());
    }
}
#[test]
fn random_corruption_never_verifies_or_escapes() {
    let (_, _, w, s) = setup();
    let p = prove(&w, &s).unwrap();
    let random = |below: usize| {
        let mut b = [0; 8];
        getrandom::fill(&mut b).unwrap();
        u64::from_le_bytes(b) as usize % below
    };
    for round in 0..4_000 {
        let mut bad = p.clone();
        // Structure sits at the front and in length prefixes, so bias toward it.
        let range = if round % 2 == 0 { 400 } else { bad.len() };
        match round % 5 {
            0 => drop(bad.drain(random(range)..)),
            1 => bad.insert(random(range), random(256) as u8),
            2 => drop(bad.remove(random(range))),
            3 => {
                let (a, b) = (random(range.min(bad.len() - 32)), random(p.len() - 64));
                bad[a..a + 32].copy_from_slice(&p[b..b + 32]);
            }
            _ => bad[random(range)] ^= 1 << random(8),
        }
        if bad != p {
            assert!(verify(&s, &bad).is_err(), "round {round}");
        }
    }
}
/// A malicious prover controls every cell, not just the witness.
#[test]
fn tampered_execution_cells_are_rejected() {
    use frith_shield::{air, proof};
    type Edit = Box<dyn Fn(&mut [F]) + Sync>;
    let lay = air::Layout { outs: 2 };
    let width = lay.width();
    let one = move |row: usize, column: usize| -> Edit {
        Box::new(move |t| t[row * width + column] += F::ONE)
    };
    let mut edits: Vec<(String, Edit)> = vec![];
    // Shared values changed consistently in every row.
    for column in air::KEY..lay.bit() {
        let all = move |t: &mut [F]| {
            (0..air::ROWS).for_each(|r| t[r * width + column] += F::ONE);
        };
        edits.push((format!("column {column}"), Box::new(all)));
    }
    // Moving money between two amounts keeps the balance equation true.
    let shift = move |t: &mut [F]| {
        for r in 0..air::ROWS {
            t[r * width + air::VALUE] += F::ONE;
            t[r * width + air::VALUE + 2] += F::ONE;
        }
    };
    edits.push(("moved amount".into(), Box::new(shift)));
    // Single cells of every used row's permutation, path and range columns.
    for r in 0..lay.used_rows() {
        edits.push((format!("row {r}"), one(r, (r * 37) % air::PERM)));
    }
    let checked = lay.ranges() * frith_shield::note::VALUE_BITS;
    for at in (0..checked).step_by(3) {
        let (pair, r) = (at / 224, at % 224);
        for c in [lay.rbit() + pair, lay.racc() + pair] {
            edits.push((format!("range {at} column {c}"), one(r, c)));
        }
    }
    for i in 0..2 {
        for level in 0..32 {
            let at = air::merkle_row(i) + level;
            let cell = at * width + lay.bit();
            let turn = move |t: &mut [F]| t[cell] = F::ONE - t[cell];
            edits.push((format!("turn {i} {level}"), Box::new(turn)));
            edits.push((format!("path {i} {level}"), one(at, lay.acc())));
        }
    }
    let (_, _, w, s) = setup();
    let honest = proof::trace(&w);
    let accepted = |edit: &dyn Fn(&mut [F])| {
        let mut t = honest.clone();
        edit(&mut t.values);
        let attempt = || proof::prove_trace(t, &s).is_ok_and(|p| verify(&s, &p).is_ok());
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(attempt)).unwrap_or(false)
    };
    assert!(accepted(&|_| {}));
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..12 {
            scope.spawn(|| {
                while let Some((name, edit)) =
                    edits.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                {
                    assert!(!accepted(edit), "{name}");
                }
            });
        }
    });
}

/// Sixteen outputs in one proof: what a batch payment costs, and that it binds every
/// output and keeps the balance exact.
#[test]
fn batch_payments_prove_and_bind_every_output() {
    let (w0, _, mut w, s) = setup();
    let small = prove(&w, &s).unwrap();
    let to = wallet();
    let mut outputs: Vec<Note> = (0..15)
        .map(|i| Note::new(to.keys.owner(), 50 + i))
        .collect();
    let sent: u64 = outputs.iter().map(|n| n.value).sum();
    outputs.push(Note::new(w0.keys.owner(), 1_005 - 5 - sent));
    w.outputs = outputs;
    let b = w.statement(s.terms, s.binding, s.signer);
    let t = Instant::now();
    let p = prove(&w, &b).unwrap();
    println!(
        "batch of 16: prove and verify {:?}, {} bytes",
        t.elapsed(),
        p.len()
    );
    let t = Instant::now();
    verify(&b, &p).unwrap();
    println!("batch of 16: verify {:?}", t.elapsed());
    for i in [0, 7, 15] {
        let mut v = b.clone();
        v.outputs[i][1] += F::ONE;
        assert_eq!(verify(&v, &p), Err(Error::Proof), "output {i}");
    }
    // Neither relation accepts the other's proof, nor any other number of outputs.
    let mut as_batch = b.clone();
    as_batch.outputs.truncate(2);
    assert!(verify(&as_batch, &p).is_err());
    let mut padded = s.clone();
    padded.outputs.resize(16, padded.outputs[0]);
    assert!(verify(&padded, &small).is_err());
    for n in [0, 1, 3, 15, 17] {
        let mut odd = b.clone();
        odd.outputs.resize(n, b.outputs[0]);
        assert_eq!(verify(&odd, &p), Err(Error::Statement), "{n} outputs");
    }
    // Inflation by one unit, and amounts that would wrap the field across sixteen outputs.
    w.outputs[3].value += 1;
    assert!(!forged(&w, &w.statement(s.terms, s.binding, s.signer)));
    w.outputs[3].value -= 1;
    let big = (1u64 << frith_shield::note::VALUE_BITS) - 1;
    for o in &mut w.outputs {
        o.value = big;
    }
    let wrap = hash::MODULUS - 16 * big % hash::MODULUS + 1_000;
    w.outputs[15].value = wrap;
    assert!(!forged(&w, &w.statement(s.terms, s.binding, s.signer)));
}
/// The seal opens to the inputs' owner, and only with the salt the payer chose.
#[test]
fn sender_seal_commits_to_the_inputs_owner() {
    let (o, _, mut w, s) = setup();
    assert_eq!(s.seal, sender_seal(&o.keys.owner(), &w.salt));
    let p = prove(&w, &s).unwrap();
    let mut other = s.clone();
    other.seal = sender_seal(&wallet().keys.owner(), &w.salt);
    assert_eq!(verify(&other, &p), Err(Error::Proof));
    assert!(!forged(&w, &other), "sealing another wallet");
    let mut zero = s.clone();
    zero.seal = Digest::default();
    assert_eq!(verify(&zero, &p), Err(Error::Proof));
    // The same wallet under a fresh salt gives an unrelated seal.
    w.salt = random_digest();
    let again = w.statement(s.terms, s.binding, s.signer);
    assert_ne!(again.seal, s.seal);
    assert_eq!(verify(&again, &p), Err(Error::Proof));
    assert!(verify(&again, &prove(&w, &again).unwrap()).is_ok());
}
