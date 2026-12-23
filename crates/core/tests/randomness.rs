//! Randomness failures. Every secret comes from the operating system; if it cannot
//! supply randomness the program stops rather than continuing with weaker values, and
//! fresh randomness keeps every secret, ciphertext and share distinct.
use frith_core::{Hash, wallet::Secrets};
use std::path::Path;

/// Source files of the crates that create secrets, keys, nonces or proofs.
fn sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut out = vec![];
    for krate in ["core", "shield", "node", "randomx", "autolykos", "gpu"] {
        let dir = root.join(krate).join("src");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                out.push((path.display().to_string(), text));
            }
        }
    }
    assert!(out.len() > 20, "source files not found");
    out
}

#[test]
fn every_randomness_source_fails_closed() {
    for (file, text) in sources() {
        let code: Vec<&str> = text
            .lines()
            .take_while(|l| !l.starts_with("#[cfg(test)]"))
            .collect();
        for (n, line) in code.iter().enumerate() {
            // Operating-system randomness stops the program when it fails.
            if line.contains("getrandom::fill(") {
                assert!(
                    line.contains(".expect(\"operating system randomness\")"),
                    "{file}:{} may continue after a randomness failure",
                    n + 1
                );
            }
            // No weaker generator: nothing seeded from the clock, process or a constant.
            for weak in [
                "thread_rng",
                "from_entropy",
                "seed_from_u64",
                "SmallRng",
                "fastrand",
            ] {
                assert!(!line.contains(weak), "{file}:{} uses {weak}", n + 1);
            }
            if line.contains("from_seed(") && line.contains("Rng") {
                let seeded = code[n.saturating_sub(3)..=n].join("\n");
                assert!(
                    seeded.contains("getrandom::fill("),
                    "{file}:{} seeds a generator from something other than the system",
                    n + 1
                );
            }
        }
    }
}

#[test]
fn wallets_never_share_secrets() {
    let wallets: Vec<Secrets> = (0..32).map(|_| Secrets::generate()).collect();
    let mut seen = std::collections::HashSet::new();
    for w in &wallets {
        for secret in [Some(w.view), w.spend, Some(w.public)]
            .into_iter()
            .flatten()
        {
            assert!(seen.insert(secret), "a secret repeated");
            assert_ne!(secret, Hash::ZERO);
        }
    }
}

#[test]
fn encrypting_twice_never_repeats_salt_nonce_or_ciphertext() {
    let secrets = Secrets::generate();
    let a = secrets.lock(b"one password").unwrap();
    let b = secrets.lock(b"one password").unwrap();
    assert_eq!(a.len(), b.len());
    // An 8-byte header, a 32-byte salt, then the sealed wallet. The key comes from the
    // password and the salt, so a repeated salt would reuse a key: each lock must draw a
    // new salt and give new ciphertext.
    let (salt_a, sealed_a) = a[8..].split_at(32);
    let (salt_b, sealed_b) = b[8..].split_at(32);
    assert_ne!(salt_a, salt_b, "a salt repeated");
    assert_ne!(sealed_a, sealed_b, "a ciphertext repeated");
    for locked in [a, b] {
        let opened = Secrets::unlock(&locked, b"one password").unwrap();
        assert_eq!(opened.view, secrets.view);
    }
}
