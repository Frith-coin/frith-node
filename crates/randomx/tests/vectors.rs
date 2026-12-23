use frith_randomx::{Cache, Memory, Variant, Vm};
use std::sync::Arc;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn hashes_match_the_reference_test_vectors() {
    let vm = |key: &[u8]| Vm::new(Memory::Light(Arc::new(Cache::new(key))));
    let mut v = vm(b"test key 000");
    for (input, expected) in [
        (
            "This is a test",
            "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
        ),
        (
            "Lorem ipsum dolor sit amet",
            "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
        ),
        (
            "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua",
            "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8",
        ),
    ] {
        assert_eq!(hex(&v.hash(input.as_bytes())), expected);
    }
    let mut v = vm(b"test key 001");
    assert_eq!(
        hex(&v.hash(b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua")),
        "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc"
    );
    let input = unhex(
        "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416",
    );
    assert_eq!(
        hex(&v.hash(&input)),
        "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1"
    );
    // An ISUB_R edge case from the reference tests; the key is 31 bytes.
    let key = unhex("7797373ea4633194640bf8d8c3b66724d6aa7bd2dc20e009df2f8f1710abe8");
    let input = unhex(
        "1010e1eaf8cf067b37b5f0ee031ab23ed1755e090a3af4415830145853e2be3e1f6821fed84dae58d00e00da5214d6c1f2d0622e0abd51f9373d04e0b0f8e6d6514d90689721c4aac5a9bb0d",
    );
    assert_eq!(
        hex(&vm(&key).hash(&input)),
        "78af2a1864c42abce36d2e8983e13df99b2af0ce1362999af09fab004d4435a8"
    );
}

/// Random keys and inputs, hashed by the RandomX reference implementation bundled
/// with randomx-rs 1.6.0. Each line: key, input, hash.
#[test]
fn random_vectors_match_the_reference_with_both_engines() {
    let mut last: Option<(String, Vm, Vm)> = None;
    for line in include_str!("vectors.txt").lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        let (key, input, expected) = (parts[0], unhex(parts[1]), parts[2]);
        if last.as_ref().is_none_or(|(k, _, _)| k != key) {
            let k = unhex(key);
            let fast = Vm::new(Memory::Light(Arc::new(Cache::new(&k))));
            let slow = Vm::interpreted(Memory::Light(Arc::new(Cache::interpreted(&k))));
            last = Some((key.to_string(), fast, slow));
        }
        let (_, fast, slow) = last.as_mut().unwrap();
        assert_eq!(hex(&fast.hash(&input)), expected);
        assert_eq!(hex(&slow.hash(&input)), expected);
    }
}

/// The full dataset gives the same hashes as the cache. Builds 2 GiB.
#[test]
#[ignore = "builds the 2 GiB dataset; run explicitly"]
fn full_and_light_modes_agree() {
    for (variant, expected) in [
        (
            Variant::Standard,
            "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
        ),
        (
            Variant::Frith,
            "b33ab1d926a9f73ceb8f1610a1244e29500a1b9225dade7f68bb74c26225280f",
        ),
    ] {
        let cache = Arc::new(Cache::of(variant, b"test key 000"));
        let data = Arc::new(frith_randomx::Dataset::new(&cache, 8));
        let mut light = Vm::new(Memory::Light(cache));
        let mut full = Vm::new(Memory::Full(data.clone()));
        let mut slow = Vm::interpreted(Memory::Full(data));
        for input in ["This is a test", "Lorem ipsum dolor sit amet", ""] {
            let h = light.hash(input.as_bytes());
            assert_eq!(full.hash(input.as_bytes()), h);
            assert_eq!(slow.hash(input.as_bytes()), h);
        }
        assert_eq!(hex(&light.hash(b"This is a test")), expected);
    }
}

fn frith(key: &[u8], input: &[u8]) -> (String, String) {
    let fast = Vm::new(Memory::Light(Arc::new(Cache::frith(key)))).hash(input);
    let slow = Vm::interpreted(Memory::Light(Arc::new(Cache::interpreted_of(
        Variant::Frith,
        key,
    ))))
    .hash(input);
    (hex(&fast), hex(&slow))
}

/// Frith's variant: both engines agree, it differs from standard RandomX, and its
/// hashes stay fixed (these values pin the variant against accidental change).
#[test]
fn frith_variant_is_its_own_and_stable() {
    let key = b"test key 000";
    let input = b"This is a test";
    let (fast, slow) = frith(key, input);
    assert_eq!(fast, slow);
    assert_ne!(
        fast,
        "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"
    );
    let (fast2, slow2) = frith(b"Frith", b"Frith RandomX");
    assert_eq!(fast2, slow2);
    assert_eq!(
        fast,
        "b33ab1d926a9f73ceb8f1610a1244e29500a1b9225dade7f68bb74c26225280f"
    );
    assert_eq!(
        fast2,
        "3702ae234930ecdd04c5e1b8292590f9c70f89b35aaf759c0bac92493389cc25"
    );
}
