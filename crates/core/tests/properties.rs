//! Properties that must hold for every input, checked on generated cases.
use frith_core::{
    Hash, decode, encode,
    wallet::{Address, Planned, Request, Secrets, Short},
};
use frith_shield::{Tree, hash::hash_bytes};
use proptest::prelude::*;

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        ..ProptestConfig::default()
    }
}
fn address(exchange: bool, reference: Option<u64>) -> Address {
    let mut a = Secrets::generate().address().unwrap();
    a.exchange = exchange;
    a.reference = reference.map(u64::to_be_bytes);
    a
}

proptest! {
    #![proptest_config(config(64))]

    /// Every form of an address reads back as itself, long and short.
    #[test]
    fn addresses_round_trip(exchange: bool, reference: Option<u64>) {
        let a = address(exchange, reference);
        prop_assert_eq!(a.to_string().parse::<Address>(), Ok(a.clone()));
        let s = a.short();
        prop_assert_eq!(s.to_string().parse::<Short>(), Ok(s));
        prop_assert_eq!(s.resolve(&a.published()), Ok(a));
    }

    /// Changing any one character of a short address is caught by its checksum or its
    /// alphabet, or names a different directory key that nothing is published under.
    #[test]
    fn one_changed_character_is_never_the_same_short_address(
        exchange: bool,
        reference: Option<u64>,
        at in any::<prop::sample::Index>(),
        to in "[1-9A-HJ-NP-Za-km-z]",
    ) {
        let s = address(exchange, reference).short();
        let text = s.to_string();
        let i = at.index(text.len());
        prop_assume!(text[i..i + 1] != to);
        let changed = format!("{}{}{}", &text[..i], to, &text[i + 1..]);
        if let Ok(other) = changed.parse::<Short>() {
            prop_assert_ne!(other.id, s.id);
        }
    }

    /// Text that is not an address never parses as one, and never panics.
    #[test]
    fn arbitrary_text_is_not_an_address(text in "\\PC{0,120}") {
        let _ = text.parse::<Address>();
        if let Ok(s) = text.parse::<Short>() {
            prop_assert_eq!(s.to_string(), text.trim());
        }
    }

    /// Payment plans survive the file they travel in unchanged.
    #[test]
    fn requests_round_trip(
        address in 0u32..256,
        fee: u64,
        values in prop::collection::vec(any::<u64>(), 1..3),
        amounts in prop::collection::vec(any::<u64>(), 1..16),
    ) {
        let r = Request {
            version: frith_core::wallet::REQUEST_VERSION,
            chain: Hash([1; 48]),
            anchor: Hash([2; 48]),
            inputs: values
                .iter()
                .enumerate()
                .map(|(i, v)| Planned {
                    value: *v,
                    blind: Hash([i as u8; 48]),
                    position: i as u32,
                    siblings: vec![Hash([3; 48]); 32],
                })
                .collect(),
            outputs: amounts.iter().map(|a| (format!("fr1{a}"), *a)).collect(),
            fee,
            publish: vec![],
            address,
        };
        prop_assert_eq!(decode::<Request>(&encode(&r)), Some(r));
    }
}

proptest! {
    #![proptest_config(config(24))]

    /// Every leaf's path leads to the root, and rolling the tree back restores the root
    /// it had at that size.
    #[test]
    fn tree_paths_lead_to_the_root(seeds in prop::collection::vec(any::<[u8; 8]>(), 1..40), cut in any::<prop::sample::Index>()) {
        let mut tree = Tree::default();
        let mut roots = vec![tree.root()];
        let leaves: Vec<_> = seeds.iter().map(|s| hash_bytes(s)).collect();
        for leaf in &leaves {
            tree.append(*leaf).unwrap();
            roots.push(tree.root());
        }
        for (i, leaf) in leaves.iter().enumerate() {
            let path = tree.path(i as u32).unwrap();
            prop_assert_eq!(path.root(leaf), tree.root());
        }
        let keep = cut.index(leaves.len() + 1);
        tree.truncate(keep);
        prop_assert_eq!(tree.root(), roots[keep]);
    }
}
