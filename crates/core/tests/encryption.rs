//! Attacks on what the wallet seals, and answers checked against OpenSSL 3.5.9, which
//! shares no code with this program.
use fips203::{
    ml_kem_1024 as kem,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use fips204::{
    ml_dsa_87 as dsa,
    traits::{KeyGen as _, SerDes as _, Signer, Verifier},
};
use frith_core::{Hash, crypto, hash, hex, share, wallet::Secrets};
use sha3::{Digest, Sha3_384};

fn sum(bytes: &[u8]) -> String {
    hex(&Sha3_384::digest(bytes))
}

#[test]
fn every_algorithm_gives_openssls_answers() {
    let (public, secret) = kem::KG::keygen_from_seed([1; 32], [2; 32]);
    let (shared, ct) = public.encaps_from_seed(&[3; 32]);
    let ct = ct.into_bytes();
    assert_eq!(
        sum(&public.into_bytes()),
        "d2ec118a14e63cdf32bd8ce89f3624783f21d376e1623f6057aed6da9f02f3613d749e2a321f1ce4325e8b623dfc615f"
    );
    assert_eq!(
        sum(&ct),
        "c7729dcfdeac0c65832c673034188941e6b094b3fa881be28f7663d9c3045fc215f23b3d27a5159636b8281364ab1f84"
    );
    let known = "d1180e60410880516e234bbebf268aa76a1e0c4802c1af0fc0f6846d3274db8a";
    assert_eq!(hex(&shared.into_bytes()), known);
    let open = |ct: [u8; kem::CT_LEN]| {
        let ct = kem::CipherText::try_from_bytes(ct).unwrap();
        hex(&secret.try_decaps(&ct).unwrap().into_bytes())
    };
    assert_eq!(open(ct), known);
    // A changed ciphertext gives the unrelated secret the standard asks for, not an error
    // an attacker could learn from.
    let mut bad = ct;
    *bad.last_mut().unwrap() = 0;
    assert_eq!(
        open(bad),
        "ad412a8af2df23b0d65fa9800bd9089d3c4b8fd50efa03f1ebb8628b69ef0340"
    );

    let (public, secret) = dsa::KG::keygen_from_seed(&[4; 32]);
    let signature = secret
        .try_sign_with_seed(&[0; 32], b"frith test message", b"frith-ctx")
        .unwrap();
    assert_eq!(
        sum(&signature),
        "08230f0c9597886f6cb3b136c9357a409e2102e969d66e2d17b4f68d2062745b00fa281109fbbfeb200dae3e57915321"
    );
    assert!(public.verify(b"frith test message", &signature, b"frith-ctx"));
    assert!(!public.verify(b"frith test message", &signature, b"frith-ct"));
    assert_eq!(
        sum(&public.into_bytes()),
        "5c80c2ab1b6a4f85f050a23b622c356a4798e02b25c47e204164556841afaf759e80c5a064141fe3e5811a362e2dea53"
    );

    assert_eq!(
        hex(&crypto::derive(b"secret", b"salt", "info")),
        "df9b4c71a12c9b564d472a18255a351e4690719d2180d90feff01a1e67860eba"
    );
    assert_eq!(
        hex(&crypto::password_key(
            b"password",
            b"salt-of-16-bytes",
            1000
        )),
        "8c7b958e5e79dade29b08fe7fd0b3178986e1bf5d1fe925990ca8d035f5083e5"
    );
    assert_eq!(
        hex(&hash("d", &[b"abc"])),
        "8b0d6853a82a949f961e38bb52b8700fe14107a544dc6a2e014830eaefd337ff76c76eaed0b5cd83379971ca7425bc05"
    );
}

/// One changed bit anywhere, a missing or added byte, another purpose, another wallet:
/// none of it opens a file sealed to a wallet.
#[test]
fn a_sealed_file_opens_only_whole_and_for_its_recipient() {
    let (me, other) = (Secrets::generate(), Secrets::generate());
    let secret = Hash([0xa5; 48]);
    let seal = || share::seal(&me.address().unwrap(), "test", &secret).unwrap();
    let file = seal();
    let open = |s: &Secrets, kind: &str, f: &[u8]| share::open::<Hash>(s, kind, f);
    assert_eq!(open(&me, "test", &file), Some(secret));
    assert_eq!(open(&me, "tesT", &file), None);
    assert_eq!(open(&other, "test", &file), None);
    assert_eq!(open(&me, "test", &file[..file.len() - 1]), None);
    assert_eq!(open(&me, "test", &[&file[..], &[0]].concat()), None);
    for at in (0..file.len())
        .step_by(11)
        .chain(file.len() - 70..file.len())
    {
        let mut bad = file.clone();
        bad[at] ^= 1 << (at % 8);
        assert_eq!(open(&me, "test", &bad), None, "byte {at}");
    }
    assert!(!file.windows(8).any(|w| w == [0xa5; 8]));
    // Sealed twice, nothing but the file's mark is the same.
    let again = seal();
    let same = file.iter().zip(&again).skip(8).filter(|(a, b)| a == b);
    assert!(same.count() < file.len() / 50);
}
