//! Attacks on the encrypted channel by someone who controls the wire: reading, changing,
//! replaying, reordering and sending back what passes.
use frith_core::Hash;
use frith_node::channel::{self, Identity};
use std::io::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

const CHAIN: Hash = Hash([7; 48]);
/// Bytes of each step of the key exchange, in order.
const CHALLENGE: usize = 33;
const HELLO: usize = 48 + 72 + 1568;
const PROOF: usize = 2592 + 4627;
const REPLY: usize = 1568 + PROOF + 16;
const FINISH: usize = 1 + PROOF + 16;

fn identity(n: u8) -> Identity {
    Identity::from_seed(&Hash([n; 48]))
}
async fn take(from: &mut DuplexStream, n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0; n];
    from.read_exact(&mut b).await?;
    Ok(b)
}
/// What a wire tapper holds after passing the key exchange along unchanged.
struct Tap {
    dialer: DuplexStream,
    responder: DuplexStream,
    from_dialer: Vec<u8>,
    from_responder: Vec<u8>,
}
async fn tap(mut dialer: DuplexStream, mut responder: DuplexStream) -> Result<Tap> {
    let (mut from_dialer, mut from_responder) = (vec![], vec![]);
    for (n, forward) in [
        (CHALLENGE, false),
        (HELLO, true),
        (REPLY, false),
        (FINISH, true),
    ] {
        let (from, to, seen) = match forward {
            true => (&mut dialer, &mut responder, &mut from_dialer),
            false => (&mut responder, &mut dialer, &mut from_responder),
        };
        let b = take(from, n).await?;
        to.write_all(&b).await?;
        seen.extend(b);
    }
    Ok(Tap {
        dialer,
        responder,
        from_dialer,
        from_responder,
    })
}
type Link = channel::Pair<DuplexStream>;
/// Both ends of a finished channel, with the tapper between them.
async fn tapped(me: Option<Identity>) -> (Link, Link, Tap) {
    let ((a, a2), (b2, b)) = (duplex(1 << 20), duplex(1 << 20));
    let id = identity(1).id();
    let far = tokio::spawn(async move { channel::accept(b, &CHAIN, &identity(1)).await });
    let wire = tokio::spawn(tap(a2, b2));
    let near = channel::connect(a, &CHAIN, &id, me.as_ref()).await.unwrap();
    let (rx, tx, _) = far.await.unwrap().unwrap();
    (near, (rx, tx), wire.await.unwrap().unwrap())
}

#[tokio::test]
async fn the_wire_shows_neither_words_nor_names() {
    let message = b"abandon ability able: pay 5 coins to frith1".repeat(3);
    let mut sizes = vec![];
    for me in [None, Some(identity(2))] {
        let (mut near, mut far, mut t) = tapped(me).await;
        near.1.send(&message).await.unwrap();
        let frame = take(&mut t.dialer, 8 + 16 + message.len() + 16)
            .await
            .unwrap();
        t.responder.write_all(&frame).await.unwrap();
        assert_eq!(far.0.receive().await.unwrap(), message);
        let wire = [t.from_dialer, t.from_responder, frame].concat();
        for secret in [
            &message[..12],
            &identity(1).id().0[..12],
            &identity(2).id().0[..12],
            // The start of a signed proof is the signer's public key.
            &identity(1).sign(b"x", b"y")[..12],
            &identity(2).sign(b"x", b"y")[..12],
        ] {
            assert!(!wire.windows(12).any(|w| w == secret));
        }
        sizes.push(wire.len());
    }
    assert_eq!(
        sizes[0], sizes[1],
        "the size tells whether the dialer gave a name"
    );
}

/// Every step after the challenge, which only asks for work, is covered: one changed bit
/// anywhere and nothing is delivered.
#[tokio::test]
async fn a_changed_bit_anywhere_ends_the_channel() {
    let end = CHALLENGE + HELLO + REPLY + FINISH + (8 + 16) + (3 + 16);
    let last = end - 60..end;
    for at in (CHALLENGE..end).step_by(83).chain(last).chain([end]) {
        let ((a, mut a2), (mut b2, b)) = (duplex(1 << 16), duplex(1 << 16));
        let far = tokio::spawn(async move {
            let (mut rx, _tx, _) = channel::accept(b, &CHAIN, &identity(1)).await?;
            rx.receive().await
        });
        let wire = tokio::spawn(async move {
            let mut seen = 0;
            for (n, forward) in [
                (CHALLENGE, false),
                (HELLO, true),
                (REPLY, false),
                (FINISH, true),
                (24 + 19, true),
            ] {
                let (from, to) = match forward {
                    true => (&mut a2, &mut b2),
                    false => (&mut b2, &mut a2),
                };
                let mut b = take(from, n).await?;
                if let Some(x) = at.checked_sub(seen).and_then(|i| b.get_mut(i)) {
                    *x ^= 1 << (at % 8);
                }
                to.write_all(&b).await?;
                seen += n;
            }
            Result::Ok(())
        });
        if let Ok((_rx, mut tx)) = channel::connect(a, &CHAIN, &identity(1).id(), None).await {
            let _ = tx.send(b"pay").await;
        }
        let _ = wire.await.unwrap();
        // The last round changes nothing and must arrive, so the others fail for a reason.
        assert_eq!(far.await.unwrap().is_ok(), at == end, "byte {at}");
    }
}

#[tokio::test]
async fn a_recorded_session_cannot_be_played_again() {
    let (mut near, mut far, mut t) = tapped(Some(identity(2))).await;
    near.1.send(b"pay").await.unwrap();
    let frame = take(&mut t.dialer, 24 + 19).await.unwrap();
    t.responder.write_all(&frame).await.unwrap();
    assert_eq!(far.0.receive().await.unwrap(), b"pay");

    // To the node, by someone posing as the wallet.
    let (mut thief, b) = duplex(1 << 20);
    thief.write_all(&t.from_dialer).await.unwrap();
    thief.write_all(&frame).await.unwrap();
    let again = channel::accept(b, &CHAIN, &identity(1)).await;
    assert!(again.is_err_and(|e| e.to_string().contains("authentication")));

    // To the wallet, by someone posing as the node.
    let (a, mut thief) = duplex(1 << 20);
    thief.write_all(&t.from_responder).await.unwrap();
    let again = channel::connect(a, &CHAIN, &identity(1).id(), None).await;
    assert!(again.is_err_and(|e| e.to_string().contains("authentication")));
}

#[tokio::test]
async fn messages_cannot_be_reordered_repeated_dropped_or_sent_back() {
    const FRAME: usize = 24 + 19;
    // Which of the frames 0, 1 and 2 arrive, and how many messages the receiver may accept.
    for (order, good) in [
        (&[0, 1, 2][..], 3),
        (&[1, 0, 2], 0),
        (&[0, 2, 1], 1),
        (&[0, 0, 1], 1),
        (&[0, 2], 1),
        (&[2], 0),
    ] {
        let (mut near, mut far, mut t) = tapped(None).await;
        let mut frames = vec![];
        for m in [b"one", b"two", b"six"] {
            near.1.send(m).await.unwrap();
            frames.push(take(&mut t.dialer, FRAME).await.unwrap());
        }
        for i in order {
            t.responder.write_all(&frames[*i]).await.unwrap();
        }
        drop(t.responder);
        let mut got = vec![];
        while let Ok(m) = far.0.receive().await {
            got.push(m);
        }
        let sent = [b"one", b"two", b"six"];
        assert_eq!(got, sent[..good], "{order:?}");
        // The dialer's own message, sent back as if it were the answer.
        t.dialer.write_all(&frames[0]).await.unwrap();
        assert!(near.0.receive().await.is_err());
    }
}

/// There is no plain or older mode to fall back to.
#[tokio::test]
async fn a_node_answers_nothing_unencrypted_or_malformed() {
    let hello = |key: u8| [&CHAIN.0[..], &[0; 72], &[key; 1568]].concat();
    let plain = b"json status\n".repeat(200);
    for (name, bytes) in [
        ("plain words", plain),
        (
            "a web request",
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".repeat(80),
        ),
        ("a key outside the standard's range", hello(0xff)),
        ("no key", hello(0)[..120].to_vec()),
    ] {
        let (mut thief, b) = duplex(1 << 20);
        thief.write_all(&bytes).await.unwrap();
        thief.shutdown().await.unwrap();
        let refused = channel::accept(b, &CHAIN, &identity(1)).await;
        assert!(refused.is_err(), "{name}");
        let mut answer = vec![];
        thief.read_to_end(&mut answer).await.unwrap();
        assert_eq!(
            answer.len(),
            CHALLENGE,
            "{name}: only the challenge was sent"
        );
    }
}
