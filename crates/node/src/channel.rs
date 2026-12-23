//! Authenticated channel, all NIST-approved: ephemeral ML-KEM-1024 (FIPS 203), ML-DSA-87
//! identities (FIPS 204), HKDF-SHA3-384 keys (SP 800-56C) and AES-256-GCM (SP 800-38D).
//!
//! The dialer pins the responder's identity in advance and stays anonymous unless it
//! chooses to authenticate. Both signatures cover the whole key exchange.
//!
//! The responder speaks first with a [`Challenge`]; the dialer answers with a [`Ticket`],
//! hash work the responder can check with one hash before it does any costly work. A
//! responder under a connection flood raises the work, so each new connection costs the
//! attacker more than it costs the node.
use fips203::{
    ml_kem_1024 as kem,
    traits::{Decaps, Encaps, KeyGen, SerDes as _},
};
use fips204::{
    ml_dsa_87 as dsa,
    traits::{SerDes as _, Signer, Verifier},
};
use frith_core::{Hash, crypto, hash};
use std::io::{Error, ErrorKind, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest message: one full block plus framing.
pub const MAX_MESSAGE: usize = frith_core::chain::MAX_BLOCK + 1024;
const TAG: usize = crypto::TAG_LEN;
/// Length of the message, then of the message with its padding.
const HEAD: usize = 8;
const PROOF: usize = dsa::PK_LEN + dsa::SIG_LEN;
const RESPONDER: &[u8] = b"frith-channel-responder";
const INITIATOR: &[u8] = b"frith-channel-initiator";

fn bad(reason: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, reason)
}

#[derive(Clone)]
pub struct Identity {
    public: dsa::PublicKey,
    secret: dsa::PrivateKey,
}
pub fn peer_id(public: &[u8]) -> Hash {
    hash("frith/peer", &[public])
}
impl Identity {
    /// The seed is the whole secret and is what gets stored; ML-DSA uses its first 32 bytes.
    pub fn from_seed(seed: &Hash) -> Self {
        use fips204::traits::KeyGen as _;
        let (public, secret) = dsa::KG::keygen_from_seed(&seed.key());
        Self { public, secret }
    }
    pub fn id(&self) -> Hash {
        peer_id(&self.public.clone().into_bytes())
    }
    fn prove(&self, transcript: &Hash, role: &[u8]) -> Result<Vec<u8>> {
        let sig = self.secret.try_sign(transcript, role).map_err(bad)?;
        Ok([self.public.clone().into_bytes().as_slice(), &sig].concat())
    }
    /// Public key and signature over `message`, checked by [`verify`].
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Vec<u8> {
        let digest = hash("frith/signed", &[message]);
        self.prove(&digest, context).expect("context is short")
    }
}
/// The signer of a [`Identity::sign`] proof, if it is valid.
pub fn verify(proof: &[u8], message: &[u8], context: &[u8]) -> Option<Hash> {
    check(proof, &hash("frith/signed", &[message]), context).ok()
}
fn check(proof: &[u8], transcript: &Hash, role: &[u8]) -> Result<Hash> {
    if proof.len() != PROOF {
        return Err(bad("identity proof length"));
    }
    let (public, sig) = proof.split_at(dsa::PK_LEN);
    let key = dsa::PublicKey::try_from_bytes(public.try_into().expect("split length"))
        .map_err(|_| bad("identity key"))?;
    let sig = sig.try_into().expect("split length");
    if !key.verify(transcript, &sig, role) {
        return Err(bad("identity signature"));
    }
    Ok(peer_id(public))
}

/// One direction of a channel. The message counter is the nonce, so none repeats.
struct Cipher {
    key: crypto::Aead,
    counter: u64,
}
impl Cipher {
    fn new(secret: &[u8; 32], transcript: &Hash, label: &str) -> Self {
        let key = crypto::derive(secret, transcript, &format!("frith/channel-key/{label}"));
        Self {
            key: crypto::Aead::new(&key),
            counter: 0,
        }
    }
    fn nonce(&mut self) -> [u8; 12] {
        let mut n = [0; 12];
        n[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        n
    }
    fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        let n = self.nonce();
        Ok(self.key.seal(&n, &[], plain))
    }
    fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>> {
        let n = self.nonce();
        self.key
            .open(&n, &[], sealed)
            .ok_or_else(|| bad("authentication"))
    }
}
pub struct Sender<W> {
    io: W,
    cipher: Cipher,
}
pub struct Receiver<R> {
    io: R,
    cipher: Cipher,
}
impl<W: AsyncWrite + Unpin> Sender<W> {
    pub async fn send(&mut self, message: &[u8]) -> Result<()> {
        self.send_sized(message, 0).await
    }
    /// Sends `message` padded to at least `size` bytes, so its length on the wire says
    /// nothing about what it holds.
    pub async fn send_sized(&mut self, message: &[u8], size: usize) -> Result<()> {
        let full = message.len().max(size);
        if full > MAX_MESSAGE {
            return Err(bad("message too large"));
        }
        let mut head = [0; HEAD];
        head[..4].copy_from_slice(&(message.len() as u32).to_le_bytes());
        head[4..].copy_from_slice(&(full as u32).to_le_bytes());
        let mut body = message.to_vec();
        body.resize(full, 0);
        let mut frame = self.cipher.seal(&head)?;
        frame.extend(self.cipher.seal(&body)?);
        self.io.write_all(&frame).await?;
        self.io.flush().await
    }
}
impl<R: AsyncRead + Unpin> Receiver<R> {
    /// Not cancellation-safe: keep one task reading.
    pub async fn receive(&mut self) -> Result<Vec<u8>> {
        self.receive_up_to(|| MAX_MESSAGE).await
    }
    /// [`Self::receive`], refusing a message longer than `most` says when it begins.
    pub async fn receive_up_to(&mut self, most: impl Fn() -> usize) -> Result<Vec<u8>> {
        let mut head = [0; HEAD + TAG];
        self.io.read_exact(&mut head).await?;
        let head = self.cipher.open(&head)?;
        let word = |at: usize| {
            let w = head.get(at..at + 4).and_then(|w| w.try_into().ok());
            w.map(|w| u32::from_le_bytes(w) as usize)
        };
        let (message, len) = word(0).zip(word(4)).ok_or_else(|| bad("length"))?;
        if len > most().min(MAX_MESSAGE) || message > len {
            return Err(bad("message too large"));
        }
        // Grow with the data received instead of trusting the announced length.
        let mut body = Vec::new();
        let want = (len + TAG) as u64;
        (&mut self.io).take(want).read_to_end(&mut body).await?;
        if body.len() as u64 != want {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        let mut body = self.cipher.open(&body)?;
        body.truncate(message);
        Ok(body)
    }
}

/// Most work a dialer does for one connection, in bits: a few seconds. No honest responder
/// asks for more, and a hostile one must not keep a processor busy for nothing.
const MAX_WORK: u8 = 24;
/// Responder's demand, renewed every few minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub seed: [u8; 32],
    /// Leading zero bits the ticket's digest must have; 0 means no work.
    pub bits: u8,
}
impl Challenge {
    pub const FREE: Self = Self {
        seed: [0; 32],
        bits: 0,
    };
}
/// A dialer's answer to a challenge. Usable once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub seed: [u8; 32],
    pub salt: [u8; 32],
    pub stamp: u64,
}
impl Ticket {
    const LEN: usize = 72;
    fn bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0; Self::LEN];
        b[..32].copy_from_slice(&self.seed);
        b[32..64].copy_from_slice(&self.salt);
        b[64..].copy_from_slice(&self.stamp.to_le_bytes());
        b
    }
    fn from(b: &[u8; Self::LEN]) -> Self {
        let mut t = Self {
            seed: [0; 32],
            salt: [0; 32],
            stamp: 0,
        };
        t.seed.copy_from_slice(&b[..32]);
        t.salt.copy_from_slice(&b[32..64]);
        t.stamp = u64::from_le_bytes(b[64..].try_into().expect("8 bytes"));
        t
    }
    /// Leading zero bits of this ticket's digest for one responder.
    pub fn zeros(&self, chain: &Hash, responder: &Hash) -> u32 {
        let d = hash(
            "frith/admission",
            &[
                chain,
                responder,
                &self.seed,
                &self.salt,
                &self.stamp.to_le_bytes(),
            ],
        );
        let mut zeros = 0;
        for byte in d.0 {
            zeros += byte.leading_zeros();
            if byte != 0 {
                break;
            }
        }
        zeros
    }
    /// Finds a ticket for `challenge`. Expected cost: 2^bits hashes.
    pub fn solve(chain: &Hash, responder: &Hash, challenge: &Challenge) -> Self {
        let mut salt = [0; 32];
        getrandom::fill(&mut salt).expect("operating system randomness");
        let mut t = Self {
            seed: challenge.seed,
            salt,
            stamp: 0,
        };
        while t.zeros(chain, responder) < u32::from(challenge.bits) {
            t.stamp += 1;
        }
        t
    }
}
async fn solve(chain: &Hash, responder: &Hash, c: Challenge) -> Result<Ticket> {
    if c.bits == 0 {
        return Ok(Ticket::solve(chain, responder, &c));
    }
    let (chain, responder) = (*chain, *responder);
    tokio::task::spawn_blocking(move || Ticket::solve(&chain, &responder, &c))
        .await
        .map_err(Error::other)
}

pub type Pair<S> = (
    Receiver<tokio::io::ReadHalf<S>>,
    Sender<tokio::io::WriteHalf<S>>,
);
/// Connects to `expected`. With `me`, the responder also learns and verifies our identity.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    chain: &Hash,
    expected: &Hash,
    me: Option<&Identity>,
) -> Result<Pair<S>> {
    connect_with(io, chain, expected, me, None, &mut None).await
}
/// [`connect`] with a ticket solved in advance, sent at once so the connection spends no
/// time waiting unpaid. `learned` receives the responder's challenge, for the next ticket.
pub async fn connect_with<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    chain: &Hash,
    expected: &Hash,
    me: Option<&Identity>,
    ready: Option<Ticket>,
    learned: &mut Option<Challenge>,
) -> Result<Pair<S>> {
    let (public, secret) = kem::KG::try_keygen().map_err(bad)?;
    let public = public.into_bytes();
    let hello = |ticket: Ticket| [&chain.0[..], &ticket.bytes(), &public].concat();
    if let Some(ticket) = ready {
        io.write_all(&hello(ticket)).await?;
        io.flush().await?;
    }
    let mut c = [0; 33];
    io.read_exact(&mut c).await?;
    let challenge = Challenge {
        seed: c[..32].try_into().expect("32 bytes"),
        bits: c[32],
    };
    if challenge.bits > MAX_WORK {
        return Err(bad("peer asks for too much work"));
    }
    *learned = Some(challenge);
    let ticket = match ready {
        Some(t) => t,
        None => {
            let t = solve(chain, expected, challenge).await?;
            io.write_all(&hello(t)).await?;
            io.flush().await?;
            t
        }
    };
    let mut ct = [0; kem::CT_LEN];
    io.read_exact(&mut ct).await?;
    let shared = kem::CipherText::try_from_bytes(ct)
        .and_then(|c| secret.try_decaps(&c))
        .map_err(bad)?
        .into_bytes();
    let t = hash(
        "frith/channel-3",
        &[chain, expected, &ticket.bytes(), &public, &ct],
    );
    let (mut rx, mut tx) = (
        Cipher::new(&shared, &t, "responder"),
        Cipher::new(&shared, &t, "initiator"),
    );
    let mut sealed = vec![0; PROOF + TAG];
    io.read_exact(&mut sealed).await?;
    if check(&rx.open(&sealed)?, &t, RESPONDER)? != *expected {
        return Err(bad("unexpected peer identity"));
    }
    // Fixed size, so an observer cannot tell whether the dialer authenticated.
    let mut proof = match me {
        Some(me) => [vec![1], me.prove(&t, INITIATOR)?].concat(),
        None => vec![0],
    };
    proof.resize(1 + PROOF, 0);
    io.write_all(&tx.seal(&proof)?).await?;
    io.flush().await?;
    let (r, w) = tokio::io::split(io);
    Ok((Receiver { io: r, cipher: rx }, Sender { io: w, cipher: tx }))
}
/// A dialer that has answered the challenge; nothing costly has been done for it yet.
pub struct Opened<S> {
    io: S,
    public: [u8; kem::EK_LEN],
    pub challenge: Challenge,
    pub ticket: Ticket,
}
/// Sends `challenge` and reads the dialer's answer. The caller checks the ticket.
pub async fn open<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    chain: &Hash,
    challenge: Challenge,
) -> Result<Opened<S>> {
    io.write_all(&[&challenge.seed[..], &[challenge.bits]].concat())
        .await?;
    io.flush().await?;
    let mut theirs = Hash::ZERO;
    io.read_exact(&mut theirs.0).await?;
    if theirs != *chain {
        return Err(bad("different network"));
    }
    let mut ticket = [0; Ticket::LEN];
    io.read_exact(&mut ticket).await?;
    let mut public = [0; kem::EK_LEN];
    io.read_exact(&mut public).await?;
    Ok(Opened {
        io,
        public,
        challenge,
        ticket: Ticket::from(&ticket),
    })
}
/// Accepts a connection with no work asked, and reports the dialer's identity if it gave one.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    chain: &Hash,
    me: &Identity,
) -> Result<(
    Receiver<tokio::io::ReadHalf<S>>,
    Sender<tokio::io::WriteHalf<S>>,
    Option<Hash>,
)> {
    open(io, chain, Challenge::FREE)
        .await?
        .accept(chain, me)
        .await
}
impl<S: AsyncRead + AsyncWrite + Unpin> Opened<S> {
    /// Completes the key exchange.
    pub async fn accept(
        self,
        chain: &Hash,
        me: &Identity,
    ) -> Result<(
        Receiver<tokio::io::ReadHalf<S>>,
        Sender<tokio::io::WriteHalf<S>>,
        Option<Hash>,
    )> {
        let Self {
            mut io,
            public,
            challenge,
            ticket,
        } = self;
        if ticket.zeros(chain, &me.id()) < u32::from(challenge.bits) {
            return Err(bad("unpaid ticket"));
        }
        let key = kem::EncapsKey::try_from_bytes(public).map_err(bad)?;
        let (shared, ct) = key.try_encaps().map_err(bad)?;
        let (shared, ct) = (shared.into_bytes(), ct.into_bytes());
        let t = hash(
            "frith/channel-3",
            &[chain, &me.id(), &ticket.bytes(), &public, &ct],
        );
        let (mut tx, mut rx) = (
            Cipher::new(&shared, &t, "responder"),
            Cipher::new(&shared, &t, "initiator"),
        );
        io.write_all(&ct).await?;
        io.write_all(&tx.seal(&me.prove(&t, RESPONDER)?)?).await?;
        io.flush().await?;
        let mut sealed = vec![0; 1 + PROOF + TAG];
        io.read_exact(&mut sealed).await?;
        let proof = rx.open(&sealed)?;
        let peer = match proof[0] {
            0 => None,
            1 => Some(check(&proof[1..], &t, INITIATOR)?),
            _ => return Err(bad("identity flag")),
        };
        let (r, w) = tokio::io::split(io);
        Ok((
            Receiver { io: r, cipher: rx },
            Sender { io: w, cipher: tx },
            peer,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_dialer_refuses_endless_work() {
        let (chain, id) = (Hash::ZERO, Identity::from_seed(&Hash::ZERO).id());
        let (near, far) = tokio::io::duplex(1 << 16);
        let challenge = Challenge {
            seed: [7; 32],
            bits: MAX_WORK + 1,
        };
        tokio::spawn(async move { open(far, &chain, challenge).await.map(|_| ()) });
        let mut learned = None;
        let link = connect_with(near, &chain, &id, None, None, &mut learned).await;
        assert!(link.is_err_and(|e| e.to_string().contains("too much work")));
        assert_eq!(learned, None, "no ticket is prepared for it either");
    }
}
