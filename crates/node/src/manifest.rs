//! Signed peer manifests: a list of reachable peers and the chain work at the time,
//! signed with ML-DSA-87 by a key named in `network.txt` (`manifest_key=ID`). Anyone can
//! mirror the file (a website, a file share, another onion service); the signature, not
//! the mirror, is what a node trusts. A node finds it as `peers.manifest` beside its
//! `network.txt` and dials its peers as it dials `seed=` lines.
use crate::{
    channel::{Identity, verify},
    registry::now,
    transport::PeerAddr,
};
use frith_core::{Hash, hex, unhex};
use std::io::{Error, ErrorKind, Result};

const HEADER: &str = "frith peer manifest";
const CONTEXT: &[u8] = b"frith/peer-manifest";
/// A manifest older than this is ignored, so a stolen key's old lists fade out.
pub const MAX_AGE: u64 = 30 * 24 * 3600;
/// Clock skew allowed for a manifest issued "in the future".
const SKEW: u64 = 600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub network: Hash,
    pub issued: u64,
    /// Chain work in hex, as `min_work=` in `network.txt`.
    pub min_work: String,
    pub peers: Vec<PeerAddr>,
}
fn bad(reason: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, reason.into())
}
impl Manifest {
    fn body(&self) -> String {
        let mut out = format!(
            "{HEADER}\nnetwork={}\nissued={}\nmin_work={}\n",
            hex(&self.network.0),
            self.issued,
            self.min_work
        );
        for p in &self.peers {
            out.push_str(&format!("seed={p}\n"));
        }
        out
    }
    /// The signed file.
    pub fn sign(&self, key: &Identity) -> String {
        let body = self.body();
        let proof = key.sign(body.as_bytes(), CONTEXT);
        format!("{body}signature={}\n", hex(&proof))
    }
    /// Reads a signed file and returns it with its signer's id. Checks the signature and
    /// the format only: see [`Manifest::accept`].
    pub fn open(text: &str) -> Result<(Self, Hash)> {
        let (body, sig) = text
            .rsplit_once("signature=")
            .ok_or_else(|| bad("unsigned"))?;
        let proof = unhex(sig.trim()).ok_or_else(|| bad("signature is not hex"))?;
        let signer =
            verify(&proof, body.as_bytes(), CONTEXT).ok_or_else(|| bad("bad signature"))?;
        let mut lines = body.lines();
        if lines.next() != Some(HEADER) {
            return Err(bad("not a peer manifest"));
        }
        let (mut network, mut issued, mut min_work, mut peers) = (None, None, None, vec![]);
        for line in lines {
            match line.split_once('=') {
                Some(("network", v)) => {
                    network = unhex(v).and_then(|b| Hash::try_from(b.as_slice()).ok())
                }
                Some(("issued", v)) => issued = v.parse().ok(),
                Some(("min_work", v)) if v.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    min_work = Some(v.to_string())
                }
                Some(("seed", v)) => peers.push(v.parse().map_err(|_| bad("bad seed"))?),
                _ => return Err(bad(format!("unexpected line {line}"))),
            }
        }
        let m = Self {
            network: network.ok_or_else(|| bad("no network"))?,
            issued: issued.ok_or_else(|| bad("no issue time"))?,
            min_work: min_work.ok_or_else(|| bad("no min_work"))?,
            peers,
        };
        Ok((m, signer))
    }
    /// Reads a manifest and checks it is for `network`, signed by one of `keys`, and
    /// fresh at `time`.
    pub fn accept(text: &str, network: &Hash, keys: &[Hash], time: u64) -> Result<Self> {
        let (m, signer) = Self::open(text)?;
        if !keys.contains(&signer) {
            return Err(bad("signed by a key network.txt does not name"));
        }
        if m.network != *network {
            return Err(bad("for another network"));
        }
        if m.issued > time + SKEW || time.saturating_sub(m.issued) > MAX_AGE {
            return Err(bad("expired or issued in the future"));
        }
        Ok(m)
    }
    /// A manifest issued now.
    pub fn new(network: Hash, min_work: String, peers: Vec<PeerAddr>) -> Self {
        Self {
            network,
            issued: now(),
            min_work,
            peers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fresh_manifests_signed_by_a_named_key_are_accepted() {
        let key = Identity::from_seed(&Hash([4; 48]));
        let net = Hash([1; 48]);
        let peer: PeerAddr = format!("{}@127.0.0.1:9000", hex(&[9; 48])).parse().unwrap();
        let m = Manifest::new(net, "ff".into(), vec![peer]);
        let text = m.sign(&key);
        let t = m.issued;
        assert_eq!(Manifest::accept(&text, &net, &[key.id()], t).unwrap(), m);
        // Mirrors cannot change a peer, a number or the network.
        for (from, to) in [("127.0.0.1", "127.0.0.2"), ("min_work=ff", "min_work=00")] {
            let changed = text.replacen(from, to, 1);
            assert!(Manifest::accept(&changed, &net, &[key.id()], t).is_err());
        }
        let other = Identity::from_seed(&Hash([5; 48]));
        assert!(Manifest::accept(&text, &net, &[other.id()], t).is_err());
        assert!(Manifest::accept(&text, &Hash([2; 48]), &[key.id()], t).is_err());
        assert!(Manifest::accept(&text, &net, &[key.id()], t + MAX_AGE + 1).is_err());
        assert!(Manifest::accept(&text, &net, &[key.id()], t - SKEW - 1).is_err());
        assert!(Manifest::accept("frith peer manifest\n", &net, &[key.id()], t).is_err());
    }
}
