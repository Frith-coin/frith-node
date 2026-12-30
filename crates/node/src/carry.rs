//! Block files, for carrying the chain by hand where no network reaches. A password
//! unlocks a random 256-bit file key, as wallet files are unlocked (Argon2id,
//! PBKDF2-HMAC-SHA3-384, HKDF-SHA3-384, AES-256-GCM); each block is then sealed with
//! AES-256-GCM under that key, its position serving as nonce and authenticated data, so
//! blocks cannot be swapped, reordered or altered. 256-bit symmetric keys keep about 128
//! bits of security against a quantum computer. The chain is public; the encryption hides
//! that a file holds Frith data. Imported blocks are checked exactly as blocks from
//! peers, so whoever carries a file can withhold blocks but not forge any.
use frith_core::{Hash, chain::MAX_BLOCK, crypto::Aead, vault};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Error, ErrorKind, Read, Result, Write},
    path::Path,
};

const MAGIC: &[u8; 16] = b"frith-blocks-01\n";
const CONTEXT: &str = "frith/blocks";
const MAX_HEAD: usize = 4096;

#[derive(Serialize, Deserialize)]
struct Head {
    chain: Hash,
    key: [u8; 32],
}
fn nonce(n: u64) -> [u8; 12] {
    let mut out = [0; 12];
    out[..8].copy_from_slice(&n.to_le_bytes());
    out
}
fn aad(chain: &Hash, n: u64) -> Vec<u8> {
    [chain.as_slice(), &n.to_le_bytes()].concat()
}
fn invalid(what: &str) -> Error {
    Error::new(ErrorKind::InvalidData, what)
}

pub struct Writer {
    file: BufWriter<File>,
    aead: Aead,
    chain: Hash,
    next: u64,
}
impl Writer {
    pub fn create(path: &Path, chain: &Hash, password: &[u8]) -> Result<Self> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).expect("operating system randomness");
        let head = Head { chain: *chain, key };
        let head = vault::lock(&head, password, CONTEXT).ok_or_else(|| invalid("password"))?;
        let mut file = BufWriter::new(File::create_new(path)?);
        file.write_all(MAGIC)?;
        file.write_all(&(head.len() as u32).to_le_bytes())?;
        file.write_all(&head)?;
        Ok(Self {
            file,
            aead: Aead::new(&key),
            chain: *chain,
            next: 0,
        })
    }
    pub fn push(&mut self, block: &[u8]) -> Result<()> {
        let n = self.next;
        let sealed = self.aead.seal(&nonce(n), &aad(&self.chain, n), block);
        self.file.write_all(&(sealed.len() as u32).to_le_bytes())?;
        self.file.write_all(&sealed)?;
        self.next += 1;
        Ok(())
    }
    pub fn finish(mut self) -> Result<()> {
        self.file.flush()?;
        self.file.get_ref().sync_all()
    }
}

pub struct Reader {
    file: BufReader<File>,
    aead: Aead,
    chain: Hash,
    next: u64,
}
impl Reader {
    pub fn open(path: &Path, chain: &Hash, password: &[u8]) -> Result<Self> {
        let mut file = BufReader::new(File::open(path)?);
        let mut magic = [0; 16];
        file.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(invalid("not a Frith block file"));
        }
        let head = read_record(&mut file, MAX_HEAD)?.ok_or_else(|| invalid("file is cut short"))?;
        let head: Head = vault::unlock(&head, password, CONTEXT)
            .ok_or_else(|| invalid("wrong password, or the file was altered"))?;
        if head.chain != *chain {
            return Err(invalid("the file is for another network"));
        }
        Ok(Self {
            file,
            aead: Aead::new(&head.key),
            chain: *chain,
            next: 0,
        })
    }
    /// The next block's bytes, or none at the end of the file.
    pub fn next_block(&mut self) -> Result<Option<Vec<u8>>> {
        let limit = MAX_BLOCK + frith_core::crypto::TAG_LEN;
        let Some(sealed) = read_record(&mut self.file, limit)? else {
            return Ok(None);
        };
        let n = self.next;
        let block = self.aead.open(&nonce(n), &aad(&self.chain, n), &sealed);
        self.next += 1;
        block
            .map(Some)
            .ok_or_else(|| invalid("the file was altered or damaged"))
    }
}
fn read_record(file: &mut impl Read, limit: usize) -> Result<Option<Vec<u8>>> {
    let mut len = vec![];
    file.by_ref().take(4).read_to_end(&mut len)?;
    if len.is_empty() {
        return Ok(None);
    }
    let short = || invalid("file is cut short");
    let len = u32::from_le_bytes(len.try_into().map_err(|_| short())?) as usize;
    if len > limit {
        return Err(invalid("record too large"));
    }
    let mut bytes = vec![0; len];
    file.read_exact(&mut bytes).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => short(),
        _ => e,
    })?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_round_trip_and_tampering_is_refused() {
        let dir = std::env::temp_dir().join(format!("frith-carry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocks.bin");
        let _ = std::fs::remove_file(&path);
        let chain = Hash([7; 48]);
        let mut w = Writer::create(&path, &chain, b"carry test only").unwrap();
        for b in [b"first".as_slice(), b"second"] {
            w.push(b).unwrap();
        }
        w.finish().unwrap();
        let mut r = Reader::open(&path, &chain, b"carry test only").unwrap();
        assert_eq!(r.next_block().unwrap().unwrap(), b"first");
        assert_eq!(r.next_block().unwrap().unwrap(), b"second");
        assert!(r.next_block().unwrap().is_none());
        assert!(Reader::open(&path, &chain, b"wrong password").is_err());
        assert!(Reader::open(&path, &Hash([8; 48]), b"carry test only").is_err());
        let bytes = std::fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("first") && !text.contains("second"));
        // Cut inside the second block's length or its contents, it is not taken for whole.
        let second = 4 + b"second".len() + frith_core::crypto::TAG_LEN;
        for left in [1, 3, 4, second - 1] {
            std::fs::write(&path, &bytes[..bytes.len() - second + left]).unwrap();
            let mut r = Reader::open(&path, &chain, b"carry test only").unwrap();
            assert_eq!(r.next_block().unwrap().unwrap(), b"first");
            assert!(r.next_block().is_err(), "{left} bytes of the second record");
        }
        let mut altered = bytes.clone();
        *altered.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &altered).unwrap();
        let mut r = Reader::open(&path, &chain, b"carry test only").unwrap();
        assert!(r.next_block().is_ok());
        assert!(r.next_block().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
