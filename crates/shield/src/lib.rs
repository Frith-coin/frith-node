//! Private transfers: hidden amounts, owners and spent notes, proved with a
//! transparent hash-based STARK. Not independently audited.
#![forbid(unsafe_code)]
pub mod air;
pub mod hash;
pub mod note;
pub mod proof;
pub mod tree;

pub use air::{BATCH, OUTPUTS};
pub use hash::Digest;
pub use note::{Keys, MAX_VALUE, Note, sender_seal};
pub use proof::{Error, Input, PROOF_LIMIT, Statement, Terms, Witness, prove, verify};
pub use tree::{DEPTH, Path, Tree};
