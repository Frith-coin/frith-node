//! The node's peer messages, mirrored with the same encoding, so tests can send any of them.
#![allow(dead_code)]
use frith_core::{Hash, tx::Header};
use frith_node::transport::PeerAddr;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub enum Message {
    Hello {
        work: Vec<u8>,
        listen: Option<PeerAddr>,
    },
    GetBlocks(Vec<Hash>),
    Headers(Vec<Header>),
    Tip(Hash),
    GetBlock(Hash),
    Block(Vec<u8>),
    NoBlock(Hash),
    HaveTx(Hash),
    GetTx(Hash),
    Tx(Vec<u8>),
    Stem(Vec<u8>),
    GetPeers,
    Peers(Vec<PeerAddr>),
    Ping,
    Pong,
    GetAdverts,
    Adverts(Vec<Vec<u8>>),
    Advert(Vec<u8>),
    GetBatch(Vec<Hash>),
    Compact(Vec<u8>),
    GetBlockTxs(Hash, Vec<u16>),
    BlockTxs(Hash, Vec<Vec<u8>>),
    Noise,
}
