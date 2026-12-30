//! Mesh (formerly Rosetta) API for exchanges.
//!
//! Like everything else in Frith it travels only over Tor and post-quantum encryption.
//! The API is an onion service, each connection runs inside Frith's channel (ML-KEM-1024,
//! ML-DSA-87 identities, AES-256-GCM), and only client identities listed in
//! `mesh-clients.txt` are answered. On the exchange's machine, `mesh-client` hands the API
//! to standard Mesh tools as HTTP on that machine's 127.0.0.1, since those tools speak
//! nothing else; that last step never reaches a network.
//!
//! The server reaches its node through the control key in its folder, which limits it:
//! `control-read.seed` serves the Data API, `control-wallet.seed` also builds and sends
//! payments. Frith hides every transaction from everyone but its parties, so blocks show
//! operations only for this node's own wallet, plus public fees.
//!
//! Deviations from the Mesh specification, which assumes keys on a standard curve. A payment
//! is a proof made with the wallet's spend key, not a curve signature. When the node holds
//! that key, `/construction/payloads` returns no signing payloads and
//! `/construction/combine` passes the transaction through. When the node holds a
//! watch-only wallet (`frith-sdk watch`), `/construction/payloads` returns one payload
//! whose bytes are the planned payment: write them to a file, sign it with
//! `frith-sdk sign` on the machine that holds the key, and pass the signed file's bytes,
//! hex-encoded, as the `hex_bytes` of the one signature to `/construction/combine`.
//! `/construction/derive` is not supported, since an address is not derived from one
//! public key; balances are served at the tip only.
use crate::{
    channel::{self, Identity, Pair},
    cli::{ask, bridges, load_params, stored_seed, unhex},
    transport::{Listener, PeerAddr, RETRY_ACCEPT, Stream, Transport},
};
use frith_core::{
    Hash, decode, hex,
    tx::Tx,
    wallet::{Address, Short},
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::{Error, Result},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

pub const ROSETTA_VERSION: &str = "1.4.13";
const MAX_HEADER: usize = 16 << 10;
/// Room for a payment to fifteen recipients, about 1.3 MB in the form it is sent in.
const MAX_BODY: usize = 4 << 20;
/// Connections served at a time. On the onion service only listed clients use them up.
const MAX_CONNECTIONS: usize = 16;
/// Connections that have not proved an identity yet; the oldest makes room for a new one.
/// shortcut: strangers opening more than about ten a second still crowd clients out, ask
/// for handshake work as peers do if the onion address ever leaks.
const MAX_OPENING: usize = 64;
const OPERATION_TYPES: [&str; 3] = ["OUTPUT", "INPUT", "REWARD"];
/// Client identities allowed to reach the onion API, one per line; read for every
/// connection, so a client is added or removed without a restart.
pub const CLIENTS: &str = "mesh-clients.txt";
/// Tor state of the API's own onion service or client, apart from the node's.
const TOR_DIR: &str = "mesh-tor";
const IDLE: Duration = Duration::from_secs(300);

/// Mesh errors: code, message, retriable.
const ERRORS: [(u32, &str, bool); 7] = [
    (1, "unknown network", false),
    (2, "the node did not answer", true),
    (3, "not found", false),
    (4, "not supported by Frith", false),
    (5, "invalid request", false),
    (6, "only this node's own wallet can be shown", false),
    (7, "the node refused the payment", false),
];
#[derive(Debug)]
struct Failure(u32, String);
type Answer = std::result::Result<Value, Failure>;
fn failure(code: u32, detail: impl std::fmt::Display) -> Failure {
    Failure(code, detail.to_string())
}
fn error_json(code: u32, detail: Option<&str>) -> Value {
    let (code, message, retriable) = ERRORS
        .iter()
        .find(|e| e.0 == code)
        .copied()
        .unwrap_or(ERRORS[4]);
    let mut v = json!({ "code": code, "message": message, "retriable": retriable });
    if let Some(d) = detail {
        v["details"] = json!({ "reason": d });
    }
    v
}
fn currency() -> Value {
    json!({ "symbol": "FRI", "decimals": 8 })
}
fn amount(value: i128) -> Value {
    json!({ "value": value.to_string(), "currency": currency() })
}
/// Base units as the decimal coins that `ctl pay` reads.
fn coins(v: u64) -> String {
    format!("{}.{:08}", v / 100_000_000, v % 100_000_000)
}

struct Mesh {
    dir: PathBuf,
    chain: Hash,
}
impl Mesh {
    async fn node(&self, words: &[&str]) -> Answer {
        let mut sent = vec!["json".to_string()];
        sent.extend(words.iter().map(|w| w.to_string()));
        let reply = ask(&self.dir, &sent).await.map_err(|e| failure(2, e))?;
        let v: Value = serde_json::from_str(&reply).map_err(|e| failure(2, e))?;
        match v.get("error").and_then(Value::as_str) {
            Some(e) if e.contains("no such block") => Err(failure(3, e)),
            Some(e) if e.contains("may not run") => Err(failure(7, e)),
            Some(e) => Err(failure(7, e)),
            None => Ok(v),
        }
    }
    async fn status(&self) -> Answer {
        self.node(&["status"]).await
    }
    async fn check_network(&self, req: &Value) -> Answer {
        let status = self.status().await?;
        let net = &req["network_identifier"];
        if net["blockchain"] != "frith" || net["network"] != status["network"] {
            return Err(failure(
                1,
                "expected blockchain frith and this node's network",
            ));
        }
        Ok(status)
    }
    async fn own_address(&self) -> std::result::Result<Address, Failure> {
        let a = self.node(&["account"]).await?;
        a["address"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| failure(2, "the node sent no address"))
    }
    /// Any form of this wallet's address: full or short, exchange or not, with or without a
    /// reference.
    async fn check_account(&self, req: &Value) -> std::result::Result<Address, Failure> {
        let own = self.own_address().await?;
        let text = req["account_identifier"]["address"]
            .as_str()
            .unwrap_or_default();
        let given = match text.parse::<Address>() {
            Ok(a) => a.short().id,
            Err(_) => {
                text.parse::<Short>()
                    .map_err(|_| failure(5, "account_identifier.address is not a Frith address"))?
                    .id
            }
        };
        (given == own.short().id)
            .then_some(own)
            .ok_or_else(|| failure(6, "the address belongs to another wallet"))
    }

    async fn handle(&self, path: &str, req: Value) -> Answer {
        match path {
            "/network/list" => {
                let s = self.status().await?;
                Ok(json!({ "network_identifiers": [
                    { "blockchain": "frith", "network": s["network"] }
                ] }))
            }
            "/network/options" => {
                self.check_network(&req).await?;
                let errors: Vec<Value> = ERRORS.iter().map(|e| error_json(e.0, None)).collect();
                Ok(json!({
                    "version": {
                        "rosetta_version": ROSETTA_VERSION,
                        "node_version": env!("CARGO_PKG_VERSION"),
                    },
                    "allow": {
                        "operation_statuses": [{ "status": "SUCCESS", "successful": true }],
                        "operation_types": OPERATION_TYPES,
                        "errors": errors,
                        "historical_balance_lookup": false,
                        "mempool_coins": false,
                    },
                }))
            }
            "/network/status" => {
                let s = self.check_network(&req).await?;
                let height = s["height"].as_u64().unwrap_or(0);
                Ok(json!({
                    "current_block_identifier": { "index": height, "hash": s["tip"] },
                    "current_block_timestamp": s["tip_time"].as_u64().unwrap_or(0) * 1000,
                    "genesis_block_identifier": { "index": 0, "hash": s["genesis"] },
                    "oldest_block_identifier": { "index": 0, "hash": s["genesis"] },
                    "sync_status": { "current_index": height, "synced": s["synced"] },
                    // Peers are onion services; their addresses stay private.
                    "peers": [],
                }))
            }
            "/block" => {
                let s = self.check_network(&req).await?;
                let at = &req["block_identifier"];
                let which = match (at["index"].as_u64(), at["hash"].as_str()) {
                    (_, Some(hash)) => hash.to_string(),
                    (Some(index), None) => index.to_string(),
                    (None, None) => s["height"].to_string(),
                };
                let b = self.node(&["block", &which]).await?;
                if let Some(index) = at["index"].as_u64()
                    && b["height"].as_u64() != Some(index)
                {
                    return Err(failure(3, "the hash and index name different blocks"));
                }
                let own = self.own_address().await?.to_string();
                Ok(json!({ "block": block(&b, &own) }))
            }
            "/block/transaction" => {
                self.check_network(&req).await?;
                let hash = req["block_identifier"]["hash"]
                    .as_str()
                    .ok_or_else(|| failure(5, "block_identifier.hash is required"))?;
                let b = self.node(&["block", hash]).await?;
                let own = self.own_address().await?.to_string();
                let wanted = &req["transaction_identifier"]["hash"];
                let found = block(&b, &own)["transactions"].as_array().and_then(|t| {
                    t.iter()
                        .find(|t| t["transaction_identifier"]["hash"] == *wanted)
                        .cloned()
                });
                let tx = found.ok_or_else(|| failure(3, "no such transaction in that block"))?;
                Ok(json!({ "transaction": tx }))
            }
            "/mempool" => {
                self.check_network(&req).await?;
                let ids = self.node(&["mempool"]).await?;
                let ids: Vec<Value> = ids
                    .as_array()
                    .map(|a| a.iter().map(|id| json!({ "hash": id })).collect())
                    .unwrap_or_default();
                Ok(json!({ "transaction_identifiers": ids }))
            }
            "/mempool/transaction" => {
                self.check_network(&req).await?;
                let ids = self.node(&["mempool"]).await?;
                let wanted = &req["transaction_identifier"]["hash"];
                let known = ids.as_array().is_some_and(|a| a.contains(wanted));
                match known {
                    true => Ok(json!({ "transaction": {
                        "transaction_identifier": { "hash": wanted },
                        "operations": [],
                    } })),
                    false => Err(failure(3, "not waiting in this node's pool")),
                }
            }
            "/account/balance" | "/account/coins" => {
                self.check_network(&req).await?;
                self.check_account(&req).await?;
                let a = self.node(&["account"]).await?;
                let at = &req["block_identifier"];
                let tip_ok = (at["index"].is_null() || at["index"] == a["height"])
                    && (at["hash"].is_null() || at["hash"] == a["tip"]);
                if !tip_ok {
                    return Err(failure(4, "balances are served at the tip only"));
                }
                let tip = json!({ "index": a["height"], "hash": a["tip"] });
                if path == "/account/balance" {
                    let balance = a["balance"].as_u64().unwrap_or(0);
                    return Ok(json!({
                        "block_identifier": tip,
                        "balances": [amount(balance.into())],
                    }));
                }
                let coins: Vec<Value> = a["coins"]
                    .as_array()
                    .map(|c| {
                        c.iter()
                            .map(|c| {
                                json!({
                                    "coin_identifier": { "identifier": c["coin"] },
                                    "amount": amount(c["amount"].as_u64().unwrap_or(0).into()),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(json!({ "block_identifier": tip, "coins": coins }))
            }
            "/construction/derive" => Err(failure(
                4,
                "a Frith address holds an ML-KEM key and an owner code, not one public key; \
                 read it from ctl DIR address",
            )),
            "/construction/preprocess" => {
                self.check_network(&req).await?;
                let to = recipients(&req["operations"])?;
                Ok(json!({ "options": { "recipients": to }, "required_public_keys": [] }))
            }
            "/construction/metadata" => {
                let s = self.check_network(&req).await?;
                let fee = s["suggested_fee"].as_u64().unwrap_or(0);
                Ok(json!({
                    "metadata": { "recipients": req["options"]["recipients"] },
                    "suggested_fee": [amount(fee.into())],
                }))
            }
            "/construction/payloads" => {
                let status = self.check_network(&req).await?;
                let to = recipients(&req["operations"])?;
                let mut words = vec!["pay-many".to_string()];
                for r in &to {
                    words.push(r["address"].as_str().unwrap_or_default().to_string());
                    words.push(coins(r["amount"].as_u64().unwrap_or(0)));
                }
                if status["can_sign"] == false {
                    words.insert(0, "request".to_string());
                    let words: Vec<&str> = words.iter().map(String::as_str).collect();
                    let plan = self.node(&words).await?;
                    let own = self.own_address().await?.to_string();
                    let unsigned = json!({
                        "request": plan["request"], "fee": plan["fee"],
                        "operations": req["operations"],
                    });
                    return Ok(json!({
                        "unsigned_transaction": unsigned.to_string(),
                        "payloads": [{
                            "account_identifier": { "address": own },
                            "hex_bytes": plan["request"],
                        }],
                    }));
                }
                let words: Vec<&str> = words.iter().map(String::as_str).collect();
                let preview = self.node(&words).await?;
                let unsigned = json!({
                    "code": preview["code"], "id": preview["id"], "fee": preview["fee"],
                    "tells_exchange_sender": preview["tells_exchange_sender"],
                    "operations": req["operations"],
                });
                Ok(json!({ "unsigned_transaction": unsigned.to_string(), "payloads": [] }))
            }
            "/construction/combine" => {
                self.check_network(&req).await?;
                let unsigned = held(&req["unsigned_transaction"])?;
                if unsigned["request"].is_null() {
                    return Ok(json!({ "signed_transaction": unsigned.to_string() }));
                }
                let signed = req["signatures"][0]["hex_bytes"]
                    .as_str()
                    .unwrap_or_default();
                let tx = signed_tx(signed)?;
                let request = unsigned["request"].as_str().unwrap_or_default();
                self.node(&["signed", request, signed]).await?;
                let t = json!({
                    "tx": signed, "id": hex(&tx.id(&self.chain)),
                    "fee": unsigned["fee"], "operations": unsigned["operations"],
                });
                Ok(json!({ "signed_transaction": t.to_string() }))
            }
            "/construction/parse" => {
                self.check_network(&req).await?;
                let t = held(&req["transaction"])?;
                Ok(json!({
                    "operations": t["operations"],
                    "account_identifier_signers": [],
                    "metadata": { "fee": t["fee"], "tells_exchange_sender": t["tells_exchange_sender"] },
                }))
            }
            "/construction/hash" => {
                self.check_network(&req).await?;
                let t = held(&req["signed_transaction"])?;
                Ok(json!({ "transaction_identifier": { "hash": t["id"] } }))
            }
            "/construction/submit" => {
                self.check_network(&req).await?;
                let t = held(&req["signed_transaction"])?;
                if let Some(signed) = t["tx"].as_str() {
                    let sent = self.node(&["submit", signed]).await?;
                    let id = &sent["sent"][0];
                    if *id != t["id"] {
                        return Err(failure(7, "the node sent a different transaction"));
                    }
                    return Ok(json!({ "transaction_identifier": { "hash": id } }));
                }
                let code = t["code"].as_str().unwrap_or_default();
                let sent = self.node(&["confirm", code]).await?;
                let id = &sent["sent"][0];
                if *id != t["id"] {
                    return Err(failure(7, "the node sent a different transaction"));
                }
                Ok(json!({ "transaction_identifier": { "hash": id } }))
            }
            _ => Err(failure(4, format!("no endpoint {path}"))),
        }
    }
}

/// A payment as `/construction/payloads` or `/construction/combine` made it: held in the
/// node under a code, planned for a signer elsewhere, or signed there.
fn held(v: &Value) -> Answer {
    let t: Value = v
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .ok_or_else(|| failure(5, "not a transaction made by /construction/payloads"))?;
    let id = t["id"].is_string();
    match (
        t["code"].is_string() && id,
        t["request"].is_string(),
        t["tx"].is_string() && id,
    ) {
        (false, false, false) => Err(failure(
            5,
            "not a transaction made by /construction/payloads",
        )),
        _ => Ok(t),
    }
}
/// The transaction `frith-sdk sign` wrote.
fn signed_tx(hex: &str) -> std::result::Result<Tx, Failure> {
    let bytes = frith_core::unhex(hex);
    bytes.and_then(|b| decode(&b)).ok_or_else(|| {
        failure(
            5,
            "the signature must be the hex bytes of the file frith-sdk sign wrote",
        )
    })
}
/// Positive operations name the recipients; negative ones are this wallet's and are
/// covered by the notes the node picks.
fn recipients(ops: &Value) -> std::result::Result<Vec<Value>, Failure> {
    let ops = ops
        .as_array()
        .ok_or_else(|| failure(5, "operations must be a list"))?;
    let mut to = vec![];
    for op in ops {
        let value: i128 = op["amount"]["value"]
            .as_str()
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| failure(5, "every operation needs an amount"))?;
        if op["amount"]["currency"] != currency() {
            return Err(failure(5, "the currency is FRI with 8 decimals"));
        }
        if value <= 0 {
            continue;
        }
        let address = op["account"]["address"]
            .as_str()
            .filter(|a| a.parse::<Address>().is_ok() || a.parse::<Short>().is_ok())
            .ok_or_else(|| failure(5, "a recipient is not a Frith address"))?;
        let value = u64::try_from(value).map_err(|_| failure(5, "amount too large"))?;
        to.push(json!({ "address": address, "amount": value }));
    }
    if to.is_empty() || to.len() >= frith_shield::BATCH {
        return Err(failure(5, "between 1 and 15 recipients"));
    }
    Ok(to)
}
/// One Mesh operation for a change to this wallet's notes.
fn operation(index: usize, m: &Value, own: &str) -> Value {
    let value = m["amount"].as_u64().unwrap_or(0) as i128;
    let credit = m["credit"] == true;
    let kind = match (credit, m["kind"].as_str()) {
        (false, _) => "INPUT",
        (true, Some("reward")) => "REWARD",
        (true, _) => "OUTPUT",
    };
    json!({
        "operation_identifier": { "index": index },
        "type": kind,
        "status": "SUCCESS",
        "account": { "address": own },
        "amount": amount(if credit { value } else { -value }),
        "coin_change": {
            "coin_identifier": { "identifier": m["coin"] },
            "coin_action": if credit { "coin_created" } else { "coin_spent" },
        },
        "metadata": {
            "reference": m["reference"], "sender": m["sender"], "kind": m["kind"],
            "from_exchange_wallet": m["from_exchange_wallet"],
        },
    })
}
/// A node block answer in Mesh form. Notes that settle without a transaction of this
/// block (rewards and allocations) appear under `settled-HEIGHT`.
fn block(b: &Value, own: &str) -> Value {
    let height = b["height"].as_u64().unwrap_or(0);
    let wallet = b["wallet"].as_array().cloned().unwrap_or_default();
    let mut txs: Vec<Value> = b["transactions"]
        .as_array()
        .map(|t| {
            t.iter()
                .map(|tx| {
                    let ops: Vec<Value> = wallet
                        .iter()
                        .filter(|m| m["in_tx"] == tx["id"])
                        .enumerate()
                        .map(|(i, m)| operation(i, m, own))
                        .collect();
                    json!({
                        "transaction_identifier": { "hash": tx["id"] },
                        "operations": ops,
                        "metadata": {
                            "fee": tx["fee"], "outputs": tx["outputs"],
                        },
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let settled: Vec<Value> = wallet
        .iter()
        .filter(|m| m["in_tx"].is_null())
        .enumerate()
        .map(|(i, m)| operation(i, m, own))
        .collect();
    if !settled.is_empty() {
        txs.push(json!({
            "transaction_identifier": { "hash": format!("settled-{height}") },
            "operations": settled,
        }));
    }
    let id = json!({ "index": height, "hash": b["id"] });
    // The genesis block is its own parent.
    let parent = match height {
        0 => id.clone(),
        _ => json!({ "index": height - 1, "hash": b["previous"] }),
    };
    json!({
        "block_identifier": id,
        "parent_block_identifier": parent,
        "timestamp": b["time"].as_u64().unwrap_or(0) * 1000,
        "transactions": txs,
        "metadata": { "lane": b["lane"], "size": b["size"] },
    })
}

/// Reads one request: `POST PATH`, headers, then a JSON body of `Content-Length` bytes.
async fn request(stream: &mut TcpStream) -> Result<(String, Value)> {
    let bad = |m: &str| Error::new(std::io::ErrorKind::InvalidData, m.to_string());
    let mut buf = Vec::with_capacity(1024);
    let end = loop {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(bad("closed"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEADER {
            return Err(bad("header too long"));
        }
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| bad("header is not text"))?;
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or_default().split_whitespace();
    let (method, path) = (first.next(), first.next().unwrap_or_default().to_string());
    if method != Some("POST") {
        return Err(bad("only POST"));
    }
    // Browsers name the page that sent a request. No web page may use this API, whether it
    // posts here blindly or reaches it under its own name.
    let headers = || lines.clone().filter_map(|l| l.split_once(':'));
    if headers().any(|(k, _)| k.trim().eq_ignore_ascii_case("origin")) {
        return Err(bad("not for web pages"));
    }
    let length = headers()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .ok_or_else(|| bad("Content-Length required"))?;
    if length > MAX_BODY {
        return Err(bad("body too large"));
    }
    let mut body = buf[end..].to_vec();
    if body.len() > length {
        return Err(bad("more than Content-Length"));
    }
    let start = body.len();
    body.resize(length, 0);
    stream.read_exact(&mut body[start..]).await?;
    let value = serde_json::from_slice(&body).map_err(|_| bad("body is not JSON"))?;
    Ok((path, value))
}
async fn respond(stream: &mut TcpStream, status: &str, body: &Value) -> Result<()> {
    let body = body.to_string();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}
fn allowed(dir: &Path) -> Vec<Hash> {
    let text = std::fs::read_to_string(dir.join(CLIENTS)).unwrap_or_default();
    text.lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .filter_map(|l| unhex(l).ok())
        .collect()
}
async fn tor(dir: &Path, local: bool) -> Result<Transport> {
    if local && cfg!(feature = "local-test") {
        return Ok(Transport::Loopback);
    }
    println!("Connecting to Tor...");
    Transport::tor(&dir.join(TOR_DIR), &bridges(dir)?).await
}
/// One request as it travels inside the channel, and its answer.
async fn remote_answer(mesh: &Mesh, message: &[u8]) -> Value {
    let answer = match serde_json::from_slice::<Value>(message) {
        Ok(req) => match req["path"].as_str() {
            Some(path) => mesh.handle(path, req["body"].clone()).await,
            None => Err(failure(5, "no path")),
        },
        Err(e) => Err(failure(5, e)),
    };
    match answer {
        Ok(v) => json!({ "status": 200, "body": v }),
        Err(Failure(code, detail)) => {
            json!({ "status": 500, "body": error_json(code, Some(&detail)) })
        }
    }
}
/// Serves the API as an onion service. The identity in `mesh.seed` is what clients
/// check; its address is written to `mesh.txt`.
pub async fn serve(dir: &Path, local: bool) -> Result<()> {
    let params = load_params(dir, local)?;
    // Without Tor only in front of a local test node, never a node of a real network.
    if local {
        let status = ask(dir, &["json".into(), "status".into()]).await?;
        let status: Value = serde_json::from_str(&status).map_err(Error::other)?;
        if status["network"] != params.name {
            return Err(Error::other(
                "--local serves only local test networks; a real node is served over Tor",
            ));
        }
    }
    let chain = params.chain_id();
    let me = Arc::new(Identity::from_seed(&stored_seed(&dir.join("mesh.seed"))?));
    let transport = tor(dir, local).await?;
    let listener = transport.listen("frith-mesh").await?;
    let at = PeerAddr {
        host: listener.host.clone(),
        port: listener.port,
        id: me.id(),
    };
    std::fs::write(dir.join("mesh.txt"), at.to_string())?;
    println!("Mesh onion {at}");
    println!("Allowed clients: {}", dir.join(CLIENTS).display());
    let mesh = Arc::new(Mesh {
        dir: dir.into(),
        chain,
    });
    serve_on(listener, mesh, me).await;
    Ok(())
}
async fn serve_on(mut listener: Listener, mesh: Arc<Mesh>, me: Arc<Identity>) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut opening = VecDeque::new();
    while let Some(stream) = listener.next().await {
        opening.retain(|t: &tokio::task::AbortHandle| !t.is_finished());
        if opening.len() >= MAX_OPENING
            && let Some(oldest) = opening.pop_front()
        {
            oldest.abort();
        }
        let (mesh, me, slots) = (mesh.clone(), me.clone(), slots.clone());
        let opened = tokio::spawn(async move {
            let accept = channel::accept(stream, &mesh.chain, &me);
            if let Ok(Ok((rx, tx, Some(peer)))) =
                tokio::time::timeout(Duration::from_secs(60), accept).await
                && allowed(&mesh.dir).contains(&peer)
            {
                tokio::spawn(answer((rx, tx), mesh, slots));
            }
        });
        opening.push_back(opened.abort_handle());
    }
}
/// Answers a listed client until it leaves or falls silent.
async fn answer((mut rx, mut tx): Pair<Stream>, mesh: Arc<Mesh>, slots: Arc<Semaphore>) {
    let _slot = slots.acquire().await;
    while let Ok(Ok(message)) = tokio::time::timeout(IDLE, rx.receive()).await {
        let reply = remote_answer(&mesh, &message).await;
        if tx.send(reply.to_string().as_bytes()).await.is_err() {
            break;
        }
    }
}

/// One channel to the onion API, reopened when it fails.
struct Link {
    transport: Transport,
    server: PeerAddr,
    chain: Hash,
    me: Identity,
    open: tokio::sync::Mutex<Option<Pair<Stream>>>,
}
impl Link {
    async fn connect(&self) -> Result<Pair<Stream>> {
        let stream = self
            .transport
            .reach(&self.server.host, self.server.port)
            .await?;
        channel::connect(stream, &self.chain, &self.server.id, Some(&self.me)).await
    }
    /// A request is sent again only when sending failed, never after the server may have
    /// acted on it, so a payment is never confirmed twice.
    async fn ask(&self, path: &str, body: Value) -> Result<Value> {
        let message = json!({ "path": path, "body": body }).to_string();
        let mut open = self.open.lock().await;
        for attempt in 0..2 {
            // Taken out while in use: if this request is given up on, its late answer goes
            // with the channel instead of to the next request.
            let (mut rx, mut tx) = match open.take() {
                Some(pair) => pair,
                None => self.connect().await?,
            };
            match tx.send(message.as_bytes()).await {
                Err(e) if attempt == 1 => return Err(e),
                Err(_) => continue,
                Ok(()) => {}
            }
            let reply = rx.receive().await?;
            *open = Some((rx, tx));
            return serde_json::from_slice(&reply).map_err(Error::other);
        }
        Err(Error::other("unreachable"))
    }
}
/// Serves an onion Mesh API to local tools on 127.0.0.1.
pub async fn client(dir: &Path, server: &str, port: u16, local: bool) -> Result<()> {
    let chain = load_params(dir, local)?.chain_id();
    let server: PeerAddr = server.parse()?;
    let me = Identity::from_seed(&stored_seed(&dir.join("mesh-client.seed"))?);
    println!("Mesh client {}", hex(&me.id()));
    let link = Arc::new(Link {
        transport: tor(dir, local).await?,
        server,
        chain,
        me,
        open: tokio::sync::Mutex::new(None),
    });
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    println!("Mesh API on http://{}", listener.local_addr()?);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            tokio::time::sleep(RETRY_ACCEPT).await;
            continue;
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(slot) = slots.clone().acquire_owned().await else {
            continue;
        };
        let link = link.clone();
        tokio::spawn(async move {
            let work = async {
                let (path, body) = match request(&mut stream).await {
                    Ok(r) => r,
                    Err(e) => {
                        let v = error_json(5, Some(&e.to_string()));
                        return respond(&mut stream, "500 Internal Server Error", &v).await;
                    }
                };
                match link.ask(&path, body).await {
                    Ok(r) if r["status"] == 200 => respond(&mut stream, "200 OK", &r["body"]).await,
                    Ok(r) => respond(&mut stream, "500 Internal Server Error", &r["body"]).await,
                    Err(e) => {
                        let v = error_json(2, Some(&format!("onion API: {e}")));
                        respond(&mut stream, "500 Internal Server Error", &v).await
                    }
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(180), work).await;
            drop(slot);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address() -> String {
        frith_core::wallet::Secrets::generate()
            .address()
            .unwrap()
            .to_string()
    }
    fn op(address: &str, value: &str) -> Value {
        json!({ "account": { "address": address },
                "amount": { "value": value, "currency": currency() } })
    }
    #[tokio::test]
    async fn requests_from_web_pages_are_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let ask = async |extra: &str| {
            let mut s = TcpStream::connect(at).await.unwrap();
            let text =
                format!("POST /network/list HTTP/1.1\r\n{extra}Content-Length: 2\r\n\r\n{{}}");
            s.write_all(text.as_bytes()).await.unwrap();
            request(&mut listener.accept().await.unwrap().0).await
        };
        assert_eq!(ask("").await.unwrap().0, "/network/list");
        // A signed payment to fifteen recipients fits.
        let body = json!({ "hex_bytes": "0".repeat(1_300_000) }).to_string();
        let mut s = TcpStream::connect(at).await.unwrap();
        let sent = tokio::spawn(async move {
            let head = format!("POST /x HTTP/1.1\r\nContent-Length: {}\r\n\r\n", body.len());
            s.write_all((head + &body).as_bytes()).await
        });
        let read = request(&mut listener.accept().await.unwrap().0).await;
        assert!(read.is_ok() && sent.await.unwrap().is_ok());
        let refused = ask("origin: http://evil.example\r\n").await;
        assert!(refused.unwrap_err().to_string().contains("web pages"));
    }
    fn identity(n: u8) -> Identity {
        Identity::from_seed(&Hash([n; 48]))
    }
    async fn link(listener: &Listener, server: &Identity, me: Identity) -> Link {
        Link {
            transport: Transport::Loopback,
            server: PeerAddr {
                host: listener.host.clone(),
                port: listener.port,
                id: server.id(),
            },
            chain: Hash::ZERO,
            me,
            open: Default::default(),
        }
    }
    #[tokio::test]
    async fn strangers_cannot_keep_a_listed_client_out() {
        let dir = std::env::temp_dir().join(format!("frith-mesh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(CLIENTS), hex(&identity(2).id())).unwrap();
        let listener = Transport::Loopback.listen("mesh").await.unwrap();
        let client = link(&listener, &identity(1), identity(2)).await;
        let at = ("127.0.0.1", listener.port);
        let mesh = Mesh {
            dir: dir.clone(),
            chain: Hash::ZERO,
        };
        tokio::spawn(serve_on(listener, Arc::new(mesh), Arc::new(identity(1))));
        let mut idle = vec![];
        for _ in 0..MAX_OPENING + 10 {
            idle.push(TcpStream::connect(at).await.unwrap());
        }
        let asked = client.ask("/construction/derive", json!({}));
        let reply = tokio::time::timeout(Duration::from_secs(20), asked).await;
        assert_eq!(reply.expect("served").unwrap()["body"]["code"], 4);
        let _ = std::fs::remove_dir_all(dir);
    }
    #[tokio::test]
    async fn a_late_answer_never_reaches_the_next_request() {
        let mut listener = Transport::Loopback.listen("mesh").await.unwrap();
        let client = link(&listener, &identity(1), identity(2)).await;
        tokio::spawn(async move {
            while let Some(stream) = listener.next().await {
                tokio::spawn(async move {
                    let opened = channel::accept(stream, &Hash::ZERO, &identity(1)).await;
                    let (mut rx, mut tx, _) = opened.unwrap();
                    while let Ok(m) = rx.receive().await {
                        let req: Value = serde_json::from_slice(&m).unwrap();
                        if req["path"] == "/slow" {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                        let _ = tx.send(&m).await;
                    }
                });
            }
        });
        assert_eq!(
            client.ask("/first", json!({})).await.unwrap()["path"],
            "/first"
        );
        let slow = client.ask("/slow", json!({}));
        let given_up = tokio::time::timeout(Duration::from_millis(300), slow).await;
        assert!(given_up.is_err());
        assert_eq!(
            client.ask("/next", json!({})).await.unwrap()["path"],
            "/next"
        );
    }
    #[test]
    fn recipients_come_from_positive_operations_only() {
        let (a, b) = (address(), address());
        let to = recipients(&json!([op(&a, "-150"), op(&a, "100"), op(&b, "50")])).unwrap();
        assert_eq!(
            to,
            [
                json!({"address": a, "amount": 100}),
                json!({"address": b, "amount": 50})
            ]
        );
        let short = a.parse::<Address>().unwrap().short().to_string();
        assert!(recipients(&json!([op(&short, "7")])).is_ok());
        // No recipient, too many, a foreign currency, a bad address, an unreadable amount.
        assert!(recipients(&json!([op(&a, "-1")])).is_err());
        let many: Vec<Value> = (0..16).map(|_| op(&a, "1")).collect();
        assert!(recipients(&Value::from(many)).is_err());
        let mut other = op(&a, "1");
        other["amount"]["currency"]["symbol"] = json!("BTC");
        assert!(recipients(&json!([other])).is_err());
        assert!(recipients(&json!([op("frith1nope", "1")])).is_err());
        assert!(recipients(&json!([op(&a, "1.5")])).is_err());
    }
    #[test]
    fn blocks_show_only_this_wallets_notes_and_settlements() {
        let b = json!({
            "id": "aa", "height": 7, "previous": "bb", "time": 100, "lane": 1, "size": 9,
            "transactions": [
                { "id": "t1", "fee": 10, "outputs": 2, "mode": 0 },
                { "id": "t2", "fee": 10, "outputs": 16, "mode": 0 },
            ],
            "wallet": [
                { "credit": false, "amount": 500, "in_tx": "t2", "coin": "t0:1", "kind": "deposit" },
                { "credit": true, "amount": 40, "in_tx": "t2", "coin": "t2:15", "kind": "change",
                  "reference": 0, "sender": null },
                { "credit": true, "amount": 9, "in_tx": null, "coin": "note-4", "kind": "reward" },
            ],
        });
        let m = block(&b, "frith1me");
        assert_eq!(m["timestamp"], 100_000);
        assert_eq!(
            m["parent_block_identifier"],
            json!({"index": 6, "hash": "bb"})
        );
        let txs = m["transactions"].as_array().unwrap();
        assert_eq!(txs.len(), 3);
        assert_eq!(
            txs[0]["operations"],
            json!([]),
            "other people's payments show nothing"
        );
        let ops = txs[1]["operations"].as_array().unwrap();
        assert_eq!(ops[0]["type"], "INPUT");
        assert_eq!(ops[0]["amount"]["value"], "-500");
        assert_eq!(ops[0]["coin_change"]["coin_action"], "coin_spent");
        assert_eq!(
            (
                ops[1]["type"].clone(),
                ops[1]["operation_identifier"]["index"].clone()
            ),
            (json!("OUTPUT"), json!(1))
        );
        assert_eq!(txs[2]["transaction_identifier"]["hash"], "settled-7");
        assert_eq!(txs[2]["operations"][0]["type"], "REWARD");
        let genesis = block(
            &json!({"id": "g", "height": 0, "previous": "z", "time": 1}),
            "x",
        );
        assert_eq!(
            genesis["parent_block_identifier"],
            genesis["block_identifier"]
        );
    }
    #[test]
    fn only_payloads_output_is_accepted_for_sending() {
        let made = json!({"code": "ab12", "id": "ff", "operations": []}).to_string();
        assert!(held(&json!(made)).is_ok());
        let planned = json!({"request": "00", "operations": []}).to_string();
        assert!(held(&json!(planned)).is_ok());
        let signed = json!({"tx": "00", "id": "ff"}).to_string();
        assert!(held(&json!(signed)).is_ok());
        assert!(signed_tx("zz").is_err());
        for bad in [
            json!("{}"),
            json!("nonsense"),
            json!(7),
            json!({"code": "ab12"}).to_string().into(),
        ] {
            assert!(held(&bad).is_err(), "{bad}");
        }
        assert_eq!(error_json(6, None)["retriable"], false);
        assert_eq!(error_json(2, Some("x"))["details"]["reason"], "x");
        assert_eq!(coins(150_000_001), "1.50000001");
    }
}
