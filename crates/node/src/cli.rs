//! The node program, the control channel to a running node, and the developer commands that
//! `frith-sdk` offers. A program that serves others through the node plugs in through
//! [`Host`].
use crate::console::{self, Tone, lane_name};
use crate::registry::Status;
use crate::{
    book, carry,
    channel::{self, Identity},
    ledger::{Handle, Progress, Rejected, Sending, now},
    manifest::Manifest,
    mining,
    p2p::{Config, Node},
    transport::{PeerAddr, Transport},
};
use frith_core::{
    Hash,
    chain::{Accepted, Chain, LIGHT_KEEP},
    decode, encode, hex,
    origin::Plan,
    params::{COIN, Params},
    share::{self, Link},
    tx::PUBLISH_FEES,
    tx::{Block, Header, Tx},
    wallet::{self as wallet_keys, Address, Kind, MAX_ADDRESSES, Origin, Secrets, Short, Wallet},
};
use futures::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use serde_json::{Value, json};
use std::{
    any::Any,
    collections::{HashMap, HashSet, VecDeque},
    io::{Error, Result},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

/// Test builds add `--local` to the node, the miner, relay, mesh and mesh-client: loopback
/// only, on a fast private chain. Released programs are built without it.
pub const TEST_BUILD: bool = cfg!(feature = "local-test");
const TEST_HELP: &str = "
Test build: --local keeps everything on this computer, over loopback, on a fast private
chain.";
const HELP: &str = "frith-node: a full node of the Frith network (not independently audited)

Usage: frith-node [options]

It finds other nodes through Tor, keeps and checks the whole chain, and passes on blocks
and payments. It needs no wallet. To mine with it, run frith-miner --node beside it.

  -d, --datadir DIR        the node's folder; without it %APPDATA%\\Frith\\node (Windows) or
                           ~/.frith/node (Linux), and Frith-test or .frith-test on a test
                           network
      --peer ID@HOST:PORT  a node to connect to first (repeatable); none is needed
      --light              trust the proofs in blocks to the work built on them instead of
                           checking each one: far less to do while catching up
      --client             use other nodes without serving any; implies --light
      --verbose            print a health line every minute: sync, height and peers, never
                           keys, wallet contents or addresses

Programs reach it with frith-sdk. A folder that holds a wallet made with frith-sdk serves
that wallet to them too, with its password from FRITH_PASSWORD.";
const TOOL_HELP: &str =
    "frith-sdk: tools for programs and services built on Frith (not independently audited)

Usage: frith-sdk COMMAND [ARGUMENTS]

Ask the node on this computer:
  status                         sync, height, peers, balance and warnings
  explorer                       network figures
  block HEIGHT                   one block
  pools                          public mining pools and their fees
  validate ADDRESS               check an address before paying it
  json COMMAND                   the answer as JSON, for status, received, sent, validate,
                                 block, pay, pay-many, confirm and others
  ctl DIR COMMAND                the same for the node whose folder is DIR

Use the wallet in the node's folder:
  address [short] [exchange] [reference NUMBER]
                                 its address in the form asked for: payers to an exchange
                                 address tell this wallet alone who they are; a reference
                                 tells payers apart; short works once published
  address new                    another receiving address
  owner                          its owner code
  publish                        publish its address on chain, once, for ten minimum fees,
                                 so payers can use the short form
  pay ADDRESS AMOUNT [fee COINS] preview a payment; nothing is sent. The fee is chosen by
                                 itself; a higher one passes a queue
  pay-many FILE [fee COINS]      preview up to 15 payments, one ADDRESS AMOUNT a line
  confirm CODE                   send the payment previewed under CODE
  join AMOUNT                    a payment spends at most two received amounts; this pays
                                 enough of them together, to this wallet, for a payment of
                                 AMOUNT. Each step costs a fee. Repeat once a block has them
  sending                        payments that no block has yet
  faster TXID                    preview the same payment at a higher fee, in its place
  received FROM_HEIGHT           payments received, and how final each is
  sent FROM_HEIGHT               payments made

Make wallets; each is a folder DIR:
  init DIR [--exchange]          a new wallet and its 36 secret words: write them on paper,
                                 since nothing else brings the coins back. --exchange makes
                                 an exchange wallet, the only kind exchanges accept deposits
                                 from; it stays one for good
  restore DIR [--addresses N]    the wallet of the secret words typed in, with a new
                                 password; N is how many receiving addresses it had made.
                                 --passphrase here and on init: the wallet also needs the
                                 extra passphrase in FRITH_PASSPHRASE, as in BIP-39
  words DIR                      show its secret words again

Sign on a computer without a network:
  watch DIR OUT                  a copy in OUT that sees and plans payments but cannot pay
  request FILE pay ADDRESS AMOUNT | pay-many LIST | publish | faster TXID
                                 plan a payment into FILE
  sign DIR FILE SIGNED [CODE]    show what FILE pays; with the CODE shown, sign it
  submit SIGNED                  send it
  release                        free the notes of plans that will not be sent

For exchanges:
  mesh DIR                       serve the Mesh (Rosetta) API of the node in DIR over Tor to
                                 the clients in DIR/mesh-clients.txt; it can do what DIR's
                                 control key allows
  mesh-client DIR ID@HOST:PORT [--port PORT]
                                 reach that API and hand it to standard tools on 127.0.0.1
  link DIR ADDRESS OUT [CODE]    show what an exchange wallet would share with the exchange
                                 behind ADDRESS; with the CODE shown, write OUT for it
  ctl DIR origin PLAN TXID       follow a payment back to its sources; shares nothing
  origin DIR PLAN ADDRESS OUT [CODE]
                                 show what PLAN tells that exchange; with the CODE shown,
                                 prove it into OUT, which only that exchange can read

Run a network:
  network DIR FOUNDER COFOUNDER COFOUNDER [test|main]
                                 define a new one, from three owner codes
  network-file                   network.txt for newcomers, with the work done so far
  manifest KEY FILE              peers and work, signed with the key in KEY, for mirrors
  site FILE                      a page of public figures and pools
  export FILE [FROM]             write blocks to a file, to carry by hand
  import FILE                    read them; both use the password in FRITH_FILE_PASSWORD

Passwords are read from FRITH_PASSWORD. Control keys in the node's folder: with
control-read.seed alone a program only reads; control-wallet.seed also pays; control.seed
does everything. Give a program only the key it needs, with control.txt and network.txt.";
/// Commands that the tool passes to the node on this computer.
const NODE_COMMANDS: [&str; 27] = [
    "status",
    "explorer",
    "block",
    "pools",
    "validate",
    "json",
    "address",
    "owner",
    "publish",
    "pay",
    "pay-many",
    "confirm",
    "join",
    "received",
    "sent",
    "sending",
    "faster",
    "request",
    "submit",
    "release",
    "network-file",
    "manifest",
    "site",
    "export",
    "import",
    "account",
    "mempool",
];

/// What a program served from the node's network side is given.
pub struct Serving {
    pub dir: PathBuf,
    pub chain: Hash,
    pub ledger: Handle,
    pub node: Arc<Node>,
    pub transport: Transport,
    /// Owner key of this node's wallet.
    pub owner: Hash,
    pub stamp_bits: u32,
}
/// A program that serves others through the node, with options and commands of its own.
pub trait Host: Sync {
    fn help(&self) -> &'static str;
    /// Takes the `run` option `name`, reading its value from `value`; false if it is not one
    /// of its own.
    fn option(&self, name: &str, value: &mut dyn FnMut() -> Result<String>) -> Result<bool>;
    /// Whether the options taken ask it to serve, which needs a node that checks everything.
    fn wanted(&self) -> Result<bool>;
    /// The returned value keeps it running.
    fn start(&self, node: Serving) -> BoxFuture<'_, Result<Box<dyn Any + Send + Sync>>>;
    /// Runs a command line of its own.
    fn command(&self, words: &[&str]) -> Option<BoxFuture<'_, Result<()>>>;
}

/// A command of a program built on this node.
pub struct Extra {
    pub name: &'static str,
    /// Its first argument is a file, read by the node's process.
    pub file: bool,
    /// Changes what the program keeps, so a read-only control key may not run it.
    pub changes: bool,
    pub help: &'static str,
}
/// A program that reads the chain beside the node and adds commands to `ctl`.
pub trait Beside: Sync {
    fn extras(&self) -> &'static [Extra];
    fn start(&self, dir: PathBuf, ledger: Handle) -> BoxFuture<'_, Result<()>>;
    fn command(&self, words: Vec<String>) -> BoxFuture<'_, Result<Value>>;
}
/// The extra command `line` starts with, if any.
fn extra<'a>(
    beside: Option<&'a dyn Beside>,
    line: &str,
) -> Option<(&'a dyn Beside, &'static Extra)> {
    let (b, word) = (beside?, line.split_whitespace().next()?);
    Some((b, b.extras().iter().find(|e| e.name == word)?))
}

pub(crate) fn fail(reason: impl std::fmt::Display) -> Error {
    Error::other(reason.to_string())
}
pub(crate) fn unhex(s: &str) -> Result<Hash> {
    frith_core::unhex(s.trim())
        .and_then(|b| Hash::try_from(&b[..]).ok())
        .ok_or_else(|| fail("expected 96 hexadecimal characters"))
}
pub(crate) fn coins(v: u64) -> String {
    format!("{}.{:08}", v / COIN, v % COIN)
}
fn amount(s: &str) -> Result<u64> {
    let (whole, part) = s.split_once('.').unwrap_or((s, ""));
    let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
    if part.len() > 8 || whole.is_empty() || !digits(whole) || !digits(part) {
        return Err(fail("invalid amount"));
    }
    let part: u64 = format!("{part:0<8}").parse().map_err(fail)?;
    let whole: u64 = whole.parse().map_err(fail)?;
    whole
        .checked_mul(COIN)
        .and_then(|w| w.checked_add(part))
        .ok_or_else(|| fail("amount is too large"))
}
static PASSWORD: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
/// Sets the wallet password for this process, in place of FRITH_PASSWORD. A later call
/// replaces it, so a retry with a corrected password locks the wallet with that one.
pub fn use_password(p: String) {
    *PASSWORD.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
}
fn password() -> Result<Vec<u8>> {
    let set = PASSWORD.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let p = match set {
        Some(p) => p,
        None => std::env::var("FRITH_PASSWORD").map_err(|_| fail("set FRITH_PASSWORD"))?,
    };
    if p.len() < 10 {
        return Err(fail("FRITH_PASSWORD needs at least 10 characters"));
    }
    Ok(p.into_bytes())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options
        .open(path)
        .map_err(|e| fail(format!("{}: {e}", path.display())))?;
    f.write_all(bytes)?;
    f.sync_all()
}
/// Replaces a file in one step, so a crash leaves the old one or the new one.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, path)
}
/// A long-lived random seed kept in the data directory.
pub fn stored_seed(path: &Path) -> Result<Hash> {
    if !path.exists() {
        write_new(path, &Secrets::generate().view)?;
    }
    let b = std::fs::read(path)?;
    Hash::try_from(b.as_slice()).map_err(|_| fail("damaged seed file"))
}
fn load_secrets(dir: &Path) -> Result<Secrets> {
    let file = dir.join(WALLET);
    if !file.exists() {
        return Err(fail("no wallet here; run init first"));
    }
    let bytes = std::fs::read(&file)?;
    let pass = password()?;
    Secrets::unlock(&bytes, &pass).ok_or_else(|| fail("wrong password or damaged wallet"))
}
/// The lines of a `network.txt` that decide which chain it is.
pub fn chain_lines(network: &str) -> Vec<&str> {
    let keys = ["network=", "founder=", "cofounder", "genesis_time="];
    let mut lines: Vec<&str> = network.lines().map(str::trim).collect();
    lines.retain(|l| keys.iter().any(|k| l.starts_with(k)));
    lines.sort_unstable();
    lines
}
/// The first value of `key=` in a `network.txt` holding `text`.
fn network_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut lines = text.lines().map(str::trim);
    let value = lines.find_map(|l| l.strip_prefix(key)?.strip_prefix('='));
    value.map(str::trim)
}
/// Whether a `network.txt` holding `text` describes the main network.
pub fn names_main(text: &str) -> bool {
    network_field(text, "network") == Some("main")
}
/// The network described by `dir/network.txt`; `local` selects the test chain, and only
/// in test builds.
pub fn load_params(dir: &Path, local: bool) -> Result<Params> {
    let text = std::fs::read_to_string(dir.join("network.txt"))
        .map_err(|_| fail("no network.txt here; run network first or copy one"))?;
    let field = |name: &str| {
        network_field(&text, name).ok_or_else(|| fail(format!("network.txt lacks {name}")))
    };
    let main = match field("network")? {
        "main" => true,
        "test" => false,
        other => {
            return Err(fail(format!(
                "network.txt names the network {other}, which is neither main nor test"
            )));
        }
    };
    let owners = [
        unhex(field("founder")?)?,
        unhex(field("cofounder1")?)?,
        unhex(field("cofounder2")?)?,
    ];
    let mut p = match (local, main) {
        // Reaches a steady two-second pace within about a hundred blocks.
        #[cfg(feature = "local-test")]
        (true, _) => Params {
            spacing: 2,
            half_life: 10,
            ..Params::test(owners)
        },
        (_, true) => Params::mainnet(owners),
        _ => Params::testnet(owners),
    };
    p.genesis_time = field("genesis_time")?.parse().map_err(fail)?;
    Ok(p)
}

/// The wallet's keys, encrypted with its password.
pub const WALLET: &str = "wallet.key";
struct Init {
    kind: Kind,
    /// For restore: how many receiving addresses the wallet had made.
    addresses: u32,
    /// The optional BIP-39 passphrase.
    passphrase: String,
}
fn exchange_address(text: &str) -> Result<Address> {
    let bad = || {
        fail(
            "expected the full deposit address the exchange gave you: it starts with frithx1 \
             and carries your customer number",
        )
    };
    let a: Address = text.trim().parse().map_err(|_| bad())?;
    share::customer(&a).map_err(|_| bad())?;
    Ok(a)
}
fn init_options(rest: &[&str]) -> Result<Init> {
    let mut kind = Kind::Ordinary;
    let mut addresses = 1;
    let mut passphrase = String::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match *a {
            "--passphrase" => {
                passphrase = std::env::var("FRITH_PASSPHRASE")
                    .ok()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| {
                        fail("--passphrase reads the passphrase from FRITH_PASSPHRASE")
                    })?;
            }
            "--addresses" => {
                addresses = it
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| (1..=MAX_ADDRESSES).contains(n))
                    .ok_or_else(|| {
                        fail(format!(
                            "--addresses needs a number from 1 to {MAX_ADDRESSES}"
                        ))
                    })?;
            }
            "--exchange" => kind = Kind::Exchange,
            _ => return Err(fail(format!("unknown option {a}"))),
        }
    }
    Ok(Init {
        kind,
        addresses,
        passphrase,
    })
}
/// A copy of the wallet in `dir` that finds and plans payments but cannot move coins.
fn watch(dir: &Path, out: &Path) -> Result<()> {
    let secrets = load_secrets(dir)?.watch_only();
    let address = secrets.address().map_err(|e| fail(format!("{e}")))?;
    let sealed = secrets
        .lock(&password()?)
        .ok_or_else(|| fail("encryption"))?;
    std::fs::create_dir_all(out)?;
    write_new(&out.join(WALLET), &sealed)?;
    write_new(&out.join("address.txt"), address.to_string().as_bytes())?;
    for file in ["network.txt", ADDRESSES] {
        match std::fs::read(dir.join(file)) {
            Ok(bytes) => write_new(&out.join(file), &bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(fail(format!("{file}: {e}"))),
        }
    }
    println!("Watch-only wallet in {}.", out.display());
    println!("Run the online node from it: it sees every payment to this wallet and plans");
    println!(
        "payments with ctl request, but holds no key that moves coins. Keep {} on a",
        dir.display()
    );
    println!("machine without a network, and sign the plans there with frith-sdk sign.");
    Ok(())
}
/// Shows a planned payment, then, given the code it showed, proves and signs it.
fn sign(dir: &Path, request: &Path, out: &Path, code: Option<&str>) -> Result<()> {
    let bytes = std::fs::read(request)?;
    let r: wallet_keys::Request = decode(&bytes).ok_or_else(|| fail("not a payment request"))?;
    let kinds: &[bool] = if TEST_BUILD { &[false, true] } else { &[false] };
    let p = kinds
        .iter()
        .map(|&local| load_params(dir, local))
        .find(|p| p.as_ref().is_ok_and(|p| p.chain_id() == r.chain))
        .unwrap_or_else(|| {
            Err(fail(
                "this request is for another network than DIR/network.txt",
            ))
        })?;
    let w = Wallet::new(load_secrets(dir)?, &p).map_err(|e| fail(format!("{e}")))?;
    let to = w.recipients(&r).map_err(|e| match e {
        wallet_keys::Error::Address => {
            fail("refused: the request does not pay its change back to this wallet")
        }
        e => fail(format!("refused: {e}")),
    })?;
    let shown = w.secrets.sign_code(&bytes);
    let Some(code) = code else {
        println!("Payment to sign: nothing has been signed.");
        for (a, v) in &to {
            println!("to        {a}");
            let tells = if a.exchange {
                "  (tells that exchange, and nobody else, who paid)"
            } else {
                ""
            };
            println!("amount    {}{tells}", coins(*v));
        }
        if !r.publish.is_empty() {
            println!("publishes this wallet's address, so payers can use its short form");
        }
        let total = to.iter().fold(r.fee, |s, (_, v)| s.saturating_add(*v));
        println!("fee       {}", coins(r.fee));
        println!("total     {}", coins(total));
        println!("network   {}", p.name);
        println!("Once signed it can be sent at any time, until its coins are spent another way.");
        println!("Compare every address in full with where the money should go.");
        println!("To sign:  frith-sdk sign DIR REQUEST SIGNED {shown}");
        return Ok(());
    };
    if code != shown {
        return Err(fail(
            "that code is for another request; run sign without a code to see this one",
        ));
    }
    let tx = w
        .sign_request(&p, &r)
        .map_err(|e| fail(format!("refused: {e}")))?;
    write_signed(&tx, &p, out)
}
fn write_signed(tx: &Tx, p: &Params, out: &Path) -> Result<()> {
    write_new(out, &encode(tx))?;
    println!(
        "Signed {} into {}.",
        hex(&tx.id(&p.chain_id())),
        out.display()
    );
    println!(
        "Send it from the online machine: ctl DIR submit {}",
        out.display()
    );
    Ok(())
}
/// Writes the wallet of `secrets` into `dir`, which must not hold one yet.
fn store(dir: &Path, secrets: &Secrets, o: &Init) -> Result<()> {
    let pass = password()?;
    let file = dir.join(WALLET);
    if file.exists() {
        return Err(fail(format!("{} already holds a wallet", dir.display())));
    }
    std::fs::create_dir_all(dir)?;
    let address = secrets
        .address()
        .map_err(|e| fail(format!("{e}")))?
        .to_string();
    let locked = secrets.lock(&pass).ok_or_else(|| fail("encryption"))?;
    write_new(&file, &locked)?;
    std::fs::write(dir.join("address.txt"), address.as_bytes())?;
    if o.addresses > 1 {
        std::fs::write(dir.join(ADDRESSES), o.addresses.to_string())?;
    }
    Ok(())
}
fn print_words(words: &[&str]) {
    for (row, six) in words.chunks(6).enumerate() {
        let line: Vec<String> = six
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{:>2} {w:<9}", row * 6 + i + 1))
            .collect();
        println!("  {}", line.join(" "));
    }
}
fn init(dir: &Path, o: &Init) -> Result<()> {
    let secrets = Secrets::generate_as(o.kind, &o.passphrase);
    store(dir, &secrets, o)?;
    println!("Wallet created in {}", dir.display());
    println!("Its secret words, in order:");
    println!();
    print_words(&secrets.words().expect("a new wallet has its words"));
    println!();
    println!("Write them on paper and keep it offline; never type them into a website or");
    println!("give them to anyone. Anyone with these words can take the coins, and without");
    println!("them or the wallet file and its password, nobody can bring the coins back.");
    if !o.passphrase.is_empty() {
        println!("The wallet also needs its passphrase: keep it apart from the words.");
    }
    if secrets.is_exchange() {
        println!("Exchange wallet, for good. An exchange it pays sees that the payment is its;");
        println!("nobody else does. Keep other coins in an ordinary wallet.");
    }
    Ok(())
}
fn customer(a: &Address) -> u64 {
    a.reference.as_ref().map_or(0, reference)
}
/// Shows what the exchange behind `to` would see, then, given the code shown, writes
/// the file that lets it.
fn link(dir: &Path, to: &str, out: &Path, code: Option<&str>, local: bool) -> Result<()> {
    let to = exchange_address(to)?;
    let secrets = linkable(dir)?;
    let me = secrets.address().map_err(|e| fail(format!("{e}")))?;
    let p = load_params(dir, local)?;
    let shown = secrets.sign_code(&encode(&(p.chain_id(), me.owner, to.to_string())));
    let Some(code) = code else {
        println!("Nothing has been shared.");
        println!("exchange  {} (customer {})", to.short(), customer(&to));
        println!("wallet    {}", me.short());
        println!("It sees   every payment this wallet received or sent and will receive or send,");
        println!("          the amounts, when, and the balance");
        println!("It cannot move coins, see your other wallets, or see who you are from this file");
        println!("          or the addresses this wallet pays");
        println!("No undo   what it has seen stays seen, and it can go on reading this wallet. To");
        println!("          be private again, move the coins to another wallet");
        println!("network   {}", p.name);
        println!("To write: frith-sdk link DIR ADDRESS OUT {shown}");
        return Ok(());
    };
    if code != shown {
        return Err(fail(
            "that code is for something else; run link without a code",
        ));
    }
    write_link(&secrets, &p, &to, out)?;
    println!(
        "Wrote {}. Upload it to the exchange; nobody else can read it.",
        out.display()
    );
    Ok(())
}
/// The wallet in `dir`, if it is of the kind that can be opened to an exchange.
fn linkable(dir: &Path) -> Result<Secrets> {
    let secrets = load_secrets(dir)?;
    match secrets.is_exchange() {
        true => Ok(secrets),
        false => Err(fail(
            "this is not an exchange wallet, so it cannot be opened to one; make a separate \
             wallet with init DIR --exchange",
        )),
    }
}
fn write_link(secrets: &Secrets, p: &Params, to: &Address, out: &Path) -> Result<()> {
    let sealed = Link::seal(secrets, p.chain_id(), to).map_err(|e| fail(format!("{e}")))?;
    write_new(out, &sealed)
}
/// Writes to `out` the file that lets the exchange this wallet paid last, and nobody else,
/// read its payments and balance.
pub fn link_wallet(dir: &Path, out: &Path) -> Result<()> {
    let secrets = linkable(dir)?;
    let to = book::exchange(dir, &secrets.record_key())
        .ok_or_else(|| fail("this wallet has not paid an exchange yet"))?;
    write_link(&secrets, &load_params(dir, false)?, &to, out)
}
/// One line per note an origin report would open.
fn origin_lines(plan: &Plan) -> String {
    let mut out = String::new();
    for s in &plan.steps {
        let from = match (s.reward, s.own) {
            (true, _) => "mined or allocated".to_string(),
            (_, true) => "change of your own payment, followed further back".into(),
            _ => "received from someone else".into(),
        };
        out += &format!(
            "  {} recorded in block {}: {from}\n",
            coins(s.coin.value),
            s.coin.entered
        );
    }
    if plan.hidden > 0 {
        out += &format!(
            "  {} input(s) cannot be shown to be empty, and the exchange is told so\n",
            plan.hidden
        );
    }
    if !plan.complete {
        out += &format!(
            "  Only the first {} are covered: the history goes on\n",
            frith_core::origin::MAX_STEPS
        );
    }
    out
}
/// Shows what an origin report would tell an exchange, then, given the code shown, proves
/// it and seals it to that exchange.
fn origin(dir: &Path, plan: &Path, to: &str, out: &Path, code: Option<&str>) -> Result<()> {
    let bytes = std::fs::read(plan)?;
    let plan: Plan = decode(&bytes).ok_or_else(|| fail("not a plan made by ctl DIR origin"))?;
    let to = exchange_address(to)?;
    let secrets = load_secrets(dir)?;
    let shown = secrets.sign_code(&encode(&(&plan, to.owner)));
    let Some(code) = code else {
        println!("Nothing has been shared.");
        println!("exchange  {} (customer {})", to.short(), customer(&to));
        println!("payment   {}", hex(&plan.tx));
        println!("It learns that these coins of this wallet went into it, whole, so change too:");
        print!("{}", origin_lines(&plan));
        println!("          and the address code of this wallet, which also shows which mining");
        println!("          rewards were paid to it");
        println!("It cannot see your balance or other payments, or move coins. Whoever paid you");
        println!("          could be recognized by an exchange that knows that payment");
        println!("To prove: frith-sdk origin DIR PLAN ADDRESS OUT {shown}");
        return Ok(());
    };
    if code != shown {
        return Err(fail(
            "that code is for something else; run origin without a code",
        ));
    }
    println!(
        "Proving {} step(s), a few seconds each...",
        plan.steps.len() + plan.empty.len()
    );
    let sealed = frith_core::origin::prove(&secrets, &plan, &to).map_err(|e| {
        fail(match e {
            wallet_keys::Error::KeyMissing => "this copy of the wallet has no spend key".into(),
            e => format!("{e}"),
        })
    })?;
    write_new(out, &sealed)?;
    println!(
        "Wrote {}. Upload it to the exchange; nobody else can read it.",
        out.display()
    );
    Ok(())
}
#[derive(Default)]
struct Options {
    dir: Option<PathBuf>,
    peers: Vec<PeerAddr>,
    local: bool,
    verbose: bool,
    light: bool,
    /// Syncs from other nodes and serves nobody: no onion address.
    client: bool,
}
/// `--max-temp CELSIUS`, where the processor's temperature can be read.
pub fn max_temp(v: &str) -> Result<f64> {
    let c = v
        .parse::<f64>()
        .ok()
        .filter(|c| (40.0..=100.0).contains(c))
        .ok_or_else(|| fail("--max-temp is degrees Celsius from 40 to 100"))?;
    match mining::temperature() {
        Some(_) => Ok(c),
        None => Err(fail(
            "no processor temperature can be read here; limit heat with --intensity",
        )),
    }
}
/// `--intensity PERCENT`, 10 to 100.
pub fn intensity(v: &str) -> Result<u8> {
    v.parse::<u8>()
        .ok()
        .filter(|p| (10..=100).contains(p))
        .ok_or_else(|| fail("intensity is a percentage from 10 to 100"))
}
fn options(args: &[String], host: Option<&dyn Host>) -> Result<Options> {
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| fail(format!("{a} needs a value")));
        match a.as_str() {
            "-d" | "--datadir" => o.dir = Some(value()?.into()),
            "--peer" => o.peers.push(value()?.parse()?),
            "--light" => o.light = true,
            "--client" => o.client = true,
            "--local" if TEST_BUILD => o.local = true,
            "--verbose" => o.verbose = true,
            name => {
                let mut own = || value().cloned();
                if !host.map_or(Ok(false), |h| h.option(name, &mut own))? {
                    return Err(fail(format!("unknown option {a}; --help lists them")));
                }
            }
        }
    }
    let hosts = host.map_or(Ok(false), |h| h.wanted())?;
    if o.client {
        if hosts {
            return Err(fail("--client serves nobody"));
        }
        o.light = true;
    }
    if o.light && hosts {
        return Err(fail("--light does not go with serving others"));
    }
    Ok(o)
}
/// Optional `seed=ID@HOST:PORT` lines: peers to dial besides the meeting points. A file
/// without them still works; with them, an attacker who holds every meeting point
/// cannot keep a newcomer from the real network.
fn seeds(dir: &Path) -> Result<Vec<PeerAddr>> {
    let text = std::fs::read_to_string(dir.join("network.txt"))?;
    let lines = text.lines().map(str::trim);
    let lines = lines.filter_map(|l| l.strip_prefix("seed="));
    lines
        .map(|s| {
            s.parse()
                .map_err(|_| fail("network.txt has an invalid seed"))
        })
        .collect()
}
/// How many receiving addresses the wallet uses, from `ctl address new`.
const ADDRESSES: &str = "addresses.txt";
/// `peers.manifest` beside `network.txt`, if present and signed by a `manifest_key=` there.
/// A manifest that fails its checks is reported and ignored, not fatal: the node still
/// has its seeds, saved peers and meeting points.
fn manifest(dir: &Path, chain: &Hash) -> Result<Option<Manifest>> {
    let Ok(text) = std::fs::read_to_string(dir.join("peers.manifest")) else {
        return Ok(None);
    };
    let network = std::fs::read_to_string(dir.join("network.txt"))?;
    let keys: Vec<Hash> = network
        .lines()
        .filter_map(|l| l.trim().strip_prefix("manifest_key="))
        .map(unhex)
        .collect::<Result<_>>()?;
    match Manifest::accept(&text, chain, &keys, crate::registry::now()) {
        Ok(m) => {
            println!("Manifest  {} peers, signed {}", m.peers.len(), m.issued);
            Ok(Some(m))
        }
        Err(e) => {
            eprintln!("peers.manifest ignored: {e}");
            Ok(None)
        }
    }
}
/// Optional `min_work=HEX`: chain work the network had when this file was made.
fn min_work(dir: &Path) -> Result<num_bigint::BigUint> {
    let text = std::fs::read_to_string(dir.join("network.txt"))?;
    match network_field(&text, "min_work") {
        Some(h) => num_bigint::BigUint::parse_bytes(h.as_bytes(), 16)
            .ok_or_else(|| fail("network.txt has an invalid min_work")),
        None => Ok(num_bigint::BigUint::ZERO),
    }
}
/// Tor bridge lines for places that block Tor: bridges.txt in the node's folder, else the
/// one shipped beside this program. Used only when Tor cannot be reached directly.
pub(crate) fn bridges(dir: &Path) -> Result<Vec<String>> {
    let shipped = std::env::current_exe()?.with_file_name("bridges.txt");
    let mut text = None;
    for file in [dir.join("bridges.txt"), shipped] {
        match std::fs::read_to_string(file) {
            Ok(t) => {
                text = Some(t);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let Some(text) = text else {
        return Ok(vec![]);
    };
    let lines = text.lines().map(str::trim);
    let used = lines.filter(|l| !l.is_empty() && !l.starts_with('#'));
    Ok(used.map(String::from).collect())
}
/// The way to the network: Tor, with the bridges `dir` or the package names.
pub async fn transport(dir: &Path, local: bool) -> Result<Transport> {
    if local && TEST_BUILD {
        return Ok(Transport::Loopback);
    }
    println!("Connecting to Tor...");
    Transport::tor(&dir.join("tor"), &bridges(dir)?).await
}
async fn run(
    dir: PathBuf,
    o: Options,
    host: Option<&dyn Host>,
    beside: Option<&dyn Beside>,
) -> Result<()> {
    let params = load_params(&dir, o.local)?;
    let secrets = match dir.join(WALLET).exists() {
        true => Some(load_secrets(&dir)?),
        false => None,
    };
    if secrets.is_none() && host.map_or(Ok(false), |h| h.wanted())? {
        return Err(fail("serving others needs a wallet in the node's folder"));
    }
    let chain = params.chain_id();
    let genesis_time = params.genesis_time;
    let file = dir.join("chain.redb");
    let ledger = Handle::start(move || Chain::open(params, &file))
        .map_err(|e| fail(format!("chain: {e:?}")))?;
    if o.light {
        // Local trials are short, so they keep fewer blocks whole.
        let keep = if o.local { 40 } else { LIGHT_KEEP };
        ledger
            .call(move |l| l.chain.prune_below(keep))
            .await?
            .map_err(|e| fail(format!("chain: {e:?}")))?;
    } else if ledger.call(|l| l.chain.pruned()).await? > 0 {
        return Err(fail(
            "this chain was stored with --light, which drops old proofs; run with --light, \
             or delete chain.redb to download and check every block",
        ));
    }
    let owner = match secrets {
        Some(s) => Some(open_wallet(&dir, &ledger, s).await?),
        None => None,
    };
    if let Some(b) = beside {
        b.start(dir.clone(), ledger.clone()).await?;
    }
    let online = Online::new();
    let network = go_online(&dir, o, host, genesis_time, &ledger, owner, &online);
    control(&dir, &chain, &ledger, &online, beside, network).await
}
/// Has the node follow the wallet in `dir`, and returns its owner key.
async fn open_wallet(dir: &Path, ledger: &Handle, secrets: Secrets) -> Result<Hash> {
    let address = ledger
        .call(move |l| l.open_wallet(secrets))
        .await?
        .map_err(|e| fail(format!("wallet: {e:?}")))?;
    // Derived from the wallet, so a file written by an older version is brought up to date.
    std::fs::write(dir.join("address.txt"), address.to_string())?;
    let count = match std::fs::read_to_string(dir.join(ADDRESSES)) {
        Ok(t) => t
            .trim()
            .parse()
            .map_err(|_| fail("damaged addresses.txt"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 1,
        Err(e) => return Err(fail(format!("{ADDRESSES}: {e}"))),
    };
    if count > 1 {
        let used = ledger
            .call(move |l| l.use_addresses(count, true))
            .await?
            .map_err(|e| fail(format!("wallet: {e:?}")))?;
        console::row("Receiving", &format!("on {used} addresses"));
    }
    if let Some(key) = ledger.call(|l| l.record_key()).await? {
        for record in book::sending(dir, &key) {
            ledger.call(move |l| l.resume(&record)).await?;
        }
    }
    Ok(address.owner)
}
/// The node's network side, set once it is up. Until then the wallet can already be read.
struct Links {
    node: Arc<Node>,
    work: std::sync::Mutex<Work>,
}
/// What this node has given its owner's miners to work on.
#[derive(Default)]
struct Work {
    /// Blocks handed out on the current tip, without a nonce, oldest first.
    given: VecDeque<Given>,
    found: u64,
    /// While catching up: the height last seen, and since when it has not changed.
    still: Option<(u64, Instant)>,
}
struct Given {
    at: Instant,
    owner: Hash,
    seed: Hash,
    block: Block,
}
impl Work {
    /// Fresh work for this lane and owner, if some was made just now. Miners start at random
    /// nonces, so any number of cards can share it and none pushes out another's.
    fn fresh(&self, lane: u8, owner: Hash, tip: Hash) -> Option<&Given> {
        self.given.iter().rev().find(|g| {
            let h = &g.block.header;
            (h.lane, h.prev, g.owner) == (lane, tip, owner) && g.at.elapsed() < WORK_WAIT / 2
        })
    }
    fn keep(&mut self, given: Given) {
        self.given
            .retain(|g| g.block.header.prev == given.block.header.prev);
        if self.given.len() >= WORK_KEPT {
            self.given.pop_front();
        }
        self.given.push_back(given);
    }
    /// The block that a finished header belongs to, with its nonce.
    fn finish(&self, header: Header) -> Option<Block> {
        let blank = Header {
            nonce: 0,
            ..header.clone()
        };
        let given = self.given.iter().find(|g| g.block.header == blank)?;
        let mut block = given.block.clone();
        block.header = header;
        Some(block)
    }
}
type Online = std::sync::OnceLock<Links>;
fn linked(online: &Online) -> Result<&Links> {
    let wait = "this node is still connecting to Tor; try again in a minute";
    online.get().ok_or_else(|| fail(wait))
}
/// Joins the network and serves what `host` adds, for as long as the node runs.
#[allow(clippy::too_many_arguments)]
async fn go_online(
    dir: &Path,
    o: Options,
    host: Option<&dyn Host>,
    genesis_time: u64,
    ledger: &Handle,
    owner: Option<Hash>,
    online: &Online,
) -> Result<()> {
    let chain = ledger.call(|l| *l.chain.chain_id()).await?;
    let transport = transport(dir, o.local).await?;
    let me = Identity::from_seed(&stored_seed(&dir.join("peer.seed"))?);
    if !o.client {
        console::row("Tor", "connected; publishing this node's addresses");
    }
    let client = o.client;
    let listener = match client {
        true => None,
        false => Some(transport.listen("frith-peer").await?),
    };
    let mut bootstrap = o.peers;
    bootstrap.extend(seeds(dir)?);
    let mut floor = min_work(dir)?;
    if let Some(m) = manifest(dir, &chain)? {
        bootstrap.extend(m.peers);
        if let Some(w) = num_bigint::BigUint::parse_bytes(m.min_work.as_bytes(), 16) {
            floor = floor.max(w);
        }
    }
    let mut config = Config::tor(dir.join("peers.bin"), bootstrap);
    config.min_work = floor;
    config.light = o.light;
    if o.light {
        console::row(
            "Light",
            "proofs are trusted to the work on them; old ones are dropped",
        );
    }
    if o.local {
        config.interval = Duration::from_millis(500);
        config.embargo = Duration::from_secs(2);
        config.stamp_bits = 8;
    }
    let stamp_bits = config.stamp_bits;
    let node = Node::start(ledger.clone(), transport.clone(), me, listener, config).await?;
    let node = Arc::new(node);
    console::row("Network", &hex(&chain));
    match node.address() {
        Some(a) => console::row("Peer", &a.to_string()),
        None => console::row("Client", "syncs from other nodes, accepts no connections"),
    }
    let empty = ledger.call(|l| l.chain.height() == 0).await?;
    if empty && now() > genesis_time + 24 * 3600 && !o.local {
        // Difficulty follows a schedule from genesis_time, so missed time is mined fast.
        println!(
            "Warning: genesis_time is over a day old and no block exists yet; the first miners \
             will mine the missed blocks at the easiest difficulty. Before a launch, make a \
             new network.txt."
        );
    }
    let _served = match (host, owner) {
        (Some(h), Some(owner)) if h.wanted()? => Some(
            h.start(Serving {
                dir: dir.to_path_buf(),
                chain,
                ledger: ledger.clone(),
                node: node.clone(),
                transport,
                owner,
                stamp_bits,
            })
            .await?,
        ),
        _ => None,
    };
    let _ = online.set(Links {
        node: node.clone(),
        work: Default::default(),
    });
    console::say(&format!(
        "{}  {}",
        console::strong(Tone::Lichen, "Ready"),
        console::paint(
            Tone::Quiet,
            "frith-sdk and frith-miner --node can reach this node now"
        )
    ));
    keep_current(dir, ledger.clone(), node, o.verbose).await;
    Err(fail("the ledger stopped"))
}

/// Sends this wallet's payments that the network had no room for or lost, and drops the
/// records of those it need not follow any more. `followed` is what the last call saw.
async fn resend(
    dir: &Path,
    ledger: &Handle,
    node: &Node,
    synced: bool,
    followed: &mut HashSet<Hash>,
) -> Result<()> {
    let look = ledger.call(|l| (l.record_key(), l.followed(), l.due()));
    let (Some(key), ids, due) = look.await? else {
        return Ok(());
    };
    if followed.iter().any(|id| !ids.contains(id)) {
        book::trim_sending(dir, &key, &ids);
    }
    *followed = ids.into_iter().collect();
    // Without a peer to pass it on, it would later be announced as this node's own.
    if let Some(tx) = due.filter(|_| synced && node.connections() > 0)
        && let Ok(id) = node.submit(tx).await?
        && let Some(record) = ledger.call(move |l| l.went_out(&id)).await?
        && let Err(e) = book::keep_sending(dir, &key, &id, &record)
    {
        eprintln!("the record of payment {} was not saved: {e}", hex(&id));
    }
    Ok(())
}
/// Follows a payment that was just sent, or that waits for room when `sent` is false. The
/// payment is out already, so a record that cannot be kept is told, not a failure.
async fn follow(
    dir: &Path,
    ledger: &Handle,
    tx: Tx,
    to: Option<Vec<(Address, u64)>>,
    sent: bool,
) -> Result<Option<String>> {
    let made = ledger.call(move |l| {
        let id = tx.id(l.chain.chain_id());
        (l.record_key(), id, l.follow(tx, to, sent))
    });
    let (Some(key), id, record) = made.await? else {
        return Ok(None);
    };
    let kept = book::keep_sending(dir, &key, &id, &record);
    Ok(kept.err().map(|e| {
        format!(
            "the record of this payment could not be saved in {}: {e}. If the node stops before \
             a block has the payment, it does not send it again",
            dir.display()
        )
    }))
}

/// Hashes a block of this target takes on average.
fn expected(target: &frith_core::Target) -> String {
    let one = num_bigint::BigUint::from(1u8);
    ((one.clone() << 256usize) / (num_bigint::BigUint::from_bytes_be(target) + one)).to_string()
}
/// Public network figures only: nothing about this node's wallet, peers' addresses or
/// transactions' contents.
async fn explorer(ledger: &Handle, node: &Node) -> Result<String> {
    let mut out = ledger
        .call(|l| {
            let c = &l.chain;
            let (height, tip) = (c.height(), c.tip());
            let first = height.saturating_sub(99).max(1);
            let mut lanes = [0u32; frith_core::params::LANES];
            let mut txs = 0;
            for h in first..=height {
                let Some(id) = c.at(h) else { continue };
                let Some(header) = c.header(&id) else { continue };
                if let Some(blocks) = lanes.get_mut(usize::from(header.lane)) {
                    *blocks += 1;
                }
                txs += c.block(&id).ok().flatten().map_or(0, |b| b.txs.len());
            }
            let time = |h| c.at(h).and_then(|id| c.header(&id)).map_or(0, |x| x.time);
            let spacing = (time(height).saturating_sub(time(first)))
                .checked_div(height - first.min(height))
                .unwrap_or(0);
            let names = ["RandomX", "Argon2id", "Autolykos"];
            let mut text = format!(
                "network {}\nheight {height}\ntip {}\ntip time {}\nchain work {}\nissued {}\nlast {} blocks: {txs} transactions, {spacing} s apart on average\n",
                hex(c.chain_id()),
                hex(&tip),
                time(height),
                c.tip_work().to_str_radix(16),
                coins(c.state.issued()),
                height + 1 - first,
            );
            for (lane, (blocks, next)) in lanes.iter().zip(c.next_targets()).enumerate() {
                text += &format!(
                    "lane {lane} {}: {blocks} blocks, expected hashes per block {}\n",
                    names.get(lane).unwrap_or(&"?"),
                    expected(&next)
                );
            }
            text += &format!("waiting public transactions {}\n", l.public_ids().len());
            text
        })
        .await?;
    let pools = node.pools();
    let active = pools.iter().filter(|(s, _)| *s == Status::Active).count();
    out += &format!(
        "peers connected {}\npublic pools {active} active, {} known\n",
        node.peers(),
        pools.len()
    );
    Ok(out)
}
/// A fee in parts per million, as a percentage.
pub fn percent(ppm: u32) -> String {
    format!("{}.{:04}%", ppm / 10_000, ppm % 10_000)
}
pub(crate) fn scheme(s: mining::Scheme) -> &'static str {
    match s {
        mining::Scheme::PpsPlus => "PPS+",
        mining::Scheme::Pplns => "PPLNS",
        mining::Scheme::Solo => "solo",
    }
}
/// Hashes a second, as miners write them.
pub fn hash_rate(per: f64) -> String {
    match per {
        p if p >= 1e6 => format!("{:.2} MH/s", p / 1e6),
        p if p >= 1e3 => format!("{:.2} kH/s", p / 1e3),
        p => format!("{p:.1} H/s"),
    }
}
/// A short "how long" for listings.
fn span(secs: u64) -> String {
    match secs {
        s if s < 3600 => format!("{} min", s / 60),
        s if s < 2 * 86_400 => format!("{} h", s / 3600),
        s => format!("{} days", s / 86_400),
    }
}
/// Keeps the terminal current: a line per new block once synced, warnings as they
/// change, and the status line. With `verbose`, or without a live terminal, the status is
/// also printed as a line, every minute or every ten minutes.
async fn keep_current(dir: &Path, ledger: Handle, node: Arc<Node>, verbose: bool) {
    let (mut shown, mut warned) = (None::<u64>, String::new());
    let mut followed = HashSet::new();
    let mut printed = Instant::now();
    let every = Duration::from_secs(if verbose { 60 } else { 600 });
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let from = shown.unwrap_or(u64::MAX);
        let figures = ledger
            .call(move |l| {
                let c = &l.chain;
                let time = |h: u64| {
                    c.at(h)
                        .and_then(|id| c.header(&id))
                        .map(|h| (h.lane, h.time))
                };
                let new: Vec<(u64, u8, u64, u64)> = (from.saturating_add(1)..=c.height())
                    .rev()
                    .take(20)
                    .filter_map(|h| {
                        let (lane, t) = time(h)?;
                        let before = time(h.checked_sub(1)?).map_or(0, |p| p.1);
                        Some((h, lane, t, before))
                    })
                    .collect();
                let mut warnings = vec![];
                if c.trouble().is_some() {
                    warnings.push(DISK.to_string());
                }
                if l.pace().recent < SLOW_MINING {
                    warnings.push("Slow mining: payments need more blocks to be final".to_string());
                }
                if let Some(r) = l.rival() {
                    warnings.push(format!("Competing branch above block {}", r.fork));
                }
                if l.cut_off(now()).is_some() {
                    warnings.push("Cut off: no blocks from the wider network".to_string());
                }
                let tip_age = time(c.height()).map_or(0, |(_, t)| now().saturating_sub(t));
                (c.height(), new, warnings.join("\n"), tip_age, l.pool_len())
            })
            .await;
        let Ok((height, new, warnings, tip_age, waiting)) = figures else {
            return;
        };
        let synced = node.synced().await;
        if resend(dir, &ledger, &node, synced, &mut followed)
            .await
            .is_err()
        {
            return;
        }
        // Blocks are shown once synced; catching up, only the status line moves.
        if synced && shown.is_some() {
            for (h, lane, t, before) in new.iter().rev() {
                console::say(&format!(
                    "{}  {:<9}  {}",
                    console::strong(Tone::Lichen, &format!("block {h}")),
                    lane_name(*lane),
                    console::paint(
                        Tone::Quiet,
                        &format!(
                            "{} after {}",
                            console::span(t.saturating_sub(*before)),
                            h - 1
                        )
                    ),
                ));
            }
        }
        if synced {
            shown = Some(height);
        }
        // Before syncing, an old tip looks like a cut-off network: warnings wait until synced.
        if synced && warnings != warned {
            for w in warnings.lines().filter(|w| !warned.contains(*w)) {
                console::say(&console::paint(Tone::Ochre, w));
            }
            if warnings.is_empty() {
                console::say(&console::paint(Tone::Quiet, "No warnings now"));
            }
            warned = warnings;
        }
        let peers = match node.peers() {
            1 => "1 peer".to_string(),
            n => format!("{n} peers"),
        };
        let mut status = match (synced, node.peers()) {
            (_, 0) => format!("Looking for other nodes, at block {height}"),
            (true, _) => format!(
                "Up to date at block {height}   {peers}   last block {} ago",
                console::span(tip_age)
            ),
            (false, _) => format!("Catching up, block {height}   {peers}"),
        };
        if waiting > 0 {
            status += &format!("   {waiting} waiting");
        }
        console::footer(&status);
        if (verbose || !console::live()) && printed.elapsed() >= every {
            printed = Instant::now();
            let extra = match verbose {
                true => format!(
                    "   links {}   known {}",
                    node.connections(),
                    node.known_peers()
                ),
                false => String::new(),
            };
            console::say(&console::paint(Tone::Quiet, &format!("{status}{extra}")));
        }
    }
}
const DISK: &str = "Cannot save blocks: check free space and the disk";
/// What a control key may do. Each level includes the ones before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    /// Status, public data and mining work: for monitoring and miners.
    Read,
    /// Also pays.
    Wallet,
    /// Also moves block files in and out of the node.
    Admin,
}
/// Key files, strongest first. A tool given only `control-read.seed` cannot spend.
const CONTROL_KEYS: [(&str, Role); 3] = [
    ("control.seed", Role::Admin),
    ("control-wallet.seed", Role::Wallet),
    ("control-read.seed", Role::Read),
];
fn required(line: &str) -> Role {
    let mut words = line.split_whitespace().skip_while(|w| *w == "json");
    match words.next() {
        Some(
            "pay" | "pay-many" | "faster" | "confirm" | "join" | "request" | "submit" | "release"
            | "signed" | "publish" | "address" | "origin",
        ) => Role::Wallet,
        Some(
            "status" | "pools" | "explorer" | "received" | "sent" | "sending" | "validate"
            | "seeds" | "chain" | "block" | "account" | "mempool" | "work" | "mined",
        ) => Role::Read,
        _ => Role::Admin,
    }
}
/// Commands with a JSON form, for an exchange's own systems on the same computer.
const JSON_COMMANDS: [&str; 23] = [
    "release", "status", "pools", "received", "sent", "sending", "validate", "block", "pay",
    "pay-many", "faster", "confirm", "join", "account", "mempool", "request", "signed", "submit",
    "publish", "address", "origin", "work", "mined",
];
/// Optional `control-wallet.limit`: `COINS HOURS`, the most the wallet control key may pay
/// out in any such span, fees included. Payments count when they are prepared.
const WALLET_LIMIT: &str = "control-wallet.limit";
/// What counts towards the limit, as lines of `TIME AMOUNT`, so a restart does not forget it.
const WALLET_SPENT: &str = "control-wallet.spent";
struct Limit {
    most: u64,
    /// In seconds.
    span: u64,
    spent: VecDeque<(u64, u64)>,
    file: PathBuf,
}
impl Limit {
    fn read(dir: &Path) -> Result<Option<Self>> {
        let read = |name: &str| match std::fs::read_to_string(dir.join(name)) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(fail(format!("{name} cannot be read: {e}"))),
        };
        let Some(text) = read(WALLET_LIMIT)? else {
            return Ok(None);
        };
        let entry = |l: &str| {
            let (at, cost) = l.split_once(' ')?;
            Some((at.parse().ok()?, cost.parse().ok()?))
        };
        let spent = read(WALLET_SPENT)?.unwrap_or_default();
        let spent = spent.lines().map(entry).collect::<Option<_>>();
        let spent = spent.ok_or_else(|| {
            fail(format!(
                "{WALLET_SPENT} is damaged; without it the limit counts from zero"
            ))
        })?;
        let bad = || fail(format!("{WALLET_LIMIT} holds COINS HOURS, such as 50 24"));
        let [coins, hours] = text.split_whitespace().collect::<Vec<_>>()[..] else {
            return Err(bad());
        };
        let hours = hours.parse::<u64>().ok().filter(|h| *h > 0);
        let span = hours.and_then(|h| h.checked_mul(3600)).ok_or_else(bad)?;
        Ok(Some(Self {
            most: amount(coins).map_err(|_| bad())?,
            span,
            spent,
            file: dir.join(WALLET_SPENT),
        }))
    }
    /// What `line` would pay out, with the network's fees where it names none.
    fn cost(line: &str, fees: &Fees) -> Result<u64> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (words, fee) = named_fee(&words)?;
        let fee = fee.unwrap_or(fees.fee);
        let sum = |pairs: &[&str]| {
            pairs
                .chunks(2)
                .filter_map(|p| p.get(1))
                .try_fold(0u64, |s, v| amount(v).map(|v| s.saturating_add(v)))
        };
        let paid = match words {
            ["pay", _, v] => amount(v)?,
            ["pay-many", list @ ..] => sum(list)?,
            ["publish"] => return Ok(fees.publish),
            // What it pays was counted with the first; a dearer fee each time was not.
            ["faster", _] => return Ok(fees.faster),
            ["join", _] => return Ok(fees.fee.saturating_mul(JOINS as u64)),
            _ => return Ok(0),
        };
        Ok(paid.saturating_add(fee))
    }
    fn take(&mut self, cost: u64) -> Result<()> {
        let now = now();
        self.spent
            .retain(|(at, _)| at.saturating_add(self.span) > now);
        let used = self.spent.iter().fold(0u64, |s, e| s.saturating_add(e.1));
        if used.saturating_add(cost) > self.most {
            return Err(fail(format!(
                "over this control key's limit: {} of {} already paid in the last {} hours",
                coins(used),
                coins(self.most),
                self.span / 3600
            )));
        }
        if cost > 0 {
            self.spent.push_back((now, cost));
            let lines = self.spent.iter().map(|(at, v)| format!("{at} {v}\n"));
            replace(&self.file, lines.collect::<String>().as_bytes())
                .map_err(|e| fail(format!("{WALLET_SPENT} cannot be written: {e}")))?;
        }
        Ok(())
    }
}
/// Local commands served at a time, and how long a program may take to prove its key.
const CONTROL_LINKS: usize = 32;
const CONTROL_OPEN: Duration = Duration::from_secs(10);
/// Local control over the same encrypted channel, limited to holders of the control keys.
/// Commands run side by side on this one task, so only an `await` can interleave them.
/// `network` runs beside them, and its end ends the node.
async fn control(
    dir: &Path,
    chain: &Hash,
    ledger: &Handle,
    online: &Online,
    beside: Option<&dyn Beside>,
    network: impl Future<Output = Result<()>>,
) -> Result<()> {
    let me = Identity::from_seed(&stored_seed(&dir.join("control.seed"))?);
    let mut roles = vec![(me.id(), Role::Admin)];
    for (file, role) in &CONTROL_KEYS[1..] {
        roles.push((
            Identity::from_seed(&stored_seed(&dir.join(file))?).id(),
            *role,
        ));
    }
    let held = Holding::default();
    let limit = std::sync::Mutex::new(Limit::read(dir)?);
    let mut listener = Transport::Loopback.listen("control").await?;
    let at = PeerAddr {
        host: listener.host.clone(),
        port: listener.port,
        id: me.id(),
    };
    std::fs::write(dir.join("control.txt"), at.to_string())?;
    tokio::pin!(network);
    let serve = |stream| {
        let (me, roles, held, limit) = (&me, &roles, &held, &limit);
        async move {
            let opened = channel::accept(stream, chain, me);
            let opened = tokio::time::timeout(CONTROL_OPEN, opened).await;
            let (mut rx, mut tx, peer) = opened.map_err(fail)??;
            let role = roles.iter().find(|(id, _)| Some(*id) == peer).map(|r| r.1);
            let role = role.ok_or_else(|| fail("control access denied"))?;
            let line = String::from_utf8(rx.receive().await?).map_err(fail)?;
            let (json, line) = match line.strip_prefix("json ") {
                Some(rest) => (true, rest.to_string()),
                None => (false, line),
            };
            let costs = match role {
                Role::Wallet => {
                    let line = line.clone();
                    ledger.call(move |l| Fees::now(l, &line)).await?
                }
                _ => Fees::default(),
            };
            let limited = match (role, limit.lock().expect("limit").as_mut()) {
                (Role::Wallet, Some(l)) => Limit::cost(&line, &costs).and_then(|c| l.take(c)).err(),
                _ => None,
            };
            if let Some(e) = limited {
                let reply = match json {
                    true => json!({ "error": e.to_string() }).to_string(),
                    false => format!("error: {e}"),
                };
                return tx.send(reply.as_bytes()).await;
            }
            if let Some((program, _)) =
                extra(beside, &line).filter(|(_, e)| !e.changes || role >= Role::Wallet)
            {
                let words = line.split_whitespace().map(String::from).collect();
                let reply = match program.command(words).await {
                    Ok(v) if json => v.to_string(),
                    Ok(v) => serde_json::to_string_pretty(&v)?,
                    Err(e) if json => json!({ "error": e.to_string() }).to_string(),
                    Err(e) => format!("error: {e}"),
                };
                return tx.send(reply.as_bytes()).await;
            }
            let reply = match required(&line) <= role {
                true if json => {
                    let word = line.split_whitespace().next().unwrap_or_default();
                    let answer = match JSON_COMMANDS.contains(&word) {
                        true => command(&line, true, dir, held, ledger, online).await,
                        false => Err(fail(format!("{word} has no JSON form"))),
                    };
                    match answer {
                        Ok(text) => text,
                        Err(e) => json!({ "error": e.to_string() }).to_string(),
                    }
                }
                true => match command(&line, false, dir, held, ledger, online).await {
                    Ok(text) => text,
                    Err(e) => format!("error: {e}"),
                },
                // Only the command word: the rest can carry a file password.
                false => format!(
                    "error: this control key may not run {}",
                    line.split_whitespace().next().unwrap_or("that")
                ),
            };
            tx.send(reply.as_bytes()).await
        }
    };
    let mut open = FuturesUnordered::new();
    loop {
        tokio::select! {
            end = &mut network => return end,
            stream = listener.next(), if open.len() < CONTROL_LINKS => match stream {
                Some(s) => open.push(tokio::time::timeout(Duration::from_secs(60), serve(s))),
                None => return Ok(()),
            },
            Some(_) = open.next(), if !open.is_empty() => {}
        }
    }
}
/// Payments shown to the wallet's owner and waiting for their confirmation.
type Holding = std::sync::Mutex<HashMap<String, Held>>;
struct Held {
    tx: Tx,
    to: Vec<(Address, u64)>,
    at: Instant,
}
const HOLD: Duration = Duration::from_secs(600);

fn hold(held: &Holding, tx: Tx, to: Vec<(Address, u64)>) -> String {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("operating system randomness");
    let code = hex(&b);
    let mut map = held.lock().expect("held payments");
    map.retain(|_, h| h.at.elapsed() < HOLD);
    if map.len() >= 16 {
        map.clear();
    }
    let at = Instant::now();
    map.insert(code.clone(), Held { tx, to, at });
    code
}

/// The part of a preview that is the same for every kind of payment.
fn recipient(dir: &Path, key: Option<&frith_core::crypto::Key>, to: &Address) -> String {
    let text = to.to_string();
    let seen = key.map(|k| book::assess(dir, k, &text));
    let (note, warning) = match seen {
        Some(book::Seen::Before(n)) => (format!("paid {n} time(s) before"), String::new()),
        Some(book::Seen::Lookalike(old)) => (
            "NEVER PAID BEFORE".into(),
            format!(
                "\nWARNING  this address looks like {old}, which you have paid before, but it is \
                 a different address. Lookalike addresses are a common theft: check the whole \
                 address with the recipient before confirming."
            ),
        ),
        _ => ("first payment to this address".into(), String::new()),
    };
    format!(
        "to        {}  ({note})\n          short form {}{warning}",
        book::short(&text),
        to.short()
    )
}

/// What a held payment does.
enum Request {
    Pay(Vec<(Address, u64)>, u64),
    Publish(u64),
    /// Makes a payment that no block has yet again, at a higher fee.
    Faster(Hash),
}
/// Payments that may wait in the wallet for room in the network; each is half a megabyte.
const MAX_WAITING: usize = 60;
/// Builds the transaction, runs every rule a node would, and holds it for confirmation.
async fn preview(
    dir: &Path,
    held: &Holding,
    ledger: &Handle,
    request: Request,
    json: bool,
) -> Result<String> {
    let publishing = matches!(request, Request::Publish(_));
    let replaces = match request {
        Request::Faster(id) => Some(id),
        _ => None,
    };
    struct Facts {
        id: Hash,
        spendable: u64,
        key: Option<frith_core::crypto::Key>,
        network: String,
        ahead: usize,
        next: u64,
        waiting: usize,
    }
    let (built, facts) = ledger
        .call(move |l| {
            let built = match request {
                Request::Pay(to, fee) => l.create_many(&to, fee).map(|tx| (tx, to)),
                Request::Publish(fee) => l.create_publish(fee).map(|tx| (tx, vec![])),
                Request::Faster(id) => l.faster(&id),
            };
            let built = built.map(|(tx, to)| {
                let check = l.trial(&tx);
                (tx, to, check)
            });
            let tx = built.as_ref().ok().map(|b| &b.0);
            let id = tx.map_or(Hash::ZERO, |tx| tx.id(l.chain.chain_id()));
            let held = |s: &&Sending| s.progress == Progress::Held;
            let facts = Facts {
                id,
                spendable: l.balance().0,
                key: l.record_key(),
                network: l.chain.params().name.to_string(),
                ahead: tx.map_or(0, |tx| l.ahead(&id, tx.fee)),
                next: l.next_fee(),
                waiting: l.sending().iter().filter(held).count(),
            };
            (built, facts)
        })
        .await?;
    let (tx, paid, check) = built.map_err(|e| match (e, replaces) {
        (wallet_keys::Error::Unknown, Some(_)) => {
            fail("no payment of this wallet waits under that id, or it was signed elsewhere")
        }
        (e, _) => fail(e.to_string()),
    })?;
    let Facts {
        id,
        spendable,
        key,
        network,
        ahead,
        next,
        ..
    } = facts;
    let full = check == Err(Rejected::Full);
    match check {
        Ok(()) => {}
        Err(Rejected::Full) if facts.waiting < MAX_WAITING => {}
        Err(Rejected::Full) => {
            return Err(fail(format!(
                "the network is full and {MAX_WAITING} payments wait here already; offer a fee \
                 of {} or try later",
                coins(next)
            )));
        }
        Err(Rejected::Unwanted) => {
            return Err(fail(
                "a node would not take this now: it conflicts with another payment; try again",
            ));
        }
        Err(Rejected::Invalid(e)) => return Err(fail(format!("would be rejected: {e:?}"))),
    }
    let total: u64 = paid.iter().map(|(_, v)| *v).sum();
    let tells_exchange = paid.iter().any(|(a, v)| a.exchange && *v > 0);
    let code = hold(held, tx.clone(), paid.clone());
    if json {
        let to: Vec<Value> = paid
            .iter()
            .map(|(a, v)| {
                let text = a.to_string();
                let seen = key.as_ref().map(|k| book::assess(dir, k, &text));
                let (times, like) = match seen {
                    Some(book::Seen::Before(n)) => (n, None),
                    Some(book::Seen::Lookalike(old)) => (0, Some(old)),
                    _ => (0, None),
                };
                json!({
                    "address": text, "short": a.short().to_string(), "amount": v,
                    "exchange": a.exchange, "paid_before": times, "looks_like": like,
                })
            })
            .collect();
        return Ok(json!({
            "code": code, "id": hex(&id), "to": to, "fee": tx.fee, "total": total + tx.fee,
            "replaces": replaces.map(|i| hex(&i)), "blocks_before": ahead, "next_fee": next,
            "waits_for_room": full,
            "spendable": spendable, "outputs": tx.outputs.len(), "tells_exchange_sender": tells_exchange,
            "network": network,
        })
        .to_string());
    }
    let who: Vec<String> = paid
        .iter()
        .map(|(a, v)| {
            let who = recipient(dir, key.as_ref(), a);
            format!("{who}\n          {}", coins(*v))
        })
        .collect();
    let what = match publishing {
        true => format!(
            "publishes this wallet's address, so payers can use its short form\n\
             short     {}\nfee       {}",
            key_short(dir),
            coins(tx.fee)
        ),
        false => format!(
            "fee       {}\ntotal     {} of {} spendable",
            coins(tx.fee),
            coins(total + tx.fee),
            coins(spendable)
        ),
    };
    let notice = match tells_exchange {
        true => {
            "\nexchange  this pays an exchange address: that exchange, and nobody else, will \
                 learn that this wallet sent it. Other payments stay private"
        }
        false => "",
    };
    let queue = match (ahead, full) {
        (0, false) => String::new(),
        (_, false) => format!("\nqueue     about {ahead} blocks of others offer as much or more"),
        (_, true) => {
            "\nqueue     the network is full: this waits in the wallet until there is room".into()
        }
    };
    let queue = match next > tx.fee && !queue.is_empty() {
        true => format!("{queue}; a fee of {} goes first", coins(next)),
        false => queue,
    };
    let instead = match replaces {
        Some(i) => format!("\nreplaces  {}, so only one of the two can count", hex(&i)),
        None => String::new(),
    };
    Ok(format!(
        "Payment preview: nothing has been sent.\n{}\n{what}{queue}{instead}{notice}\nnetwork   {network}\n\
         final     once sent it cannot be called back\n\
         checked   passes every rule a node applies today\n\
         Ask the recipient to read you the start and end of their address and compare.\n\
         To send:  confirm {code}   (expires in 10 minutes)",
        who.join("\n"),
    ))
}
/// The short form of this wallet's address, from `address.txt`.
fn key_short(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("address.txt"))
        .ok()
        .and_then(|a| a.parse::<Address>().ok())
        .map_or("unknown".into(), |a| a.short().to_string())
}
/// Replaces short addresses with the full addresses published under them.
async fn expand(line: &str, ledger: &Handle) -> Result<String> {
    let mut out = vec![];
    for w in line.split_whitespace() {
        let Ok(short) = w.parse::<Short>() else {
            out.push(w.to_string());
            continue;
        };
        let id = short.id;
        let full = ledger.call(move |l| l.lookup(&id)).await?;
        let full = full.and_then(|f| short.resolve(&f).ok()).ok_or_else(|| {
            fail(format!(
                "{w} is not published yet: its owner publishes it once with ctl DIR publish"
            ))
        })?;
        out.push(full.to_string());
    }
    Ok(out.join(" "))
}
/// The decimal form of a payment reference.
fn reference(r: &[u8; 8]) -> u64 {
    u64::from_be_bytes(*r)
}
fn origin_json(o: &Origin) -> Value {
    json!({
        "tx": (!o.reward).then(|| hex(&o.tx)),
        "index": (!o.reward).then_some(o.index),
        "reference": reference(&o.reference),
        "sender": o.sender.map(|s| hex(&s)),
        "from_exchange_wallet": o.exchange_wallet,
        "kind": kind(o),
        "address_index": o.address,
    })
}
/// A note's name for exchanges: its paying transaction and output, or its tree position
/// for rewards and allocations, which have no transaction.
fn coin(o: &Origin, position: u32) -> String {
    match o.reward {
        true => format!("note-{position}"),
        false => format!("{}:{}", hex(&o.tx), o.index),
    }
}
fn receipt_json(r: &crate::ledger::Receipt) -> Value {
    let mut v = origin_json(&r.origin);
    let extra = json!({
        "amount": r.value, "height": r.height, "depth": r.depth, "advised_depth": r.advised,
        "final": r.settled(), "held_by_competing_branch": r.held, "spent": r.spent,
    });
    if let (Value::Object(a), Value::Object(b)) = (&mut v, extra) {
        a.extend(b);
    }
    v
}
fn kind(o: &Origin) -> &'static str {
    match (o.reward, o.own) {
        (true, _) => "reward",
        (false, true) => "change",
        (false, false) => "deposit",
    }
}
/// What things cost now.
#[derive(Default)]
struct Fees {
    least: u64,
    /// What a payment offers unless its command names a fee.
    fee: u64,
    /// What leads the queue.
    next: u64,
    publish: u64,
    /// For the payment that a `faster` command names.
    faster: u64,
}
impl Fees {
    fn now(l: &crate::ledger::Ledger, line: &str) -> Self {
        let least = l.chain.params().min_fee;
        let fee = l.suggested_fee();
        // Split as [`command`] splits it, or a spaced one would count as free.
        let again = match line.split_whitespace().collect::<Vec<_>>()[..] {
            ["faster", id] => unhex(id).ok(),
            _ => None,
        };
        Self {
            least,
            fee,
            next: l.next_fee(),
            publish: fee.max(least.saturating_mul(PUBLISH_FEES)),
            faster: again.map_or(0, |id| l.faster_fee(&id).unwrap_or(0)),
        }
    }
    /// The fee for a payment that asks for `named`. Far more than what leads the queue is
    /// taken for a slip.
    fn pick(&self, named: Option<u64>) -> Result<u64> {
        let most = self.next.saturating_mul(FEE_SLIP);
        match named {
            None => Ok(self.fee),
            Some(f) if f < self.least => {
                Err(fail(format!("the fee is at least {}", coins(self.least))))
            }
            Some(f) if f > most => Err(fail(format!(
                "{} leads the queue now; a fee over {} looks like a mistake",
                coins(self.next),
                coins(most)
            ))),
            Some(f) => Ok(f),
        }
    }
}
/// A fee this many times above what leads the queue is refused.
const FEE_SLIP: u64 = 10;
/// Splits `fee COINS` off the end of a command.
fn named_fee<'a, 'b>(words: &'a [&'b str]) -> Result<(&'a [&'b str], Option<u64>)> {
    match words {
        [rest @ .., "fee", f] => Ok((rest, Some(amount(f)?))),
        _ => Ok((words, None)),
    }
}
async fn command(
    line: &str,
    json: bool,
    dir: &Path,
    held: &Holding,
    ledger: &Handle,
    online: &Online,
) -> Result<String> {
    let wallet = |e: frith_core::wallet::Error| fail(e.to_string());
    if let ["validate", text] = line.split_whitespace().collect::<Vec<_>>()[..]
        && let Ok(short) = text.parse::<Short>()
    {
        let id = short.id;
        let full = ledger.call(move |l| l.lookup(&id)).await?;
        let full = full.and_then(|f| short.resolve(&f).ok());
        let r = short.reference.as_ref().map(reference);
        if json {
            return Ok(json!({
                "valid": full.is_some(), "short": true, "published": full.is_some(),
                "exchange": short.exchange, "reference": r,
                "address": full.map(|a| a.to_string()),
            })
            .to_string());
        }
        return Ok(match full {
            Some(_) => format!(
                "valid short {} address, published, reference {}",
                if short.exchange {
                    "exchange"
                } else {
                    "ordinary"
                },
                r.map_or("none".into(), |r| r.to_string())
            ),
            None => {
                "well-formed short address, but not published: payments to it would fail".into()
            }
        });
    }
    let line = &expand(line, ledger).await?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let costs = ledger.call(|l| Fees::now(l, "")).await?;
    let tx = match words[..] {
        ["status"] => {
            let (height, tip, work, issued, (spendable, waiting), lanes, warning) = ledger
                .call(|l| {
                    let c = &l.chain;
                    let issued = c.state.issued();
                    let work = c.tip_work().to_str_radix(16);
                    // Blocks by lane over the last 100.
                    let mut lanes = [0u32; frith_core::params::LANES];
                    for h in c.height().saturating_sub(99).max(1)..=c.height() {
                        let lane = c.at(h).and_then(|id| c.header(&id)).map(|h| h.lane);
                        if let Some(n) = lane.and_then(|l| lanes.get_mut(usize::from(l))) {
                            *n += 1;
                        }
                    }
                    let lanes = lanes.map(|n| n.to_string()).join(" ");
                    let warning = l.cut_off(now()).map_or(String::new(), |w| {
                        format!(
                            "\nWARNING cut off: {} blocks in the last 6 hours where about {} \
                             were expected, so this node may be on a small part of a split \
                             network. {} received since height {} could be reversed when the \
                             network rejoins; do not treat it as final",
                            w.seen,
                            w.expected,
                            coins(w.at_risk),
                            w.from
                        )
                    });
                    let warning = match c.trouble() {
                        Some(e) => format!("{warning}\nWARNING {DISK}: {e}"),
                        None => warning,
                    };
                    let pace = l.pace();
                    let warning = match pace.recent < SLOW_MINING {
                        true => format!(
                            "{warning}\nWARNING slow mining: recent blocks carry {:.0}% of the \
                             usual work, so rewriting them is cheaper; payments now need more \
                             blocks to be final, and received counts them",
                            pace.recent * 100.0
                        ),
                        false => warning,
                    };
                    let warning = match l.rival() {
                        Some(r) => format!(
                            "{warning}\nWARNING competing branch: {} blocks forked above height \
                             {}; payments received above it are not final until it has been \
                             gone for 6 hours",
                            r.length, r.fork
                        ),
                        None => warning,
                    };
                    let facts = (
                        c.params().name.to_string(),
                        c.at(0).map(|g| hex(&g)).unwrap_or_default(),
                        c.header(&c.tip()).map_or(0, |h| h.time),
                        c.params().min_fee,
                    );
                    (c.height(), c.tip(), work, issued, l.balance(), lanes, (warning, facts))
                })
                .await?;
            let (warning, (network, genesis, tip_time, min_fee)) = warning;
            let links = online.get();
            let (mut synced, mut peers, mut routes, mut light) = ("no", 0, 0, false);
            if let Some(Links { node, .. }) = links {
                synced = if node.synced().await { "yes" } else { "no" };
                (peers, routes, light) = (node.peers(), node.connections(), node.light());
            }
            let more = ledger.call(|l| {
                let trade = l.secrets().filter(|s| s.is_exchange());
                let records = trade.map(Secrets::record_key);
                (l.can_sign(), l.chain.pruned(), l.moving(), records)
            });
            let (can_sign, pruned, moving, records) = more.await?;
            let exchange = records.is_some();
            let to = records.and_then(|k| book::exchange(dir, &k));
            let blocks = links.map_or(0, |l| l.work.lock().expect("work").found);
            let has_wallet = ledger.call(|l| l.secrets().is_some()).await?;
            if json {
                let lanes: Vec<u32> = lanes.split(' ').filter_map(|n| n.parse().ok()).collect();
                let warnings: Vec<&str> = warning.lines().filter(|l| !l.is_empty()).collect();
                return Ok(json!({
                    "synced": synced == "yes", "height": height, "tip": hex(&tip), "work": work,
                    "issued": issued, "online": links.is_some(), "peers": peers, "routes": routes,
                    "spendable": spendable, "maturing": waiting, "moving": moving,
                    "wallet": has_wallet, "blocks_found": blocks, "lanes_last_100": lanes,
                    "warnings": warnings, "network": network, "genesis": genesis,
                    "tip_time": tip_time, "min_fee": min_fee, "suggested_fee": costs.fee,
                    "next_fee": costs.next, "can_sign": can_sign,
                    "light": light, "blocks_without_proofs": pruned,
                    "exchange_wallet": exchange,
                    "exchange": to.map(|a| json!({
                        "address": a.short().to_string(), "customer": customer(&a),
                    })),
                })
                .to_string());
            }
            return Ok(format!(
                "synced {synced}\nheight {height}\ntip {}\nwork {work}\nissued {}\npeers {}\nroutes {}{}\nblocks found {blocks}\n\
                 last 100 blocks by lane (RandomX Argon2id Autolykos) {lanes}{}{warning}",
                hex(&tip),
                coins(issued),
                peers,
                routes,
                match has_wallet {
                    true => format!("\nspendable {}\nmaturing {}", coins(spendable), coins(waiting)),
                    false => String::new(),
                },
                match exchange {
                    true => "\nexchange wallet: exchanges it pays see who paid them",
                    false => "",
                },
            ));
        }
        ["pools"] if json => {
            let at = now();
            let list = linked(online)?.node.pools().into_iter().map(|(status, l)| pool_json(status, &l, at));
            return Ok(Value::from(list.collect::<Vec<_>>()).to_string());
        }
        ["pools"] => {
            let at = now();
            let mut out = String::new();
            for (status, l) in linked(online)?.node.pools() {
                let p = &l.policy;
                let lanes: Vec<String> = l.lanes.iter().map(u8::to_string).collect();
                let when = match status {
                    Status::Active => format!("expires in {}", span(l.expires.saturating_sub(at))),
                    _ => format!("not renewed for {}", span(at.saturating_sub(l.expires))),
                };
                out += &format!(
                    "{status:<8} {:<32} {} fee {} (version {}, since {} ago)\n         lanes {}  height {}  workers {} (self-reported)  {}  {when}\n         {}\n",
                    l.name,
                    scheme(p.terms.scheme),
                    percent(p.terms.fee_ppm),
                    p.version,
                    span(at.saturating_sub(p.from)),
                    lanes.join(" "),
                    l.height,
                    l.workers,
                    l.software,
                    l.pool,
                );
                if let Some(c) = p.next.as_ref().filter(|c| c.from > at) {
                    out += &format!(
                        "         changes in {}: {}\n",
                        span(c.from - at),
                        mining::term_changes(&p.terms, &c.terms).join(", ")
                    );
                }
                for s in l.servers.iter().filter(|s| **s != l.pool) {
                    out += &format!("         {s}\n");
                }
            }
            if out.is_empty() {
                out = "no public pools known yet\n".into();
            }
            return Ok(out);
        }
        ["work", lane, owner, prev] => {
            let lane = lane.parse::<u8>().ok();
            let lane = lane.filter(|l| usize::from(*l) < frith_core::params::LANES);
            let lane = lane.ok_or_else(|| fail("lanes are 0, 1 and 2"))?;
            return give_work(ledger, linked(online)?, lane, unhex(owner)?, unhex(prev)?).await;
        }
        ["mined", header] => {
            let header: Option<Header> = decode(&unhex_bytes(header)?);
            let header = header.ok_or_else(|| fail("not a block header"))?;
            return take_block(ledger, linked(online)?, header).await;
        }
        ["explorer"] => return explorer(ledger, &linked(online)?.node).await,
        ["received", from] => {
            let from: u64 = from.parse().map_err(|_| fail("FROM_HEIGHT is a number"))?;
            let list = ledger.call(move |l| l.received(from)).await?;
            if json {
                return Ok(Value::from(list.iter().map(receipt_json).collect::<Vec<_>>()).to_string());
            }
            if list.is_empty() {
                return Ok(format!("nothing received from height {from} on"));
            }
            let rows = list.iter().map(|r| {
                let o = &r.origin;
                let at = match o.reward {
                    true => "mining reward".to_string(),
                    false => format!("{}:{}", hex(&o.tx), o.index),
                };
                let sender = o.sender.map_or("not told".into(), |s| hex(&s));
                let trade = if o.exchange_wallet { " (exchange wallet)" } else { "" };
                format!(
                    "{} {} at height {}  {at}  reference {}  {}  sender {sender}{trade}  {}",
                    kind(o),
                    coins(r.value),
                    r.height,
                    reference(&o.reference),
                    match r.settled() {
                        true => "final".to_string(),
                        false if r.held => "held: competing branch".to_string(),
                        false => format!("{} of about {} blocks deep", r.depth, r.advised),
                    },
                    if r.spent { "spent" } else { "unspent" },
                )
            });
            return Ok(rows.collect::<Vec<_>>().join("\n"));
        }
        ["sent", from] => {
            let from: u64 = from.parse().map_err(|_| fail("FROM_HEIGHT is a number"))?;
            let list = ledger.call(move |l| l.sent(from)).await?;
            if json {
                let rows = list.iter().map(|s| {
                    json!({
                        "tx": hex(&s.tx), "height": s.height, "amount": s.amount, "fee": s.fee,
                    })
                });
                return Ok(Value::from(rows.collect::<Vec<_>>()).to_string());
            }
            if list.is_empty() {
                return Ok(format!("nothing sent from height {from} on"));
            }
            let rows = list.iter().map(|s| {
                let (amount, fee) = (coins(s.amount), coins(s.fee));
                format!("sent {amount} at height {}  {}  fee {fee}", s.height, hex(&s.tx))
            });
            return Ok(rows.collect::<Vec<_>>().join("\n"));
        }
        ["sending"] => {
            let list = ledger.call(|l| l.sending()).await?;
            let rows = list.iter().map(|s| {
                let (state, blocks) = match s.progress {
                    Progress::Waiting(n) => ("waiting", Some(n)),
                    Progress::Held => ("held", None),
                    Progress::Dropped => ("dropped", None),
                };
                if json {
                    return json!({
                        "tx": hex(&s.id), "amount": s.amount, "fee": s.fee, "time": s.time,
                        "publishes": s.publishes, "state": state, "blocks_before": blocks,
                    });
                }
                let what = match (s.publishes, s.amount) {
                    (true, _) => "this wallet's address".into(),
                    (_, Some(v)) => coins(v),
                    _ => "a payment signed elsewhere".into(),
                };
                let state = match (state, blocks) {
                    (_, Some(0)) => "waiting for the next block".into(),
                    (_, Some(n)) => format!("waiting, about {n} blocks of others first"),
                    ("held", _) => "waiting for room in the network".into(),
                    _ => "not sent: no block took it, and its coins are back".to_string(),
                };
                Value::from(format!("{what}  {}  fee {}  {state}", hex(&s.id), coins(s.fee)))
            });
            let rows: Vec<Value> = rows.collect();
            return Ok(match (json, rows.is_empty()) {
                (true, _) => Value::from(rows).to_string(),
                (_, true) => "nothing is waiting for a block".into(),
                _ => rows.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n"),
            });
        }
        ["validate", text] => {
            let answer = text.parse::<Address>();
            if json {
                return Ok(match answer {
                    Ok(a) => json!({
                        "valid": true, "exchange": a.exchange,
                        "reference": a.reference.as_ref().map(reference),
                    }),
                    Err(_) => json!({ "valid": false }),
                }
                .to_string());
            }
            return Ok(match answer {
                Ok(a) => format!(
                    "valid {} address, reference {}",
                    if a.exchange { "exchange" } else { "ordinary" },
                    a.reference.as_ref().map_or("none".into(), |r| reference(r).to_string())
                ),
                Err(_) => "not a valid Frith address".into(),
            });
        }
        ["seeds"] => {
            let seeds = linked(online)?.node.seeds(8).into_iter().map(|p| p.to_string());
            return Ok(seeds.collect::<Vec<_>>().join("\n"));
        }
        ["address", "new"] if ledger.call(|l| l.secrets().is_some_and(Secrets::is_exchange)).await? => {
            return Err(fail(
                "an exchange wallet keeps one address; use another wallet for private payments",
            ));
        }
        ["address", "new"] => {
            let issued = ledger.call(|l| -> Option<(u32, Address)> {
                let n = l.address_count();
                if l.use_addresses(n + 1, false).ok()? <= n {
                    return None;
                }
                Some((n, l.address_at(n)?))
            });
            let (index, address) = issued
                .await?
                .ok_or_else(|| fail("every receiving address is in use"))?;
            std::fs::write(dir.join(ADDRESSES), (index + 1).to_string())?;
            return Ok(match json {
                true => json!({ "index": index, "address": address.to_string() }).to_string(),
                false => format!("{address}\nreceiving address {index}; earlier ones keep working"),
            });
        }
        ["address", n] => {
            let n: u32 = n.parse().map_err(|_| fail("address new | address NUMBER"))?;
            let a = ledger.call(move |l| l.address_at(n)).await?;
            return a
                .map(|a| a.to_string())
                .ok_or_else(|| fail("that receiving address is not in use; see address new"));
        }
        ["origin", id] => {
            let id = unhex(id)?;
            let sent = ledger.call(|l| l.sent(0)).await?;
            let found = sent.iter().find(|s| s.tx == id).map(|s| s.height);
            let height = found.ok_or_else(|| fail("no block holds a payment by this wallet with that id"))?;
            let plan = ledger.call(move |l| l.origins(id, height)).await?;
            let plan = plan.map_err(|e| {
                fail(match e {
                    frith_core::wallet::Error::Unknown => {
                        "this wallet did not make that payment".into()
                    }
                    e => format!("{e:?}"),
                })
            })?;
            let bytes = hex(&encode(&plan));
            return Ok(match json {
                true => json!({
                    "plan": bytes, "steps": plan.steps.len(), "complete": plan.complete,
                })
                .to_string(),
                false => bytes,
            });
        }
        ["chain"] => {
            let chain = ledger.call(|l| l.chain.params().chain_id()).await?;
            return Ok(hex(&chain));
        }
        ["export", path, password, from] => {
            let (path, password) = (unhex_text(path)?, unhex_bytes(password)?);
            let from: u64 = from.parse::<u64>().map_err(fail)?.max(1);
            let chain = ledger.call(|l| *l.chain.chain_id()).await?;
            let mut file = carry::Writer::create(Path::new(&path), &chain, &password)?;
            let deadline = Instant::now() + Duration::from_secs(45);
            let mut next = from;
            while Instant::now() < deadline {
                let batch = ledger
                    .call(move |l| {
                        let c = &l.chain;
                        let at = |h| c.at(h).and_then(|id| c.whole_block(&id).ok().flatten());
                        (next..next + 100).map_while(at).map(|b| encode(&b)).collect::<Vec<_>>()
                    })
                    .await?;
                if batch.is_empty() {
                    if ledger.call(move |l| l.chain.height() >= next).await? {
                        return Err(fail(format!(
                            "block {next} no longer has its proofs; export from a full node"
                        )));
                    }
                    break;
                }
                for b in &batch {
                    file.push(b)?;
                }
                next += batch.len() as u64;
            }
            file.finish()?;
            let done = ledger.call(move |l| l.chain.height() < next).await?;
            let rest = match done {
                true => String::new(),
                false => format!("; export again from {next} for the rest"),
            };
            return Ok(format!("exported heights {from} to {}{rest}", next - 1));
        }
        ["import", path, password] => {
            let (path, password) = (unhex_text(path)?, unhex_bytes(password)?);
            let chain = ledger.call(|l| *l.chain.chain_id()).await?;
            let mut file = carry::Reader::open(Path::new(&path), &chain, &password)?;
            let deadline = Instant::now() + Duration::from_secs(45);
            let (mut added, mut known, mut refused, mut finished) = (0, 0, 0, false);
            while Instant::now() < deadline {
                let Some(bytes) = file.next_block()? else {
                    finished = true;
                    break;
                };
                let outcome = ledger
                    .call(move |l| match decode::<Block>(&bytes) {
                        Some(b) => {
                            // The operator chose the file, so its branch may fork at any depth.
                            l.chain.allow(b.header.id());
                            l.submit_block(&b)
                        }
                        None => Err(frith_core::chain::Error::Malformed),
                    })
                    .await?;
                match outcome {
                    Ok(Accepted::Duplicate) => known += 1,
                    Ok(_) => added += 1,
                    Err(_) => refused += 1,
                }
            }
            let rest = match finished {
                true => "",
                false => "; run import again to continue",
            };
            return Ok(format!(
                "{added} blocks added, {known} already known, {refused} refused{rest}"
            ));
        }
        ["block", which] => {
            let wanted = match which.len() {
                96 => Err(unhex(which)?),
                _ => Ok(which
                    .parse::<u64>()
                    .map_err(|_| fail("HEIGHT is a block number or a block id"))?),
            };
            return ledger
                .call(move |l| {
                    let c = &l.chain;
                    let id = match wanted {
                        Ok(height) => c.at(height),
                        // Only blocks on the best chain: a block off it moves no coins.
                        Err(id) => c
                            .header(&id)
                            .filter(|h| c.at(h.height) == Some(id))
                            .map(|_| id),
                    };
                    let id = id.ok_or_else(|| fail("no such block on the best chain"))?;
                    let b = c.block(&id).map_err(|e| fail(format!("{e:?}")))?;
                    // The first block is all header, and nobody sends or stores it.
                    let first = || c.header(&id).filter(|h| h.height == 0).cloned();
                    let first = || {
                        first().map(|header| Block {
                            header,
                            payouts: vec![],
                            txs: vec![],
                        })
                    };
                    let b = b.or_else(first).ok_or_else(|| fail("block not stored"))?;
                    let h = &b.header;
                    let paid: u64 = b.payouts.iter().map(|(_, v)| v).sum();
                    if json {
                        let chain = *c.chain_id();
                        let txs: Vec<Value> = b
                            .txs
                            .iter()
                            .map(|tx| {
                                json!({
                                    "id": hex(&tx.id(&chain)), "fee": tx.fee,
                                    "outputs": tx.outputs.len(),
                                })
                            })
                            .collect();
                        let wallet: Vec<Value> = l
                            .movements(&b)
                            .iter()
                            .map(|m| {
                                let mut v = origin_json(&m.origin);
                                let extra = json!({
                                    "credit": m.credit, "amount": m.value,
                                    "in_tx": m.tx.map(|t| hex(&t)),
                                    "coin": coin(&m.origin, m.position),
                                });
                                if let (Value::Object(a), Value::Object(b)) = (&mut v, extra) {
                                    a.extend(b);
                                }
                                v
                            })
                            .collect();
                        return Ok(json!({
                            "id": hex(&id), "height": h.height, "previous": hex(&h.prev),
                            "time": h.time, "lane": h.lane, "size": frith_core::encode(&b).len(),
                            "reward_and_fees": paid, "transactions": txs, "wallet": wallet,
                        })
                        .to_string());
                    }
                    Ok(format!(
                        "block {}\nheight {}\nprevious {}\ntime {}\nlane {}\nexpected hashes {}\ntransactions {}\nsize {} bytes\nreward and fees {}",
                        hex(&id),
                        h.height,
                        hex(&h.prev),
                        h.time,
                        h.lane,
                        expected(&h.target),
                        b.txs.len(),
                        frith_core::encode(&b).len(),
                        coins(paid),
                    ))
                })
                .await?;
        }
        ["account"] => {
            let a = ledger.call(|l| l.account()).await?;
            let a = a.ok_or_else(|| fail("no wallet in this node"))?;
            let total = a.notes.iter().fold(0u64, |s, n| s.saturating_add(n.1));
            let notes: Vec<Value> = a
                .notes
                .iter()
                .map(|(position, value, o)| json!({ "coin": coin(o, *position), "amount": value }))
                .collect();
            return Ok(json!({
                "address": a.address, "height": a.height, "tip": hex(&a.tip),
                "balance": total, "coins": notes,
            })
            .to_string());
        }
        ["mempool"] => {
            let ids = ledger.call(|l| l.public_pool()).await?;
            let ids: Vec<String> = ids.iter().map(|i| hex(i)).collect();
            return Ok(Value::from(ids).to_string());
        }
        ["pay" | "pay-many", ..] => {
            let (words, fee) = named_fee(&words)?;
            let request = Request::Pay(recipients(words)?, costs.pick(fee)?);
            return preview(dir, held, ledger, request, json).await;
        }
        ["publish"] => {
            let request = Request::Publish(costs.publish);
            return preview(dir, held, ledger, request, json).await;
        }
        ["faster", id] => {
            return preview(dir, held, ledger, Request::Faster(unhex(id)?), json).await;
        }
        ["confirm", code] => {
            // Before the payment is taken out, so the code still works afterwards.
            linked(online)?;
            let entry = held.lock().expect("held payments").remove(code);
            let Some(Held { tx, to, .. }) = entry.filter(|h| h.at.elapsed() < HOLD) else {
                return Err(fail("no payment waits under that code; preview it again"));
            };
            let key = ledger.call(|l| l.record_key()).await?;
            let addresses: Vec<String> = to.iter().map(|(a, _)| a.to_string()).collect();
            let handed = hand_over(dir, ledger, online, tx, Some(to)).await?;
            // The payment is out already, so a full disk is no reason to report it as failed.
            for a in addresses.iter().filter(|_| key.is_some()) {
                let key = key.as_ref().expect("a wallet's key");
                let _ = book::remember(dir, key, a);
                if exchange_address(a).is_ok() {
                    let _ = book::remember_exchange(dir, key, a);
                }
            }
            return Ok(handed_over(handed, json));
        }
        ["join", value] => {
            let (value, fee) = (amount(value)?, costs.fee);
            let groups = ledger.call(move |l| l.apart(value, fee)).await?.map_err(wallet)?;
            let (all, until) = (groups.len(), Instant::now() + JOIN_TIME);
            let (mut sent, mut unsaved) = (vec![], None);
            for notes in groups.into_iter().take(JOINS) {
                if Instant::now() > until {
                    break;
                }
                let made = ledger.call(move |l| l.join(&notes, fee)).await?.map_err(wallet);
                let handed = match made {
                    Ok((tx, to)) => hand_over(dir, ledger, online, tx, Some(vec![to])).await,
                    Err(e) => Err(e),
                };
                match handed {
                    Ok(h) => {
                        sent.push(h.id);
                        unsaved = unsaved.or(h.unsaved);
                        // A full network is no place for more of them.
                        if !h.sent {
                            break;
                        }
                    }
                    Err(e) if sent.is_empty() => return Err(e),
                    Err(_) => break,
                }
            }
            let height = ledger.call(|l| l.chain.height()).await?;
            return Ok(match (json, sent.len()) {
                (true, n) => json!({
                    "sent": sent, "fee": fee, "left": all - n, "height": height,
                    "warning": unsaved,
                })
                .to_string(),
                (_, 0) => "nothing to join: one payment can spend that already".into(),
                (_, n) => format!(
                    "{n} payment(s) to this wallet, each at a fee of {}; once a block has them, \
                     pay, or join again{}",
                    coins(fee),
                    unsaved.map_or(String::new(), |w| format!("\nWARNING {w}"))
                ),
            });
        }
        ["request", ref rest @ ..] => {
            let (rest, fee) = named_fee(rest)?;
            if fee.is_some() && !matches!(rest, ["pay" | "pay-many", ..]) {
                return Err(fail("only pay and pay-many take a fee"));
            }
            let made = match rest {
                ["publish"] => ledger.call(move |l| l.plan_publish(costs.publish)).await?,
                ["faster", id] => {
                    let id = unhex(id)?;
                    ledger.call(move |l| l.plan_faster(&id)).await?
                }
                _ => {
                    let (to, fee) = (recipients(rest)?, costs.pick(fee)?);
                    ledger.call(move |l| l.plan(&to, fee)).await?
                }
            };
            return Ok(request_json(&made.map_err(wallet)?).to_string());
        }
        ["signed", request, data] => {
            let request: wallet_keys::Request =
                decode(&unhex_bytes(request)?).ok_or_else(|| fail("not a payment request"))?;
            let tx: Tx = decode(&unhex_bytes(data)?)
                .ok_or_else(|| fail("not a transaction made by frith-sdk sign"))?;
            let id = ledger.call(move |l| {
                l.is_signed(&request, &tx)
                    .map(|()| tx.id(l.chain.chain_id()))
            });
            let id = hex(&id.await?.map_err(fail)?);
            return Ok(match json {
                true => json!({ "id": id }).to_string(),
                false => format!("{id} is that payment, signed"),
            });
        }
        ["submit", data] => Ok(decode::<Tx>(&unhex_bytes(data)?)
            .ok_or_else(|| fail("not a transaction made by frith-sdk sign"))?),
        ["release"] => {
            let n = ledger.call(|l| l.release()).await?;
            if json {
                return Ok(json!({ "released": n }).to_string());
            }
            return Ok(format!("released {n} planned note(s)"));
        }
        _ => return Err(fail("unknown command")),
    }
    .map_err(wallet)?;
    Ok(handed_over(
        hand_over(dir, ledger, online, tx, None).await?,
        json,
    ))
}
/// Payments that one `join` makes at most, and how long it goes on: each takes a second or
/// more to prove, and the command must answer within a minute.
const JOINS: usize = 20;
const JOIN_TIME: Duration = Duration::from_secs(30);
/// Whom `pay ADDRESS AMOUNT` or `pay-many ADDRESS AMOUNT ...` pays.
fn recipients(words: &[&str]) -> Result<Vec<(Address, u64)>> {
    let list = match words {
        ["pay", list @ ..] if list.len() == 2 => list,
        ["pay-many", list @ ..] if !list.is_empty() && list.len() % 2 == 0 => list,
        _ => {
            return Err(fail(
                "expected pay ADDRESS AMOUNT or pay-many LIST, then fee COINS",
            ));
        }
    };
    if list.len() / 2 >= frith_shield::BATCH {
        let most = frith_shield::BATCH - 1;
        return Err(fail(format!("at most {most} recipients")));
    }
    let pay = |p: &[&str]| {
        let to = p[0].parse::<Address>().map_err(|e| fail(e.to_string()))?;
        Ok((to, amount(p[1])?))
    };
    list.chunks(2).map(pay).collect()
}
/// A payment given to the network.
struct Handed {
    id: String,
    /// False while it waits here for room.
    sent: bool,
    /// Why a restart would forget it, if its record could not be kept.
    unsaved: Option<String>,
}
/// Gives a signed payment to the network and follows it. When the network is full it waits
/// here, and goes out by itself once there is room.
async fn hand_over(
    dir: &Path,
    ledger: &Handle,
    online: &Online,
    tx: Tx,
    to: Option<Vec<(Address, u64)>>,
) -> Result<Handed> {
    let id = {
        let chain = ledger.call(|l| *l.chain.chain_id()).await?;
        hex(&tx.id(&chain))
    };
    let sent = match linked(online)?.node.submit(tx.clone()).await? {
        Ok(_) => true,
        Err(Rejected::Full) => false,
        Err(Rejected::Unwanted) => {
            return Err(fail("conflicts with another payment; preview it again"));
        }
        Err(Rejected::Invalid(e)) => return Err(fail(format!("{e:?}"))),
    };
    let unsaved = follow(dir, ledger, tx, to, sent).await?;
    Ok(Handed { id, sent, unsaved })
}
fn handed_over(h: Handed, json: bool) -> String {
    let Handed { id, sent, unsaved } = h;
    let line = match (json, sent) {
        (true, _) => {
            return json!({ "sent": [id], "waits_for_room": !sent, "warning": unsaved })
                .to_string();
        }
        (_, true) => format!("sent {id}"),
        _ => format!("the network is full: {id} waits here and goes out when there is room"),
    };
    match unsaved {
        Some(w) => format!("{line}\nWARNING {w}"),
        None => line,
    }
}
/// How long a miner that already works on the tip waits for a new one before it is given
/// the same height again, with the transactions that came meanwhile.
const WORK_WAIT: Duration = Duration::from_secs(20);
/// Blocks remembered for miners; each may hold a full block's transactions.
const WORK_KEPT: usize = 16;
/// A node that is catching up gives no work until its chain has stood still this long: it
/// may be alone, or on a network where nobody has mined for a while.
const WORK_STILL: Duration = Duration::from_secs(600);
/// A block for a miner to finish: its header and key, once the tip is no longer `prev`.
async fn give_work(
    ledger: &Handle,
    links: &Links,
    lane: u8,
    owner: Hash,
    prev: Hash,
) -> Result<String> {
    if links.node.address().is_none() {
        return Err(fail("a node run with --client gives no work to miners"));
    }
    let mut events = ledger.events();
    let until = tokio::time::Instant::now() + WORK_WAIT;
    while ledger.call(|l| l.chain.tip()).await? == prev {
        // A missed or unrelated event only means looking at the tip again.
        if tokio::time::timeout_at(until, events.recv()).await.is_err() {
            break;
        }
    }
    let facts = ledger.call(|l| {
        let genesis = l.chain.params().genesis_time;
        (l.chain.tip(), l.chain.height(), genesis)
    });
    let (tip, height, genesis) = facts.await?;
    if now() > genesis + 24 * 3600 && !links.node.synced().await {
        let mut work = links.work.lock().expect("work");
        let (seen, since) = *work.still.get_or_insert((height, Instant::now()));
        if seen != height {
            work.still = Some((height, Instant::now()));
        }
        if seen != height || since.elapsed() < WORK_STILL {
            return Ok(json!({ "catching_up": height }).to_string());
        }
    }
    let answer = |g: &Given| {
        let header = hex(&encode(&g.block.header));
        json!({ "header": header, "seed": hex(&g.seed) }).to_string()
    };
    if let Some(g) = links.work.lock().expect("work").fresh(lane, owner, tip) {
        return Ok(answer(g));
    }
    let made = ledger.call(move |l| l.template(lane, &|r| vec![(owner, r)]));
    let (mut block, seed) = made.await?.map_err(|e| fail(format!("{e:?}")))?;
    block.header.nonce = 0;
    let given = Given {
        at: Instant::now(),
        owner,
        seed,
        block,
    };
    let text = answer(&given);
    links.work.lock().expect("work").keep(given);
    Ok(text)
}
/// Adds a block whose header a miner has finished.
async fn take_block(ledger: &Handle, links: &Links, header: Header) -> Result<String> {
    let height = header.height;
    let block = links.work.lock().expect("work").finish(header);
    let block = block.ok_or_else(|| fail("that work is out of date"))?;
    match ledger.call(move |l| l.submit_block(&block)).await? {
        Ok(Accepted::Best { .. }) => {}
        Ok(_) => return Err(fail("another block came first")),
        Err(e) => return Err(fail(format!("{e:?}"))),
    }
    links.work.lock().expect("work").found += 1;
    let line = format!("Your miner found block {height}");
    console::say(&console::paint(Tone::Lichen, &line));
    Ok(json!({ "height": height }).to_string())
}
/// One pool listing, as the registry holds it.
fn pool_json(status: Status, l: &crate::registry::Listing, at: u64) -> Value {
    let terms = |t: &mining::Terms| {
        json!({
            "fee_ppm": t.fee_ppm, "scheme": format!("{:?}", t.scheme), "window": t.window,
            "operator": hex(&t.operator), "ease": t.ease,
        })
    };
    let next = l.policy.next.as_ref().filter(|c| c.from > at);
    json!({
        "id": hex(&l.pool.id), "address": l.pool.to_string(),
        "servers": l.servers.iter().map(PeerAddr::to_string).collect::<Vec<_>>(),
        "name": l.name, "status": status.to_string(), "lanes": l.lanes,
        "terms": terms(&l.policy.terms), "policy_version": l.policy.version,
        "since": l.policy.from, "expires": l.expires, "height": l.height,
        "workers": l.workers, "software": l.software,
        "next": next.map(|c| json!({ "from": c.from, "terms": terms(&c.terms) })),
    })
}
/// A planned payment, with what it pays, for the machine that will sign it.
fn request_json(r: &wallet_keys::Request) -> Value {
    let to: Vec<Value> = r
        .outputs
        .iter()
        .take(r.outputs.len().saturating_sub(1))
        .map(|(a, v)| {
            let exchange = a.parse::<Address>().is_ok_and(|a| a.exchange);
            json!({ "address": a, "amount": v, "exchange": exchange })
        })
        .collect();
    let spends: u64 = r.inputs.iter().map(|i| i.value).sum();
    json!({
        "request": hex(&encode(r)), "to": to, "fee": r.fee, "spends": spends,
        "change": r.outputs.last().map_or(0, |o| o.1),
    })
}
pub(crate) fn unhex_bytes(s: &str) -> Result<Vec<u8>> {
    frith_core::unhex(s).ok_or_else(|| fail("bad hex"))
}
/// Undoes the hexadecimal form in which file names and passwords travel.
pub fn unhex_text(s: &str) -> Result<String> {
    String::from_utf8(unhex_bytes(s)?).map_err(fail)
}
/// Reads `ADDRESS AMOUNT` lines; blank lines and lines starting with `#` are skipped.
fn payment_file(file: &str) -> Result<Vec<String>> {
    let mut words = vec![];
    let text = std::fs::read_to_string(file).map_err(|e| fail(format!("{file}: {e}")))?;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let [to, value] = line.split_whitespace().collect::<Vec<_>>()[..] else {
            return Err(fail(format!("expected ADDRESS AMOUNT, found: {line}")));
        };
        words.extend([to.to_string(), value.to_string()]);
    }
    Ok(words)
}
async fn ctl(dir: &Path, words: &[String], beside: Option<&dyn Beside>) -> Result<()> {
    let (json, words) = match words {
        [w, rest @ ..] if w == "json" => (true, rest),
        _ => (false, words),
    };
    let mut sent: Vec<String> = json.then(|| "json".to_string()).into_iter().collect();
    if let [w, file, fee @ ..] = words
        && w == "pay-many"
    {
        sent.push(w.clone());
        sent.extend(payment_file(file)?);
        sent.extend(fee.iter().cloned());
        return show(dir, &sent).await;
    }
    // The node's process reads the file, so a large one need not cross the channel.
    if let [w, file, rest @ ..] = words
        && extra(beside, w).is_some_and(|(_, e)| e.file)
    {
        let path = std::path::absolute(file)?;
        let path = path.to_str().ok_or_else(|| fail("path is not text"))?;
        sent.extend([w.clone(), hex(path.as_bytes())]);
        sent.extend(rest.iter().cloned());
        return show(dir, &sent).await;
    }
    if let [w, file, id] = words
        && w == "origin"
    {
        let asked = ["json", w, id].map(String::from);
        let reply: Value = serde_json::from_str(&ask(dir, &asked).await?).map_err(fail)?;
        if let Some(e) = reply["error"].as_str() {
            return Err(fail(e.to_string()));
        }
        let bytes = unhex_bytes(reply["plan"].as_str().unwrap_or_default())?;
        write_new(Path::new(file), &bytes)?;
        let plan: Plan = decode(&bytes).ok_or_else(|| fail("the node's answer makes no sense"))?;
        println!("Followed back, nothing shared: written to {file}. Keep it private.");
        print!("{}", origin_lines(&plan));
        println!("See what an exchange would learn: frith-sdk origin DIR {file} ADDRESS OUT");
        return Ok(());
    }
    // Payments signed elsewhere travel as files.
    if let [w, file, rest @ ..] = words
        && w == "request"
    {
        let mut sent = vec!["json".to_string(), w.clone()];
        match rest {
            [k, list, fee @ ..] if k == "pay-many" => {
                sent.push(k.clone());
                sent.extend(payment_file(list)?);
                sent.extend(fee.iter().cloned());
            }
            _ => sent.extend(rest.iter().cloned()),
        }
        let reply: Value = serde_json::from_str(&ask(dir, &sent).await?).map_err(fail)?;
        if let Some(e) = reply["error"].as_str() {
            return Err(fail(e.to_string()));
        }
        let bytes = unhex_bytes(reply["request"].as_str().unwrap_or_default())?;
        write_new(Path::new(file), &bytes)?;
        if json {
            println!("{reply}");
            return Ok(());
        }
        println!("Planned, not signed: written to {file}.");
        for t in reply["to"].as_array().into_iter().flatten() {
            println!(
                "  pays {} to {}",
                coins(t["amount"].as_u64().unwrap_or(0)),
                t["address"].as_str().unwrap_or_default()
            );
        }
        println!("  fee {}", coins(reply["fee"].as_u64().unwrap_or(0)));
        println!("Sign it where the spend key is: frith-sdk sign DIR {file} SIGNED_FILE");
        return Ok(());
    }
    if let [w, file] = words
        && w == "submit"
    {
        sent.extend([w.clone(), hex(&std::fs::read(file)?)]);
        return show(dir, &sent).await;
    }
    // New and numbered receiving addresses come from the node, which holds the keys.
    if let [w, n] = words
        && w == "address"
        && (n == "new" || n.parse::<u32>().is_ok())
    {
        sent.extend([w.clone(), n.clone()]);
        return show(dir, &sent).await;
    }
    if let [w, form @ ..] = words
        && w == "address"
        && !form.is_empty()
    {
        let a = std::fs::read_to_string(dir.join("address.txt"))?;
        let mut a: Address = a.parse().map_err(|e| fail(format!("{e:?}")))?;
        let mut rest = form;
        let short = rest.first().is_some_and(|w| w == "short");
        if short {
            rest = &rest[1..];
        }
        if let [w, more @ ..] = rest
            && w == "exchange"
        {
            a.exchange = true;
            rest = more;
        }
        match rest {
            [] => {}
            [w, n] if w == "reference" => {
                let n: u64 = n.parse().map_err(|_| fail("a reference is a number"))?;
                a.reference = Some(n.to_be_bytes());
            }
            _ => {
                return Err(fail("address [short] [exchange] [reference NUMBER]"));
            }
        }
        if !short {
            println!("{a}");
            return Ok(());
        }
        let s = a.short().to_string();
        println!("{s}");
        let published = ask(dir, &["validate".to_string(), s]).await;
        if published.is_ok_and(|r| !r.contains("published,")) {
            eprintln!("not published yet: payments to it fail until this wallet sends publish");
        }
        return Ok(());
    }
    // Block files: the path and password travel hex-encoded over the local channel.
    if let [w, file, rest @ ..] = words
        && (w == "export" || w == "import")
        && rest.len() <= usize::from(w == "export")
    {
        let password =
            std::env::var("FRITH_FILE_PASSWORD").map_err(|_| fail("set FRITH_FILE_PASSWORD"))?;
        if password.chars().count() < 10 {
            return Err(fail("FRITH_FILE_PASSWORD needs at least 10 characters"));
        }
        let path = std::path::absolute(file)?;
        let path = path.to_str().ok_or_else(|| fail("path is not text"))?;
        let mut sent = vec![w.clone(), hex(path.as_bytes()), hex(password.as_bytes())];
        if w == "export" {
            sent.push(rest.first().cloned().unwrap_or_else(|| "1".into()));
        }
        return show(dir, &sent).await;
    }
    if matches!(words, [w] if w == "address") {
        println!("{}", std::fs::read_to_string(dir.join("address.txt"))?);
        return Ok(());
    }
    if matches!(words, [w] if w == "owner") {
        let a = std::fs::read_to_string(dir.join("address.txt"))?;
        let a: Address = a.parse().map_err(|e| fail(format!("{e:?}")))?;
        println!("{}", hex(&a.owner));
        return Ok(());
    }
    if matches!(words, [w] if w == "network-file") {
        // A copy for newcomers, carrying the work this node's chain has now and peers
        // this node has reached itself.
        let work = chain_work(dir).await?;
        let seeds = ask(dir, &["seeds".into()]).await?;
        let text = std::fs::read_to_string(dir.join("network.txt"))?;
        let ours = |l: &&str| !l.starts_with("min_work=") && !l.starts_with("seed=");
        for line in text.lines().filter(ours) {
            println!("{line}");
        }
        println!("min_work={work}");
        for s in seeds.lines().filter(|s| !s.is_empty()) {
            println!("seed={s}");
        }
        return Ok(());
    }
    if let [w, key, out] = words
        && w == "manifest"
    {
        let chain = unhex(&ask(dir, &["chain".into()]).await?)?;
        let work = chain_work(dir).await?;
        let seeds = ask(dir, &["seeds".into()]).await?;
        let peers = seeds.lines().filter_map(|s| s.parse().ok()).collect();
        let signer = Identity::from_seed(&stored_seed(Path::new(key))?);
        let m = Manifest::new(chain, work, peers);
        write_new(Path::new(out), m.sign(&signer).as_bytes())?;
        println!(
            "Wrote {out} with {} peers. Nodes trust it when network.txt has:",
            m.peers.len()
        );
        println!("manifest_key={}", hex(&signer.id()));
        println!("Anyone may mirror the file; nodes read it as peers.manifest beside network.txt.");
        return Ok(());
    }
    if let [w, file] = words
        && w == "site"
    {
        let explorer = ask(dir, &["explorer".into()]).await?;
        let pools = ask(dir, &["pools".into()]).await?;
        let network = std::fs::read_to_string(dir.join("network.txt"))?;
        std::fs::write(file, site(names_main(&network), &explorer, &pools))?;
        println!(
            "Wrote {file}. Anyone can host it; it shows only this node's copy of public data."
        );
        return Ok(());
    }
    sent.extend(words.iter().cloned());
    show(dir, &sent).await
}
/// Prints the node's answer, and fails if it is an error.
async fn show(dir: &Path, words: &[String]) -> Result<()> {
    let reply = ask(dir, words).await?;
    if let Some(e) = reply.strip_prefix("error: ") {
        return Err(fail(e.to_string()));
    }
    println!("{reply}");
    match reply.starts_with("{\"error\"") {
        true => Err(fail("command failed")),
        false => Ok(()),
    }
}
/// The node's chain work, in hexadecimal.
async fn chain_work(dir: &Path) -> Result<String> {
    let status = ask(dir, &["status".into()]).await?;
    let work = status.lines().find_map(|l| l.strip_prefix("work "));
    work.map(|w| w.trim().to_string())
        .ok_or_else(|| fail("the node did not report its work"))
}
/// A static page of public network figures and pool listings, for any website to host.
/// The registry lives in the peer network, so losing a site loses nothing else.
fn site(main: bool, explorer: &str, pools: &str) -> String {
    let (title, note) = match main {
        true => ("Frith network", ""),
        false => ("Frith test network", "Test coins have no value. "),
    };
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{title}</title>\n<style>body{{font-family:system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}pre{{background:#f4f4f4;padding:1rem;overflow-x:auto}}</style>\n</head><body>\n<h1>{title}</h1>\n<p>{note}This page is a snapshot from one node's copy of the public pool registry, made at unix time {}. Check any pool address and fee in your own node before mining.</p>\n<h2>Network</h2>\n<pre>{}</pre>\n<h2>Public pools</h2>\n<pre>{}</pre>\n</body></html>\n",
        now(),
        escape(explorer),
        escape(pools)
    )
}
/// Sends one control command to the node whose `control.txt` and key are in `dir`, and
/// returns its answer. Uses the strongest control key present.
pub async fn ask(dir: &Path, words: &[String]) -> Result<String> {
    let stopped = || {
        fail(format!(
            "no running node in {}; start one with frith-node",
            dir.display()
        ))
    };
    let at: PeerAddr = match std::fs::read_to_string(dir.join("control.txt")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(stopped()),
        text => text?.parse()?,
    };
    // The strongest key present; never creates one.
    let key = CONTROL_KEYS
        .iter()
        .map(|(file, _)| dir.join(file))
        .find(|f| f.exists())
        .ok_or_else(|| fail("no control key here"))?;
    let me = Identity::from_seed(&stored_seed(&key)?);
    // Test builds may face a node on either rule set, so they try each chain identity.
    let kinds: &[bool] = if TEST_BUILD { &[false, true] } else { &[false] };
    for &local in kinds {
        let chain = load_params(dir, local)?.chain_id();
        // A node that was killed leaves its control file behind.
        let stream = match Transport::Loopback.dial(&at.host, at.port).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Err(stopped()),
            s => s?,
        };
        let Ok((mut rx, mut tx)) = channel::connect(stream, &chain, &at.id, Some(&me)).await else {
            continue;
        };
        tx.send(words.join(" ").as_bytes()).await?;
        return String::from_utf8(rx.receive().await?).map_err(fail);
    }
    Err(fail("the node did not accept the connection"))
}
/// Recent work below this share of the usual level is reported as slow mining.
const SLOW_MINING: f64 = 0.5;
/// Default port `mesh-client` serves the Mesh API on, at 127.0.0.1.
const MESH_PORT: u16 = 8080;
/// `--port PORT` and `--local`, in any order.
fn mesh_options(words: &[&str]) -> Result<(u16, bool)> {
    let (mut port, mut local) = (MESH_PORT, false);
    let mut i = 0;
    while i < words.len() {
        match words[i] {
            "--port" => {
                port = words
                    .get(i + 1)
                    .and_then(|p| p.parse().ok())
                    .ok_or_else(|| fail("--port takes a number"))?;
                i += 1;
            }
            "--local" if TEST_BUILD => local = true,
            other => return Err(fail(format!("unknown option {other}"))),
        }
        i += 1;
    }
    Ok((port, local))
}
/// `network.txt` beside this program, as the packages place it.
pub fn packed_network() -> Option<PathBuf> {
    let file = std::env::current_exe().ok()?.parent()?.join("network.txt");
    file.exists().then_some(file)
}
/// The usual data directory: %APPDATA%\Frith on Windows, ~/.frith elsewhere, each with
/// "-test" added for a test network, so its wallets never mix with real ones.
pub fn data_dir() -> PathBuf {
    let text = packed_network().and_then(|f| std::fs::read_to_string(f).ok());
    let test = match text.is_some_and(|t| !names_main(&t)) {
        true => "-test",
        false => "",
    };
    match std::env::var_os("APPDATA") {
        Some(a) if cfg!(windows) => PathBuf::from(a).join(format!("Frith{test}")),
        _ => PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join(format!(".frith{test}")),
    }
}
/// Makes a wallet in `dir`, with an optional BIP-39 passphrase, and returns its secret
/// words. Its kind never changes.
pub fn create_wallet(dir: &Path, passphrase: &str, kind: Kind) -> Result<Vec<&'static str>> {
    let o = Init {
        kind,
        addresses: 1,
        passphrase: passphrase.into(),
    };
    let secrets = Secrets::generate_as(kind, passphrase);
    store(dir, &secrets, &o)?;
    Ok(secrets.words().expect("a new wallet has its words"))
}
/// Makes in `dir` the wallet of the secret words in `text` and the passphrase. The words say
/// whether it is an exchange wallet.
pub fn restore_wallet(dir: &Path, text: &str, passphrase: &str) -> Result<()> {
    let secrets = typed(text, passphrase)?;
    let o = Init {
        kind: secrets.kind,
        addresses: 1,
        passphrase: passphrase.into(),
    };
    store(dir, &secrets, &o)
}
fn typed(text: &str, passphrase: &str) -> Result<Secrets> {
    Secrets::restore(text, passphrase).map_err(|e| fail(e.to_string()))
}
fn restore(dir: &Path, o: &Init) -> Result<()> {
    use std::io::BufRead;
    if o.kind == Kind::Exchange {
        return Err(fail(
            "restore needs no --exchange: the words say which kind it is",
        ));
    }
    println!(
        "Type the {} secret words, then press Enter.",
        frith_core::words::COUNT
    );
    let mut text = String::new();
    for line in std::io::stdin().lock().lines() {
        text.push_str(&line?);
        text.push(' ');
        match frith_core::words::from_words(&text) {
            Err(frith_core::words::Error::Count(n)) if n < frith_core::words::COUNT => continue,
            _ => break,
        }
    }
    let secrets = typed(&text, &o.passphrase)?;
    store(dir, &secrets, o)?;
    println!("Wallet restored in {}", dir.display());
    if secrets.is_exchange() {
        println!("It is an exchange wallet.");
    }
    println!("Its payments are found again as the node reads the chain: put network.txt");
    println!("there and run it.");
    Ok(())
}
fn show_words(dir: &Path) -> Result<()> {
    match load_secrets(dir)?.words() {
        Some(words) => {
            print_words(&words);
            Ok(())
        }
        None => Err(fail(
            "this wallet holds no secret words: it is a watching copy, or was made before \
             wallets had them, and the wallet file is its backup",
        )),
    }
}
/// Where the node of this computer keeps its chain, apart from the wallet program's own.
pub fn node_dir() -> PathBuf {
    data_dir().join("node")
}
/// Where the miner of this computer keeps its own files.
pub fn miner_dir() -> PathBuf {
    data_dir().join("miner")
}
/// Makes `dir`, with the `network.txt` of this package if it has none.
pub fn bring_network(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let here = dir.join("network.txt");
    if let (false, Some(packed)) = (here.exists(), packed_network()) {
        std::fs::copy(packed, here)?;
    }
    Ok(())
}
/// Renames the usual folder `dir` if it holds an earlier test network than `packed`.
fn set_old_aside(dir: &Path, packed: &str) -> Result<()> {
    let Ok(old) = std::fs::read_to_string(dir.join("network.txt")) else {
        return Ok(());
    };
    if chain_lines(&old) == chain_lines(packed) {
        return Ok(());
    }
    if names_main(&old) || dir.join(WALLET).exists() {
        return Err(fail(format!(
            "{} belongs to another network; choose another folder with --datadir",
            dir.display()
        )));
    }
    let aside = dir.with_file_name(format!("node-old-{}", now()));
    std::fs::rename(dir, &aside)?;
    let line = format!("New network: the old chain is in {}", aside.display());
    console::say(&line);
    Ok(())
}
/// Runs a node on `dir` with the options in `args`, until it fails.
pub async fn run_node(dir: &Path, args: &[String]) -> Result<()> {
    run(dir.into(), options(args, None)?, None, None).await
}
pub async fn main(host: Option<&dyn Host>) -> std::process::ExitCode {
    ended(program(host, None).await)
}
/// The same with a program beside the node that adds commands to `ctl`.
pub async fn main_beside(beside: &dyn Beside) -> std::process::ExitCode {
    ended(program(None, Some(beside)).await)
}
/// The developer commands, as `frith-sdk` runs them.
pub async fn tool() -> std::process::ExitCode {
    ended(tools().await)
}
fn ended(result: Result<()>) -> std::process::ExitCode {
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
async fn program(host: Option<&dyn Host>, beside: Option<&dyn Beside>) -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Some(own) = host.and_then(|h| h.command(&words)) {
        return own.await;
    }
    match words[..] {
        ["ctl", dir, ..] if beside.is_some() => ctl(Path::new(dir), &args[2..], beside).await,
        ["help" | "--help" | "-h", ..] => {
            println!("{HELP}");
            if TEST_BUILD {
                println!("{TEST_HELP}");
            }
            if let Some(h) = host {
                println!("{}", h.help());
            }
            for e in beside.map_or(&[][..], |b| b.extras()) {
                println!("  ctl DIR {}", e.help);
            }
            Ok(())
        }
        _ => {
            let mut o = options(&args, host)?;
            let dir = match o.dir.take() {
                Some(dir) => dir,
                None => {
                    let dir = node_dir();
                    if let Some(packed) = packed_network() {
                        set_old_aside(&dir, &std::fs::read_to_string(packed)?)?;
                    }
                    dir
                }
            };
            bring_network(&dir)?;
            run(dir, o, host, beside).await
        }
    }
}
async fn tools() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words[..] {
        ["init", dir, ref rest @ ..] => init_options(rest).and_then(|o| init(Path::new(dir), &o)),
        ["restore", dir, ref rest @ ..] => {
            init_options(rest).and_then(|o| restore(Path::new(dir), &o))
        }
        ["words", dir] => show_words(Path::new(dir)),
        ["network", dir, founder, first, second, ref kind @ ..] if kind.len() <= 1 => {
            for owner in [founder, first, second] {
                unhex(owner)?;
            }
            let kind = match kind {
                [] | ["test"] => "test",
                ["main"] => "main",
                _ => return Err(fail("the network kind is test or main")),
            };
            let text = format!(
                "network={kind}\nfounder={founder}\ncofounder1={first}\ncofounder2={second}\ngenesis_time={}\n",
                now()
            );
            write_new(&Path::new(dir).join("network.txt"), text.as_bytes())
        }
        ["watch", dir, out] => watch(Path::new(dir), Path::new(out)),
        ["sign", dir, request, signed, ref code @ ..] if code.len() <= 1 => sign(
            Path::new(dir),
            Path::new(request),
            Path::new(signed),
            code.first().copied(),
        ),
        ["link", dir, to, out, ref code @ ..] if code.len() <= 1 && !code.contains(&"--local") => {
            let code = code.first().copied();
            link(Path::new(dir), to, Path::new(out), code, false)
        }
        ["link", dir, to, out, ref code @ .., "--local"] if TEST_BUILD && code.len() <= 1 => {
            let code = code.first().copied();
            link(Path::new(dir), to, Path::new(out), code, true)
        }
        ["origin", dir, plan, to, out, ref code @ ..] if code.len() <= 1 => origin(
            Path::new(dir),
            Path::new(plan),
            to,
            Path::new(out),
            code.first().copied(),
        ),
        ["ctl", dir, _, ..] => ctl(Path::new(dir), &args[2..], None).await,
        ["mesh", dir] => crate::mesh::serve(Path::new(dir), false).await,
        ["mesh", dir, "--local"] if TEST_BUILD => crate::mesh::serve(Path::new(dir), true).await,
        ["mesh-client", dir, server, ref rest @ ..] => {
            let (port, local) = mesh_options(rest)?;
            crate::mesh::client(Path::new(dir), server, port, local).await
        }
        [w, ..] if NODE_COMMANDS.contains(&w) => ctl(&node_dir(), &args, None).await,
        [] | ["help" | "--help" | "-h", ..] => {
            println!("{TOOL_HELP}");
            Ok(())
        }
        [w, ..] => Err(fail(match TOOL_HELP.contains(&format!("\n  {w} ")) {
            true => format!("{w} is missing parts; frith-sdk --help shows them"),
            false => "no such command; frith-sdk --help lists them".to_string(),
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limited_wallet_key_pays_up_to_its_limit() {
        let dir = std::env::temp_dir().join(format!("frith-limit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Limit::read(&dir).unwrap().is_none());
        // As some Windows programs write text: a limit that cannot be read is not no limit.
        let wide = "\u{feff}10 1".encode_utf16().flat_map(u16::to_le_bytes);
        let file = dir.join(WALLET_LIMIT);
        std::fs::write(&file, wide.collect::<Vec<u8>>()).unwrap();
        assert!(Limit::read(&dir).is_err());
        std::fs::write(&file, "10 1").unwrap();
        let mut l = Limit::read(&dir).unwrap().unwrap();
        let free = Fees::default();
        let mut pay = |line: &str| Limit::cost(line, &free).and_then(|c| l.take(c));
        pay("pay ADDRESS 4").unwrap();
        pay("pay-many A 2.5 B 3.5").unwrap();
        assert!(pay("pay ADDRESS 0.00000001").is_err());
        pay("status").unwrap();
        let mut l = Limit::read(&dir).unwrap().unwrap();
        assert!(l.take(1).is_err(), "a restart forgets nothing");
        std::fs::write(dir.join(WALLET_SPENT), "1 x\n").unwrap();
        assert!(Limit::read(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        l.spent.front_mut().unwrap().0 -= 3601;
        assert!(
            l.take(4 * COIN).is_ok(),
            "spent outside the span no longer counts"
        );
        std::fs::remove_dir_all(&dir).unwrap();
        // Fees count too, or a thief could burn the balance in tiny payments.
        let fees = Fees {
            fee: 7,
            publish: 70,
            faster: 14,
            ..Fees::default()
        };
        let cost = |line| Limit::cost(line, &fees).unwrap();
        assert_eq!(cost("pay ADDRESS 0.00000001"), 8);
        assert_eq!(cost("pay-many A 0.00000001 B 0.00000002"), 10);
        assert_eq!(cost("pay ADDRESS 0.00000001 fee 0.00000500"), 501);
        assert_eq!(cost("pay-many A 0.00000001 fee 0.00000500"), 501);
        assert_eq!(cost("faster TXID"), 14);
        assert!(Limit::cost("pay ADDRESS 1 fee many", &fees).is_err());
        assert_eq!(cost("publish"), 70);
        assert_eq!(cost("join 5"), 7 * JOINS as u64);
        assert_eq!(cost("confirm CODE"), 0);
    }
    #[test]
    fn control_keys_allow_only_their_level() {
        for line in [
            "status",
            "pools",
            "explorer",
            "received 1",
            "sending",
            "seeds",
            "chain",
            "block 4",
        ] {
            assert_eq!(required(line), Role::Read, "{line}");
        }
        for line in [
            "pay ADDRESS 1",
            "faster TXID",
            "confirm CODE",
            "join 5",
            "origin TXID",
        ] {
            assert_eq!(required(line), Role::Wallet, "{line}");
        }
        // Anything not listed needs the full key, including commands added later.
        for line in ["export 00 00 1", "import 00 00", "", "unknown", "PAY x 1"] {
            assert_eq!(required(line), Role::Admin, "{line}");
        }
        assert!(Role::Read < Role::Wallet && Role::Wallet < Role::Admin);
    }
    /// The whole way of a payment made while the network is full: it waits here, survives a
    /// restart, goes out when there is room, can be sped up, and arrives exactly once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_busy_network_neither_loses_nor_doubles_a_payment() {
        let dir = std::env::temp_dir().join(format!("frith-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (me, shop) = (Secrets::generate(), Secrets::generate());
        let other = || Secrets::generate().address().unwrap().owner;
        let mut p = Params::test([me.address().unwrap().owner, other(), other()]);
        p.maturity = 2;
        let start = || {
            let p = p.clone();
            Handle::start(move || Chain::memory(p)).unwrap()
        };
        let (mine, theirs) = (start(), start());
        let miner = other();
        let block = async |l: &Handle| {
            let made = l.call(move |l| l.template(0, &|r| vec![(miner, r)])).await;
            let (mut block, seed) = made.unwrap().unwrap();
            let mut h = frith_core::pow::Hasher::new(frith_core::params::Pow::Test, false);
            while h.hash(0, &seed, &encode(&block.header)).unwrap() > block.header.target {
                block.header.nonce += 1;
            }
            for l in [&mine, &theirs] {
                let block = block.clone();
                let _ = l.call(move |l| l.submit_block(&block)).await.unwrap();
            }
            block
        };
        let mut blocks = vec![];
        for _ in 0..4 {
            blocks.push(block(&mine).await);
        }
        open_wallet(&dir, &mine, me.clone()).await.unwrap();
        let reader = shop.clone();
        let opened = theirs
            .call(move |l| l.open_wallet(reader).map(|_| ()))
            .await;
        opened.unwrap().unwrap();

        let join = async |l: &Handle, peers: Vec<PeerAddr>| {
            let listener = Transport::Loopback.listen("peer").await.unwrap();
            let mut c = Config::tor(dir.join(format!("{}.bin", listener.port)), peers);
            (c.interval, c.embargo) = (Duration::from_millis(50), Duration::from_millis(300));
            (c.meetings, c.stamp_bits, c.puzzle_bits, c.routes) = (false, 4, 4, 1);
            (c.cover, c.probe) = (Duration::ZERO, Duration::ZERO);
            let id = Identity::from_seed(&Secrets::generate().view);
            let node = Node::start(l.clone(), Transport::Loopback, id, Some(listener), c);
            Arc::new(node.await.unwrap())
        };
        let far = join(&theirs, vec![]).await;
        let near = join(&mine, vec![far.address().unwrap().clone()]).await;
        until("joining", async || near.synced().await).await;
        let (held, online) = (Holding::default(), Online::new());
        let work = Default::default();
        assert!(
            online
                .set(Links {
                    node: near.clone(),
                    work
                })
                .is_ok()
        );
        let run = async |line: String| -> std::result::Result<Value, String> {
            let answer = command(&line, true, &dir, &held, &mine, &online).await;
            let answer = answer.map_err(|e| e.to_string())?;
            Ok(serde_json::from_str(&answer).unwrap())
        };
        let files = || std::fs::read_dir(dir.join("sending")).map_or(0, |d| d.count());
        let mut followed = HashSet::new();

        // Quiet: the minimum fee, and nothing to say about a queue.
        let to = shop.address().unwrap().to_string();
        let v = run(format!("pay {to} 5")).await.unwrap();
        assert_eq!(
            (v["fee"].as_u64(), v["blocks_before"].as_u64()),
            (Some(10), Some(0))
        );
        assert_eq!(v["waits_for_room"], false);
        // Full of payments at more than a wallet offers by itself.
        let whom = shop.address().unwrap();
        let stand_in = mine
            .call(move |l| l.create(&whom, 1, 10))
            .await
            .unwrap()
            .unwrap();
        let tx = stand_in.clone();
        mine.call(move |l| l.crowd(&tx, 300, |_| 5_000))
            .await
            .unwrap();
        let v = run(format!("pay {to} 5")).await.unwrap();
        assert_eq!(
            (v["fee"].as_u64(), v["next_fee"].as_u64()),
            (Some(500), Some(5_010))
        );
        assert_eq!(
            (v["blocks_before"].as_u64(), &v["waits_for_room"]),
            (Some(5), &true.into())
        );
        let refused = async |fee: &str| run(format!("pay {to} 5 fee {fee}")).await.unwrap_err();
        assert!(refused("0.00000009").await.contains("at least"));
        assert!(refused("1").await.contains("mistake"));
        let paid = run(format!("pay {to} 5 fee 0.00005010")).await.unwrap();
        assert_eq!(
            (paid["fee"].as_u64(), &paid["waits_for_room"]),
            (Some(5_010), &false.into())
        );

        let sent = run(format!("confirm {}", v["code"].as_str().unwrap()))
            .await
            .unwrap();
        assert_eq!(sent["waits_for_room"], true);
        let first = sent["sent"][0].as_str().unwrap().to_string();
        let list = run("sending".into()).await.unwrap();
        assert_eq!(
            (&list[0]["tx"], &list[0]["state"]),
            (&first.clone().into(), &"held".into())
        );
        assert_eq!((list[0]["amount"].as_u64(), files()), (Some(5 * COIN), 1));
        // The wallet key's limit counts a dearer fee however the command is spaced.
        for line in [format!("faster {first}"), format!(" faster\t{first}")] {
            let cost = mine.call(move |l| Limit::cost(&line, &Fees::now(l, &line)).unwrap());
            assert!(cost.await.unwrap() > 0);
        }
        resend(&dir, &mine, &near, true, &mut followed)
            .await
            .unwrap();
        assert_eq!(run("sending".into()).await.unwrap()[0]["state"], "held");
        // The node starts again.
        let again = start();
        for b in blocks {
            again
                .call(move |l| l.submit_block(&b))
                .await
                .unwrap()
                .unwrap();
        }
        open_wallet(&dir, &again, me).await.unwrap();
        let kept = again.call(|l| (l.sending(), l.moving())).await.unwrap();
        assert_eq!((hex(&kept.0[0].id), kept.0.len()), (first.clone(), 1));
        assert!(kept.0[0].progress == Progress::Held && kept.1 > 0);

        // Room again, but no peer to hand it to yet: it stays.
        mine.call(move |l| l.crowd(&stand_in, 0, |_| 0))
            .await
            .unwrap();
        resend(&dir, &mine, &near, false, &mut followed)
            .await
            .unwrap();
        assert_eq!(run("sending".into()).await.unwrap()[0]["state"], "held");
        resend(&dir, &mine, &near, true, &mut followed)
            .await
            .unwrap();
        assert_eq!(run("sending".into()).await.unwrap()[0]["state"], "waiting");
        let there = async |id: &str| {
            let id = unhex(id).unwrap();
            theirs.call(move |l| l.is_public(&id)).await.unwrap()
        };
        until("the payment at the other node", async || {
            there(&first).await
        })
        .await;

        // Faster: the other node lets the first one go for it.
        let v = run(format!("faster {first}")).await.unwrap();
        assert_eq!(
            (&v["replaces"], v["fee"].as_u64()),
            (&first.clone().into(), Some(1_000))
        );
        assert_eq!(v["to"][0]["amount"].as_u64(), Some(5 * COIN));
        let sent = run(format!("confirm {}", v["code"].as_str().unwrap()))
            .await
            .unwrap();
        let second = sent["sent"][0].as_str().unwrap().to_string();
        assert!(second != first && sent["waits_for_room"] == false);
        until("the faster payment at the other node", async || {
            there(&second).await
        })
        .await;
        let old = unhex(&first).unwrap();
        assert!(!theirs.call(move |l| l.has_tx(&old)).await.unwrap());
        assert!(
            run(format!("faster {first}"))
                .await
                .unwrap_err()
                .contains("no payment")
        );
        resend(&dir, &mine, &near, true, &mut followed)
            .await
            .unwrap();
        assert_eq!(
            (
                run("sending".into())
                    .await
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .len(),
                files()
            ),
            (1, 1)
        );

        // Whatever is still previewed for the same coins is worthless once a block has it.
        block(&theirs).await;
        assert_eq!(run("sending".into()).await.unwrap(), json!([]));
        let rows = run("sent 0".into()).await.unwrap();
        assert_eq!(
            (&rows[0]["tx"], rows.as_array().unwrap().len()),
            (&second.into(), 1)
        );
        let late = run(format!("confirm {}", paid["code"].as_str().unwrap())).await;
        assert!(late.is_err(), "{late:?}");
        for _ in 0..12 {
            block(&theirs).await;
        }
        let got = theirs.call(|l| l.received(0)).await.unwrap();
        assert_eq!(got.iter().map(|r| r.value).collect::<Vec<_>>(), [5 * COIN]);
        resend(&dir, &mine, &near, true, &mut followed)
            .await
            .unwrap();
        assert_eq!(files(), 0);

        // The allocations came in parts: more than two are joined before they pay as one.
        let (own, some) = (mine.call(|l| l.address_at(0)), 1_000 * COIN);
        let own = own.await.unwrap().unwrap();
        let split = mine.call(move |l| {
            l.create_many(&[(own.clone(), some), (own.clone(), some), (own, some)], 10)
        });
        let split = split.await.unwrap().unwrap();
        near.submit(split).await.unwrap().unwrap();
        block(&mine).await;
        let whole = run("status".into()).await.unwrap()["spendable"].as_u64();
        let most = coins(whole.unwrap() - 1_000);
        let refused = run(format!("pay {to} {most}")).await.unwrap_err();
        assert!(refused.contains("join them first"), "{refused}");
        let mut rounds = 0;
        while let Some(n) = run(format!("join {most}")).await.unwrap()["sent"]
            .as_array()
            .filter(|s| !s.is_empty())
        {
            assert!(n.len() <= 3 && rounds < 5);
            let waiting = run("sending".into()).await.unwrap();
            assert_eq!(
                (
                    waiting[0]["amount"].as_u64(),
                    waiting.as_array().unwrap().len()
                ),
                (Some(0), n.len())
            );
            block(&mine).await;
            rounds += 1;
        }
        assert!(rounds > 0);
        run(format!("pay {to} {most}")).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
    async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
        let start = Instant::now();
        while !f().await {
            assert!(start.elapsed().as_secs() < 60, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    /// Many cards on one node share its work, and every one's find is still accepted.
    #[tokio::test(flavor = "multi_thread")]
    async fn miners_share_work_and_none_is_forgotten() {
        let own = Secrets::generate().address().unwrap();
        let p = Params::test([own.owner, own.owner, own.owner]);
        let ledger = Handle::start(move || Chain::memory(p)).unwrap();
        let tip = ledger.call(|l| l.chain.tip()).await.unwrap();
        let mut work = Work::default();
        for lane in 0..frith_core::params::LANES as u8 {
            let made = ledger.call(move |l| l.template(lane, &|r| vec![(own.owner, r)]));
            let (mut block, seed) = made.await.unwrap().unwrap();
            block.header.nonce = 0;
            assert!(work.fresh(lane, own.owner, tip).is_none());
            work.keep(Given {
                at: Instant::now(),
                owner: own.owner,
                seed,
                block,
            });
        }
        for lane in 0..frith_core::params::LANES as u8 {
            let g = work.fresh(lane, own.owner, tip).unwrap();
            let mut header = g.block.header.clone();
            assert!(work.fresh(lane, Hash::ZERO, tip).is_none(), "another's pay");
            assert!(work.fresh(lane, own.owner, Hash::ZERO).is_none(), "old tip");
            header.nonce = 7;
            assert_eq!(work.finish(header.clone()).unwrap().header, header);
            header.time += 1;
            assert!(work.finish(header).is_none(), "not a block given out");
        }
        work.given[0].at -= WORK_WAIT;
        assert!(
            work.fresh(0, own.owner, tip).is_none(),
            "newer payments wait"
        );
        for _ in 0..2 * WORK_KEPT {
            let g = &work.given[0];
            let again = Given {
                at: g.at,
                owner: g.owner,
                seed: g.seed,
                block: g.block.clone(),
            };
            work.keep(again);
        }
        assert_eq!(work.given.len(), WORK_KEPT);
        let mut next = work.given.pop_front().unwrap();
        next.block.header.prev = Hash::ZERO;
        work.keep(next);
        assert_eq!(work.given.len(), 1, "work on an old tip is dropped");
    }
    #[test]
    fn an_earlier_test_network_is_set_aside_but_never_a_wallet() {
        let root = std::env::temp_dir().join(format!("frith-aside-{}", std::process::id()));
        let dir = root.join("node");
        std::fs::create_dir_all(&dir).unwrap();
        let net = |kind: &str, t: u32| format!("network={kind}\ngenesis_time={t}\n");
        let put = |text: String| std::fs::write(dir.join("network.txt"), text).unwrap();
        set_old_aside(&dir, &net("test", 1)).unwrap();
        put(net("test", 1) + "min_work=1\n");
        set_old_aside(&dir, &net("test", 1)).unwrap();
        assert!(dir.join("network.txt").exists(), "the same network stays");
        std::fs::write(dir.join(WALLET), "").unwrap();
        assert!(set_old_aside(&dir, &net("test", 2)).is_err());
        std::fs::remove_file(dir.join(WALLET)).unwrap();
        put(net("main", 1));
        assert!(set_old_aside(&dir, &net("main", 2)).is_err());
        put(net("test", 1));
        set_old_aside(&dir, &net("test", 2)).unwrap();
        assert!(!dir.exists());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        std::fs::remove_dir_all(&root).unwrap();
    }
    /// Spaces around a line change nothing, and a network this program does not know is
    /// refused instead of taken for the test network.
    #[test]
    fn the_network_file_is_read_exactly() {
        let dir = std::env::temp_dir().join(format!("frith-named-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let owner = hex(&[7; 48]);
        let named = |line: &str| {
            let text = format!(
                "{line}\n founder={owner} \ncofounder1={owner}\ncofounder2={owner}\ngenesis_time=1\n"
            );
            std::fs::write(dir.join("network.txt"), &text).unwrap();
            let name = load_params(&dir, false).ok().map(|p| p.is_main());
            assert_eq!(names_main(&text), name == Some(true), "{line}");
            name
        };
        assert_eq!(named(" network=main"), Some(true));
        assert_eq!(named("network= main\t"), Some(true));
        assert_eq!(named("network=test"), Some(false));
        for unknown in ["network=Main", "network=", "main", "\u{feff}network=main"] {
            assert_eq!(named(unknown), None, "{unknown}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
    /// A killed node leaves its control file; asking it says that no node runs.
    #[tokio::test]
    async fn a_killed_node_is_reported_as_not_running() {
        let dir = std::env::temp_dir().join(format!("frith-killed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let at = format!("{}@127.0.0.1:{port}", hex(&[7; 48]));
        std::fs::write(dir.join("control.txt"), at).unwrap();
        std::fs::write(dir.join("control.seed"), [7; 48]).unwrap();
        let owner = hex(&[7; 48]);
        let network = format!(
            "network=test\nfounder={owner}\ncofounder1={owner}\ncofounder2={owner}\ngenesis_time=1\n"
        );
        std::fs::write(dir.join("network.txt"), network).unwrap();
        let answer = ask(&dir, &["status".into()]).await;
        std::fs::remove_dir_all(&dir).unwrap();
        let e = answer.unwrap_err().to_string();
        assert!(e.starts_with("no running node"), "{e}");
    }
    /// Commands made of anything at all, with a node still connecting: each gets an answer
    /// or an error, and the wallet and chain go on working.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_command_line_can_stop_a_node() {
        let secrets = Secrets::generate();
        let own = secrets.address().unwrap();
        let p = Params::test([own.owner, own.owner, own.owner]);
        let ledger = Handle::start(move || Chain::memory(p)).unwrap();
        ledger
            .call(move |l| l.open_wallet(secrets).map(|_| ()))
            .await
            .unwrap()
            .unwrap();
        let dir = std::env::temp_dir().join(format!("frith-commands-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = hex(dir.join("blocks").to_str().unwrap().as_bytes());
        let (long, short, tip) = (own.to_string(), own.short().to_string(), hex(&[0u8; 48]));
        let words = [
            "status",
            "pools",
            "explorer",
            "received",
            "sent",
            "sending",
            "faster",
            "validate",
            "seeds",
            "chain",
            "block",
            "account",
            "mempool",
            "pay",
            "pay-many",
            "confirm",
            "join",
            "request",
            "submit",
            "signed",
            "release",
            "publish",
            "address",
            "origin",
            "export",
            "import",
            "new",
            "json",
            "0",
            "1",
            "-1",
            "18446744073709551615",
            "18446744073709551616",
            "1e999",
            "NaN",
            "0.00000001",
            "fee",
            ".",
            "184467440737.09551615",
            "€",
            "ÿÿÿ",
            "zz",
            "ab",
            "abc",
            &file,
            &long,
            &long[1..],
            &long[..40],
            &short,
            &short[2..],
            &tip,
            &tip[1..],
        ];
        let mut pick = {
            let mut x = 0x5EED_u64;
            move |n: usize| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                (x >> 33) as usize % n
            }
        };
        let (held, online) = (Holding::default(), Online::new());
        for _ in 0..4_000 {
            let mut line = vec![words[pick(28)]];
            line.extend((0..pick(5)).map(|_| words[pick(words.len())]));
            let line = line.join(" ");
            let _ = Limit::cost(&line, &Fees::default());
            for json in [false, true] {
                let _ = command(&line, json, &dir, &held, &ledger, &online).await;
            }
            assert!(ledger.call(|l| l.chain.height()).await.is_ok(), "{line}");
        }
        for line in ["status", "received 0", "sent 0", "sending", "account"] {
            let answer = command(line, true, &dir, &held, &ledger, &online).await;
            let v: Value = serde_json::from_str(&answer.unwrap()).unwrap();
            assert!(line != "status" || v["online"] == false && v["synced"] == false);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
