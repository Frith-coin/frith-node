//! The only two ways bytes leave this program: Tor onion services, or loopback within
//! this machine (the local control channel, and test builds).
//! There is no code path that resolves names or opens a direct public connection.
use arti_client::{
    StreamPrefs, TorClient, TorClientConfig,
    config::{BridgeConfigBuilder, CfgPath, TorClientConfigBuilder, pt::TransportConfigBuilder},
};
use frith_core::Hash;
use futures::StreamExt;
use safelog::DisplayRedacted;
use serde::{Deserialize, Serialize};
#[cfg(feature = "local-test")]
use std::{collections::HashMap, sync::Mutex};
use std::{
    io::{Error, ErrorKind, Result},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair};
use tor_hsservice::{
    RunningOnionService,
    config::{OnionServiceConfigBuilder, TokenBucketConfig},
};
use tor_llcrypto::pk::ed25519::ExpandedKeypair;
use tor_rtcompat::PreferredRuntime;

pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}
pub type Stream = Box<dyn Duplex>;

/// Loopback outages, for fault-injection tests: while one lasts nothing connects, and
/// every loopback connection made before it is broken for good, as Tor circuits are.
#[cfg(feature = "local-test")]
static OUTAGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "local-test")]
static DOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "local-test")]
#[doc(hidden)]
pub fn loopback_outage(down: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    if down {
        OUTAGES.fetch_add(1, SeqCst);
    }
    DOWN.store(down, SeqCst);
}
#[cfg(feature = "local-test")]
fn loopback_up() -> bool {
    !DOWN.load(std::sync::atomic::Ordering::SeqCst)
}
#[cfg(feature = "local-test")]
struct Severable {
    inner: TcpStream,
    born: u64,
}
#[cfg(feature = "local-test")]
impl Severable {
    fn new(inner: TcpStream) -> Self {
        let born = OUTAGES.load(std::sync::atomic::Ordering::SeqCst);
        Self { inner, born }
    }
    fn cut(&self) -> Option<Error> {
        let now = OUTAGES.load(std::sync::atomic::Ordering::SeqCst);
        (now != self.born).then(|| Error::from(ErrorKind::ConnectionReset))
    }
}
#[cfg(feature = "local-test")]
impl AsyncRead for Severable {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<Result<()>> {
        if let Some(e) = self.cut() {
            return std::task::Poll::Ready(Err(e));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
#[cfg(feature = "local-test")]
impl AsyncWrite for Severable {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize>> {
        if let Some(e) = self.cut() {
            return std::task::Poll::Ready(Err(e));
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(feature = "local-test")]
fn loopback_stream(s: TcpStream) -> Stream {
    Box::new(Severable::new(s))
}
#[cfg(not(feature = "local-test"))]
fn loopback_up() -> bool {
    true
}
#[cfg(not(feature = "local-test"))]
fn loopback_stream(s: TcpStream) -> Stream {
    Box::new(s)
}

/// A reachable peer and the identity it must prove.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerAddr {
    pub host: String,
    pub port: u16,
    pub id: Hash,
}
impl std::fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}@{}:{}",
            frith_core::hex(&self.id),
            self.host,
            self.port
        )
    }
}
impl std::str::FromStr for PeerAddr {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let bad = || refused("expected identity@host:port");
        let (id, rest) = s.trim().split_once('@').ok_or_else(bad)?;
        let (host, port) = rest.rsplit_once(':').ok_or_else(bad)?;
        let id = frith_core::unhex(id).and_then(|b| Hash::try_from(&b[..]).ok());
        Ok(Self {
            host: host.to_lowercase(),
            port: port.parse().map_err(|_| bad())?,
            id: id.ok_or_else(bad)?,
        })
    }
}
fn refused(reason: &str) -> Error {
    Error::new(ErrorKind::PermissionDenied, reason)
}
fn other(e: impl std::fmt::Display) -> Error {
    Error::other(e.to_string())
}

#[derive(Clone)]
pub enum Transport {
    /// This machine only: the local control channel, and test builds. Rejects every
    /// non-loopback address.
    Loopback,
    /// The client and its state directory.
    Tor(Arc<TorClient<PreferredRuntime>>, Arc<PathBuf>),
}
/// How long to try Tor directly before turning to bridges.
pub const DIRECT_WAIT: Duration = Duration::from_secs(60);
/// Pause after the system refuses a connection, as when too many files are open.
pub(crate) const RETRY_ACCEPT: Duration = Duration::from_millis(100);
const BRIDGE_WAIT: Duration = Duration::from_secs(180);
const LONG_WAIT: Duration = Duration::from_secs(600);
/// Most calls [`Transport::reach`] keeps open at once, and the time between them. An
/// answered call mostly takes 5 to 11 seconds.
const CALLS: usize = 3;
const CALL_AGAIN: Duration = match cfg!(test) {
    true => Duration::from_millis(50),
    false => Duration::from_secs(15),
};
/// Ways an onion service tries back to a caller. Tor's own 2 are too few for a node: its
/// many circuits teach Tor to give up on each within a second or two.
const ANSWER_TRIES: i32 = 8;
/// Makes the same call again while there is no answer; the first success wins.
async fn insist<T, F: Future<Output = Result<T>>>(call: impl Fn() -> F) -> Result<T> {
    let mut calls = futures::stream::FuturesUnordered::new();
    let mut again = tokio::time::interval(CALL_AGAIN);
    loop {
        tokio::select! {
            _ = again.tick(), if calls.len() < CALLS => calls.push(call()),
            Some(end) = calls.next() => if end.is_ok() || calls.is_empty() {
                return end;
            },
        }
    }
}
/// Configuration with `lines` as bridges, all served by `lyrebird`. Without a usable one
/// Tor would connect directly, so that is an error.
fn bridged(mut builder: TorClientConfigBuilder, lines: &[String]) -> Result<TorClientConfig> {
    let (mut kinds, mut usable): (Vec<String>, _) = (vec![], false);
    for line in lines {
        // One unusable line should not keep the node off Tor.
        let mut words = line.split_whitespace().skip_while(|w| *w == "Bridge");
        let kind = words.next().filter(|w| !w.contains(':'));
        if let Some(k) = kind
            && !["obfs4", "webtunnel", "meek_lite", "snowflake"].contains(&k)
        {
            eprintln!("skipping bridge line: transport {k} is not supported");
            continue;
        }
        let bridge: BridgeConfigBuilder = match line.parse() {
            Ok(b) => b,
            Err(e) => {
                eprintln!("skipping bridge line: {e}");
                continue;
            }
        };
        builder.bridges().bridges().push(bridge);
        usable = true;
        if let Some(k) = kind
            && !kinds.iter().any(|x| x == k)
        {
            kinds.push(k.into());
        }
    }
    if !usable {
        return Err(other("bridges.txt names no usable bridge"));
    }
    if !kinds.is_empty() {
        let here = std::env::current_exe()?;
        let here = here.parent().unwrap_or(Path::new("."));
        let path = here.join(format!("lyrebird{}", std::env::consts::EXE_SUFFIX));
        if !path.exists() {
            let problem = format!("bridges need {} beside frith-node", path.display());
            return Err(Error::new(ErrorKind::NotFound, problem));
        }
        let mut protocols = vec![];
        for k in &kinds {
            protocols.push(k.parse().map_err(other)?);
        }
        let mut transport = TransportConfigBuilder::default();
        transport
            .protocols(protocols)
            .path(CfgPath::new_literal(path));
        builder.bridges().transports().push(transport);
    }
    builder.build().map_err(other)
}
/// Incoming streams. Dropping it stops the service.
pub struct Listener {
    pub host: String,
    pub port: u16,
    incoming: mpsc::Receiver<Stream>,
    _service: Option<Arc<RunningOnionService>>,
}
impl Listener {
    /// A method, not a public field, so a task cannot keep the queue and drop the service.
    pub async fn next(&mut self) -> Option<Stream> {
        self.incoming.recv().await
    }
}
pub const ONION_PORT: u16 = 18_555;

/// Public meeting points. They are derived from the network definition alone, so anyone
/// holding it can find them, and anyone can also occupy them.
pub const MEETING_SLOTS: u8 = 16;
pub const MEETING_PERIOD: u64 = 86_400;
fn meeting_key(chain: &Hash, period: u64, slot: u8) -> HsIdKeypair {
    let part = |n: u8| {
        frith_core::hash("frith/meeting", &[chain, &period.to_le_bytes(), &[slot, n]]).key()
    };
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(&part(0));
    bytes[32..].copy_from_slice(&part(1));
    ExpandedKeypair::from_secret_key_bytes(bytes)
        .expect("every scalar is accepted")
        .into()
}
#[cfg(feature = "local-test")]
type MeetingId = (Hash, u64, u8);
/// Loopback stand-in for the onion directory, shared by nodes in one test process.
#[cfg(feature = "local-test")]
static LOOPBACK_MEETINGS: Mutex<Option<HashMap<MeetingId, u16>>> = Mutex::new(None);

impl Transport {
    /// Starts the embedded Tor client and waits until it can build circuits, through
    /// `bridges` (lines as in Tor's `Bridge` setting) only where it must, since bridges
    /// add latency. `FRITH_TOR` chooses: `auto` (the default) connects
    /// directly and turns to bridges if that fails within [`DIRECT_WAIT`]; a node that
    /// needed bridges starts with them for a week, then tries directly again. `direct`
    /// never uses bridges and `bridges` always does, for places where using Tor at all
    /// draws attention. Every transport runs through `lyrebird`, placed beside this
    /// program. Frith's own post-quantum channel runs inside, so a bridge sees only
    /// disguised Tor traffic.
    pub async fn tor(directory: &Path, bridges: &[String]) -> Result<Self> {
        let mode = std::env::var("FRITH_TOR").unwrap_or_default();
        Self::tor_within(directory, bridges, &mode, DIRECT_WAIT, BRIDGE_WAIT).await
    }
    async fn tor_within(
        directory: &Path,
        bridges: &[String],
        mode: &str,
        direct_wait: Duration,
        bridge_wait: Duration,
    ) -> Result<Self> {
        set_aside_damaged(&directory.join("state"));
        #[cfg(unix)]
        {
            if let Some(data) = directory.parent() {
                close_to_others(data, false);
            }
            close_to_others(directory, true);
        }
        let base = || {
            let mut b = TorClientConfigBuilder::from_directories(
                directory.join("state"),
                directory.join("cache"),
            );
            b.override_net_params()
                .insert("hs_service_max_rdv_failures".into(), ANSWER_TRIES);
            b
        };
        let direct = base().build().map_err(other)?;
        let bridged = match mode {
            "direct" => None,
            _ if bridges.is_empty() => None,
            "bridges" => Some(bridged(base(), bridges)?),
            _ => bridged(base(), bridges)
                .map_err(|e| eprintln!("going on without bridges: {e}"))
                .ok(),
        };
        // When bridges were first needed; kept for a week, so the direct attempt is
        // skipped meanwhile, then retried.
        let marker = directory.join("bridged");
        let age = marker.metadata().and_then(|m| m.modified()).ok();
        let recent = age
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|a| a < Duration::from_secs(7 * 86_400));
        let order = match mode {
            "direct" => vec![(false, LONG_WAIT)],
            "bridges" if bridged.is_some() => vec![(true, LONG_WAIT)],
            "bridges" => return Err(other("FRITH_TOR=bridges needs a bridges.txt")),
            "" | "auto" if recent => vec![(true, bridge_wait), (false, direct_wait)],
            "" | "auto" => vec![(false, direct_wait), (true, bridge_wait)],
            _ => return Err(other("FRITH_TOR must be auto, direct or bridges")),
        };
        let mut last = other("no way to reach Tor: add bridges.txt");
        for (use_bridges, wait) in order {
            let config = match (use_bridges, &bridged) {
                (false, _) => &direct,
                (true, Some(b)) => b,
                (true, None) => continue,
            };
            if use_bridges {
                println!("Connecting to Tor through bridges...");
            }
            let tried = reach_tor(config.clone(), wait).await;
            match tried.map_err(|e| match e.to_string().contains("permissions") {
                true => other(format!(
                    "{e}; Tor needs {} and every folder above it closed to other accounts",
                    directory.display()
                )),
                false => e,
            })? {
                Ok(client) => {
                    match use_bridges {
                        true if !recent => drop(std::fs::write(&marker, b"")),
                        true => {}
                        false => drop(std::fs::remove_file(&marker)),
                    }
                    return Ok(Self::Tor(client, Arc::new(directory.join("state"))));
                }
                Err(e) => last = e,
            }
            if !use_bridges && bridged.is_some() {
                println!("Tor did not answer directly; it may be blocked here.");
            }
        }
        Err(last)
    }
    /// Whether an address could ever be dialed, checked before it is stored or shared.
    pub fn allows(&self, host: &str) -> bool {
        match self {
            Self::Loopback => host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
            Self::Tor(..) => host.parse::<tor_hscrypto::pk::HsId>().is_ok(),
        }
    }
    /// Where a meeting point can be reached, if it can be located at all.
    pub fn meeting(&self, chain: &Hash, period: u64, slot: u8) -> Option<(String, u16)> {
        match self {
            #[cfg(feature = "local-test")]
            Self::Loopback => {
                let all = LOOPBACK_MEETINGS.lock().expect("meetings");
                let port = *all.as_ref()?.get(&(*chain, period, slot))?;
                Some(("127.0.0.1".into(), port))
            }
            #[cfg(not(feature = "local-test"))]
            Self::Loopback => None,
            Self::Tor(..) => {
                let id: HsId = HsIdKey::from(&meeting_key(chain, period, slot)).id();
                Some((id.display_unredacted().to_string(), ONION_PORT))
            }
        }
    }
    pub async fn host_meeting(&self, chain: &Hash, period: u64, slot: u8) -> Result<Listener> {
        let name = format!("meeting-{period}-{slot}");
        let listener = match self {
            #[cfg(feature = "local-test")]
            Self::Loopback => self.listen(&name).await?,
            #[cfg(not(feature = "local-test"))]
            Self::Loopback => return Err(refused("meeting points are onion services")),
            Self::Tor(client, _) => {
                launch(client, &name, Some(meeting_key(chain, period, slot))).await?
            }
        };
        #[cfg(feature = "local-test")]
        if matches!(self, Self::Loopback) {
            let mut all = LOOPBACK_MEETINGS.lock().expect("meetings");
            all.get_or_insert_default()
                .insert((*chain, period, slot), listener.port);
        }
        Ok(listener)
    }
    /// Deletes stored keys and state of meeting points from before `period`.
    pub fn forget_meetings(&self, period: u64) {
        if let Self::Tor(_, state) = self {
            forget_meetings(state, period);
        }
    }
    pub async fn dial(&self, host: &str, port: u16) -> Result<Stream> {
        if !self.allows(host) {
            return Err(refused("address is outside the private transport"));
        }
        match self {
            Self::Loopback => {
                if !loopback_up() {
                    return Err(ErrorKind::NetworkUnreachable.into());
                }
                let ip: IpAddr = host.parse().map_err(other)?;
                let s = TcpStream::connect(SocketAddr::new(ip, port)).await?;
                s.set_nodelay(true)?;
                Ok(loopback_stream(s))
            }
            Self::Tor(client, _) => {
                // Its own circuits, so each route to a peer fails independently.
                let mut prefs = StreamPrefs::new();
                prefs.new_isolation_group();
                let stream = client.connect_with_prefs((host, port), &prefs).await;
                Ok(Box::new(stream.map_err(other)?))
            }
        }
    }
    /// [`Self::dial`] for an address that should be there: calls again on other circuits
    /// while there is no answer. An onion service that cannot build its way back to a caller
    /// has no means to say so, and Tor alone waits minutes before it asks again.
    pub async fn reach(&self, host: &str, port: u16) -> Result<Stream> {
        insist(|| self.dial(host, port)).await
    }
    /// `name` selects a persistent onion identity; loopback picks a free port.
    pub async fn listen(&self, name: &str) -> Result<Listener> {
        let (tx, incoming) = mpsc::channel::<Stream>(16);
        match self {
            Self::Loopback => {
                let socket = TcpListener::bind("127.0.0.1:0").await?;
                let port = socket.local_addr()?.port();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            () = tx.closed() => break,
                            s = socket.accept() => {
                                let Ok((s, _)) = s else {
                                    tokio::time::sleep(RETRY_ACCEPT).await;
                                    continue;
                                };
                                if !loopback_up() {
                                    continue;
                                }
                                let _ = s.set_nodelay(true);
                                if tx.send(loopback_stream(s)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
                Ok(Listener {
                    host: "127.0.0.1".into(),
                    port,
                    incoming,
                    _service: None,
                })
            }
            Self::Tor(client, _) => launch(client, name, None).await,
        }
    }
}
/// Publishes an onion service, under a supplied identity for meeting points.
async fn launch(
    client: &TorClient<PreferredRuntime>,
    name: &str,
    key: Option<HsIdKeypair>,
) -> Result<Listener> {
    let (tx, incoming) = mpsc::channel::<Stream>(16);
    // Tor's own flood defenses: introduction points pass on at most 25 requests a second
    // (bursts of 200), as C Tor does by default (proposal 305); under load, clients must
    // solve an Equi-X puzzle and are served by effort (proposal 327); a circuit carrying
    // more than 16 streams at once is closed.
    let config = OnionServiceConfigBuilder::default()
        .nickname(name.parse().map_err(other)?)
        .rate_limit_at_intro(Some(TokenBucketConfig::new(25, 200)))
        .max_concurrent_streams_per_circuit(16)
        .enable_pow(true)
        .build()
        .map_err(other)?;
    let disabled = || other("onion service is disabled");
    let fresh = |config| {
        let (s, r) = client
            .launch_onion_service(config)
            .map_err(other)?
            .ok_or_else(disabled)?;
        Ok::<_, Error>((s, r.boxed()))
    };
    // A meeting point is announced to nobody, so it must be there when it is looked for.
    // Any other address is passed on only once this node has peers, which it can find
    // meanwhile.
    let wait = key.is_some();
    let (service, requests) = match key {
        Some(key) => match client.launch_onion_service_with_hsid(config.clone(), key) {
            Ok(Some((s, r))) => (s, r.boxed()),
            // A key stored by an earlier run is reused rather than replaced.
            _ => fresh(config)?,
        },
        None => fresh(config)?,
    };
    let mut status = service.status_events();
    let reachable = async {
        while let Some(s) = status.next().await {
            if s.state().is_fully_reachable() {
                break;
            }
        }
    };
    if wait {
        let _ = tokio::time::timeout(Duration::from_secs(120), reachable).await;
    }
    let host = service
        .onion_address()
        .ok_or_else(|| other("onion address unavailable"))?
        .display_unredacted()
        .to_string();
    tokio::spawn(async move {
        let mut streams = Box::pin(tor_hsservice::handle_rend_requests(requests));
        while let Some(request) = streams.next().await {
            use tor_proto::stream::IncomingStreamRequest as Request;
            let ours = matches!(
                request.request(),
                Request::Begin(b) if b.port().get() == ONION_PORT
            );
            if !ours {
                let end = End::new_with_reason(EndReason::DONE);
                let _ = request.reject(end).await;
            } else if let Ok(s) = request.accept(Connected::new_empty()).await
                && tx.send(Box::new(s)).await.is_err()
            {
                break;
            }
        }
    });
    Ok(Listener {
        host,
        port: ONION_PORT,
        incoming,
        _service: Some(service),
    })
}

/// The runtime of one try to reach Tor.
struct Try(Option<tokio::runtime::Runtime>);
impl Drop for Try {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}
/// One try to reach Tor; the outer error means that it could not even start. What a failed
/// client leaves running keeps the next one from connecting, so each has its own runtime,
/// which ends with it.
async fn reach_tor(
    config: TorClientConfig,
    wait: Duration,
) -> Result<Result<Arc<TorClient<PreferredRuntime>>>> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    let mut own = Try(Some(builder.enable_all().build()?));
    let job = own.0.as_ref().expect("just made").spawn(async move {
        let client = TorClient::builder().config(config);
        let client = client.create_unbootstrapped_async().await.map_err(other)?;
        Ok(match tokio::time::timeout(wait, client.bootstrap()).await {
            Ok(Ok(())) => Ok(client),
            Ok(Err(e)) => Err(other(e)),
            Err(_) => Err(Error::new(
                ErrorKind::TimedOut,
                "Tor did not connect in time",
            )),
        })
    });
    let end = job.await.map_err(other)?;
    let runtime = own.0.take().expect("still here");
    match end {
        // The client needs its runtime for as long as the program runs.
        Ok(Ok(_)) => std::mem::forget(runtime),
        _ => {
            let stop = move || runtime.shutdown_timeout(Duration::from_secs(10));
            tokio::task::spawn_blocking(stop).await.map_err(other)?;
        }
    }
    end
}
fn forget_meetings(state: &Path, period: u64) {
    for dir in [state.join("keystore").join("hss"), state.join("hss")] {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let old = name
                .strip_prefix("meeting-")
                .and_then(|r| r.split(['-', '.']).next()?.parse::<u64>().ok())
                .is_some_and(|p| p < period);
            if old {
                let path = e.path();
                let _ = if path.is_dir() {
                    std::fs::remove_dir_all(path)
                } else {
                    std::fs::remove_file(path)
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Transport;
    use std::time::Duration;

    /// 192.0.2.1 is reserved for examples, so no try can succeed.
    #[tokio::test(flavor = "multi_thread")]
    async fn bridges_are_tried_after_a_direct_try_fails() {
        let dir = std::env::temp_dir().join(format!("frith-bridges-{}", std::process::id()));
        let bridge = format!("192.0.2.1:443 {}", "A".repeat(40));
        let (soon, later) = (Duration::from_millis(50), Duration::from_millis(500));
        let end = Transport::tor_within(&dir, &[bridge], "", soon, later).await;
        let why = end.err().expect("no such bridge").to_string();
        assert!(why.contains("in time"), "{why}");
        std::fs::remove_dir_all(dir).ok();
    }
    /// Asked for bridges only, a node never goes on without them. Otherwise bridges that
    /// cannot be used are no reason not to try directly.
    #[tokio::test(flavor = "multi_thread")]
    async fn unusable_bridges_are_an_error_only_where_bridges_are_a_must() {
        let dir = std::env::temp_dir().join(format!("frith-unusable-{}", std::process::id()));
        let (soon, later) = (Duration::from_millis(50), Duration::from_millis(500));
        // A transport not known, no bridge line at all, and one whose helper is missing.
        let id = "A".repeat(40);
        for (line, why) in [
            (format!("scramblesuit 192.0.2.1:443 {id}"), "no usable"),
            ("not a bridge".into(), "no usable"),
            (format!("obfs4 192.0.2.1:443 {id} iat-mode=0"), "lyrebird"),
        ] {
            let lines = [line];
            let must = Transport::tor_within(&dir, &lines, "bridges", soon, later).await;
            let end = must.err().expect("no bridge").to_string();
            assert!(end.contains(why), "{end}");
            let may = Transport::tor_within(&dir, &lines, "auto", soon, later).await;
            let end = may.err().expect("no time to connect").to_string();
            assert!(end.contains("in time"), "{end}");
        }
        std::fs::remove_dir_all(dir).ok();
    }
    /// `FRITH_BRIDGES` names a file of real bridges; `lyrebird` must be beside the test.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "connects to Tor through real bridges"]
    async fn real_bridges_work_after_a_direct_try_fails() {
        let dir = std::env::temp_dir().join(format!("frith-real-{}", std::process::id()));
        let file = std::env::var("FRITH_BRIDGES").expect("a file of bridges");
        let lines = std::fs::read_to_string(file).unwrap();
        let lines: Vec<String> = lines
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect();
        let start = std::time::Instant::now();
        let soon = Duration::from_secs(1);
        let end = Transport::tor_within(&dir, &lines, "", soon, super::BRIDGE_WAIT).await;
        assert!(end.is_ok(), "{:?}", end.err());
        assert!(dir.join("bridged").exists());
        println!("connected through bridges after {:?}", start.elapsed());
    }
    #[tokio::test]
    async fn an_unanswered_call_is_made_again_and_a_refused_one_ends() {
        let made = std::cell::Cell::new(0);
        let call = || {
            made.set(made.get() + 1);
            let n = made.get();
            async move {
                match n {
                    1 => std::future::pending().await,
                    _ => Ok(n),
                }
            }
        };
        assert_eq!(super::insist(call).await.unwrap(), 2);
        made.set(0);
        let refuse = || {
            made.set(made.get() + 1);
            async { Err::<(), _>(super::refused("no")) }
        };
        assert!(super::insist(refuse).await.is_err());
        assert_eq!(made.get(), 1);
    }
    #[test]
    fn only_past_meeting_points_are_forgotten() {
        let state = std::env::temp_dir().join(format!("frith-forget-{}", std::process::id()));
        let hss = state.join("hss");
        let names = ["meeting-9-3", "meeting-10-4", "frith-peer"];
        for n in names {
            std::fs::create_dir_all(hss.join(n)).unwrap();
            std::fs::write(hss.join(format!("{n}.lock")), b"").unwrap();
        }
        super::forget_meetings(&state, 10);
        let left = |n: &str| hss.join(n).exists();
        assert!(!left("meeting-9-3") && !left("meeting-9-3.lock"));
        assert!(left("meeting-10-4") && left("meeting-10-4.lock"));
        assert!(left("frith-peer") && left("frith-peer.lock"));
        std::fs::remove_dir_all(state).unwrap();
    }
}

/// Tor refuses folders other accounts may change. A folder copied from a Windows drive or
/// restored from a backup often arrives open to everyone, so the node closes its own.
#[cfg(unix)]
fn close_to_others(path: &Path, below: bool) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & !0o077));
    }
    if below && meta.is_dir() {
        for entry in std::fs::read_dir(path).into_iter().flatten().flatten() {
            close_to_others(&entry.path(), true);
        }
    }
}

/// Tor's saved state can be left as zeros when the computer loses power or the node is
/// killed mid-write, and Tor then refuses to start. Such files hold only facts Tor
/// relearns (introduction points, guards, timings), so unreadable ones are renamed aside.
/// Keys live in `keystore` and are never touched.
fn set_aside_damaged(state: &Path) {
    let Ok(entries) = std::fs::read_dir(state) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == "keystore") {
            continue;
        }
        if path.is_dir() {
            set_aside_damaged(&path);
        } else if path.extension().is_some_and(|e| e == "json") && !looks_whole(&path) {
            let aside = path.with_extension("json.damaged");
            if std::fs::rename(&path, &aside).is_ok() {
                eprintln!("Set aside damaged Tor state {}", aside.display());
            }
        }
    }
}
fn looks_whole(path: &Path) -> bool {
    let Ok(text) = std::fs::read(path).map(String::from_utf8) else {
        return false;
    };
    let Ok(text) = text else {
        return false;
    };
    let text = text.trim();
    !text.contains('\0')
        && ((text.starts_with('{') && text.ends_with('}'))
            || (text.starts_with('[') && text.ends_with(']')))
}

#[cfg(test)]
mod state_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn copied_folders_are_closed_to_other_accounts() {
        use std::os::unix::fs::PermissionsExt;
        let data = std::env::temp_dir().join(format!("frith-close-{}", std::process::id()));
        let state = data.join("tor/state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("x"), b"x").unwrap();
        let all = [
            data.clone(),
            data.join("tor"),
            state.clone(),
            state.join("x"),
        ];
        for p in &all {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        close_to_others(&data, false);
        close_to_others(&data.join("tor"), true);
        for p in &all {
            let mode = std::fs::metadata(p).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{} is {mode:o}", p.display());
        }
        std::fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn damaged_tor_state_is_set_aside_and_keys_are_kept() {
        let dir = std::env::temp_dir().join(format!("frith-torstate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hss = dir.join("hss").join("svc");
        let keys = dir.join("keystore");
        std::fs::create_dir_all(&hss).unwrap();
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(hss.join("iptpub.json"), [0u8; 426]).unwrap();
        std::fs::write(hss.join("ipts.json"), b"{\n  \"ipts\": []\n}\n").unwrap();
        std::fs::write(hss.join("half.json"), b"{\"ipts\": [").unwrap();
        std::fs::write(keys.join("key.json"), [0u8; 8]).unwrap();
        set_aside_damaged(&dir);
        assert!(hss.join("iptpub.json.damaged").exists());
        assert!(hss.join("half.json.damaged").exists());
        assert!(hss.join("ipts.json").exists());
        assert!(keys.join("key.json").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
