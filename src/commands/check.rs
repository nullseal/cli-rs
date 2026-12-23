//! `nullseal check` — network/connectivity diagnostic.
//!
//! A read-mostly debug tool answering "sharing isn't working, why?". It runs an
//! ordered chain of probes against the resolved backend — config, DNS, TCP/TLS,
//! web, core API, **create-session**, signaling (WebSocket), STUN (UDP) and TURN
//! (relay) — collects a [`CheckResult`] for each, and reports the single most
//! fundamental failing layer as the *blocker*.
//!
//! Two targets:
//! - `check server` — the full chain incl. STUN/TURN.
//! - `check turn`   — the DNS + STUN + TURN subset ("is UDP/relay blocked?"), then the relay
//!   port test ([`RelayPorts`]): does a datagram sent to the allocation's relayed address arrive?
//!
//! Two output modes:
//! - **normal** — one verdict line + (on failure) the single blocker line.
//! - **verbose** (`--verbose`) — the full per-probe ✓/✗ checklist + IPs / URLs /
//!   STUN srflx / TURN relayed address / timings, then the same verdict.
//!
//! `--pipe` emits a compact `probe=ok|fail` form + a `blocker=…` line.
//!
//! The probes never abort on first failure (each is `tokio::time::timeout`-bounded
//! at [`PROBE_TIMEOUT`]); the runner always collects every result so the blocker
//! can be picked from the full picture. Diagnostics are **factual** — they report
//! the observed failure (DNS, TCP, TLS, HTTP status, WS/STUN/TURN timeout), never
//! "a VPN or firewall may be blocking…" speculation.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::api::{ApiClient, IceServer};
use nullseal_p2p_control::transport::SocketIoTransport;
use nullseal_socketio::transport::TungsteniteWs;
use nullseal_turn::allocate::{new_txn_id, Credentials};
use nullseal_turn::attr::Attribute;
use nullseal_turn::control::{Cause, Out, TurnControl};
use nullseal_turn::indication::parse_data_indication;
use nullseal_turn::message::{Class, MessageBuilder, Method};

/// Per-probe timeout. A hung network can't block the whole run past this.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// UDP recv timeout for the STUN binding probe.
const STUN_RECV_TIMEOUT: Duration = Duration::from_secs(5);

// ── Layers ──────────────────────────────────────────────────────────────────

/// The ordered connectivity layers. The blocker is the **first** layer (in this
/// order) that has a failing probe — downstream failures are usually consequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Layer {
    Config,
    Dns,
    TcpTls,
    Web,
    CoreApi,
    Session,
    Signaling,
    Stun,
    Turn,
}

impl Layer {
    /// Short label used in the `Blocker: <layer> — …` line.
    pub fn label(self) -> &'static str {
        match self {
            Layer::Config => "Config",
            Layer::Dns => "DNS",
            Layer::TcpTls => "TCP/TLS",
            Layer::Web => "Web",
            Layer::CoreApi => "Core API",
            Layer::Session => "Session",
            Layer::Signaling => "Signaling",
            Layer::Stun => "STUN",
            Layer::Turn => "TURN",
        }
    }

    /// Whether this layer is *critical* — a failure here means the verdict is
    /// BLOCKED and the exit code is non-zero. The **core** server chain is critical;
    /// `Web` (the nullseal.com app) is informational — a web outage does NOT block
    /// session creation (the CLI uses the core API), so it's non-critical. STUN/TURN
    /// are surfaced as a P2P warning, not a hard "can't reach the server" failure.
    pub fn is_critical(self) -> bool {
        matches!(
            self,
            Layer::Config | Layer::Dns | Layer::TcpTls | Layer::CoreApi | Layer::Session | Layer::Signaling
        )
    }
}

// ── CheckResult ───────────────────────────────────────────────────────────────

/// The outcome of a single probe.
#[derive(Debug, Clone)]
pub struct CheckResult {
    /// Which ordered layer this probe belongs to.
    pub layer: Layer,
    /// Human label (e.g. "DNS — core host").
    pub name: &'static str,
    /// Whether the probe succeeded.
    pub ok: bool,
    /// Factual detail — resolved IPs / srflx / relayed addr on success, or the
    /// observed failure (timeout / refused / HTTP status) on failure.
    pub detail: String,
    /// Wall-clock latency of the probe, if measured.
    pub latency_ms: Option<u64>,
}

impl CheckResult {
    fn ok(layer: Layer, name: &'static str, detail: impl Into<String>, latency_ms: Option<u64>) -> Self {
        Self { layer, name, ok: true, detail: detail.into(), latency_ms }
    }
    fn fail(layer: Layer, name: &'static str, detail: impl Into<String>, latency_ms: Option<u64>) -> Self {
        Self { layer, name, ok: false, detail: detail.into(), latency_ms }
    }
}

// ── RelayPorts ──────────────────────────────────────────────────────────────

/// The outcome of the relay port test (`check turn` only). Its own type, not a [`CheckResult`]:
/// it never changes the verdict, the blocker or the exit code, because two relayed sides work
/// with the relay's port range closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayPorts {
    /// A probe sent to the relayed address came back through the relay.
    Reachable { relayed: SocketAddr, ms: u64 },
    /// `probes` were sent to the relayed address and none arrived.
    NotReachable { relayed: SocketAddr, probes: u32, ms: u64 },
    /// The test could not be made: a refused permission, no answer, a socket error.
    NotTested { relayed: SocketAddr, reason: String, ms: u64 },
    /// STUN or TURN failed first, so there is no allocation to test.
    NoAllocation,
}

// ── Blocker / verdict (pure, unit-testable) ───────────────────────────────────

/// The verdict computed from the collected results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Everything (server chain + STUN/TURN) passed.
    Ok,
    /// The server chain is healthy but STUN/TURN failed — sessions can be
    /// created, but P2P will fall back to relay / may not connect.
    OkButP2pMayFail { blocker_line: String },
    /// A critical (server-chain) layer failed.
    Blocked { blocker_line: String },
}

impl Verdict {
    /// Exit code: 0 only when the critical checks pass; non-zero otherwise.
    pub fn exit_code(&self) -> i32 {
        match self {
            Verdict::Ok | Verdict::OkButP2pMayFail { .. } => 0,
            Verdict::Blocked { .. } => 1,
        }
    }
}

/// Format the single `Blocker:` line for a failing probe — `<layer> — <factual cause>`.
pub fn blocker_line(r: &CheckResult) -> String {
    format!("{} — {}", r.layer.label(), r.detail)
}

/// First failing probe whose layer matches `pred`, walked in layer order.
fn first_failing(results: &[CheckResult], pred: impl Fn(Layer) -> bool) -> Option<&CheckResult> {
    const ORDER: [Layer; 9] = [
        Layer::Config, Layer::Dns, Layer::TcpTls, Layer::Web,
        Layer::CoreApi, Layer::Session, Layer::Signaling, Layer::Stun, Layer::Turn,
    ];
    ORDER
        .iter()
        .filter(|l| pred(**l))
        .find_map(|&layer| results.iter().find(|r| r.layer == layer && !r.ok))
}

/// Compute the verdict from the collected probe results.
pub fn compute_verdict(results: &[CheckResult]) -> Verdict {
    // 1. First failing *critical* (core-chain) layer → BLOCKED.
    if let Some(r) = first_failing(results, |l| l.is_critical()) {
        return Verdict::Blocked { blocker_line: blocker_line(r) };
    }
    // 2. No critical failure, but STUN/TURN down → sessions can still be created,
    //    but P2P may fall back to relay / fail.
    if let Some(r) = first_failing(results, |l| matches!(l, Layer::Stun | Layer::Turn)) {
        return Verdict::OkButP2pMayFail { blocker_line: blocker_line(r) };
    }
    // 3. Otherwise OK. A Web-only failure (the nullseal.com app) is informational —
    //    shown in --verbose, but it never blocks "can I create a session?".
    Verdict::Ok
}

/// Exit code for the whole command. `check turn` is a focused reachability check —
/// a blocked TURN/STUN is a failure for it (non-zero); for `check server` the same
/// state stays "OK, but P2P may fail" (exit 0, sessions can still be created).
pub fn exit_for(target: Target, verdict: &Verdict) -> i32 {
    match (target, verdict) {
        (Target::Turn, Verdict::OkButP2pMayFail { .. }) => 1,
        _ => verdict.exit_code(),
    }
}

// ── Formatting (pure, unit-testable) ──────────────────────────────────────────

/// Which command we ran — only affects the headline label in normal mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Server,
    Turn,
}

/// Normal (default) output: just the verdict + (on failure) one blocker line.
pub fn format_normal(target: Target, verdict: &Verdict, relay: Option<&RelayPorts>) -> String {
    let headline = match (target, verdict) {
        (Target::Server, Verdict::Ok) => "Server connectivity: OK".to_string(),
        (Target::Server, Verdict::OkButP2pMayFail { blocker_line }) => {
            format!("Server connectivity: OK, but P2P may fail\nBlocker: {blocker_line}")
        }
        (Target::Server, Verdict::Blocked { blocker_line }) => {
            format!("Server connectivity: BLOCKED\nBlocker: {blocker_line}")
        }
        (Target::Turn, Verdict::Ok) => "TURN/STUN: reachable".to_string(),
        (Target::Turn, Verdict::OkButP2pMayFail { blocker_line }) => {
            format!("TURN/STUN: blocked — {}", strip_layer_prefix(blocker_line))
        }
        (Target::Turn, Verdict::Blocked { blocker_line }) => {
            format!("TURN/STUN: blocked — {}", strip_layer_prefix(blocker_line))
        }
    };
    match relay.and_then(relay_line) {
        Some(line) => format!("{headline}\n{line}"),
        None => headline,
    }
}

/// The `Relay ports:` line of the normal output; none without an allocation.
fn relay_line(relay: &RelayPorts) -> Option<String> {
    match relay {
        RelayPorts::Reachable { .. } => Some("Relay ports: reachable".to_string()),
        RelayPorts::NotReachable { .. } => Some(format!("Relay ports: not reachable — {}", nothing_arrived(relay))),
        RelayPorts::NotTested { reason, .. } => Some(format!("Relay ports: not tested — {reason}")),
        RelayPorts::NoAllocation => None,
    }
}

/// What was sent and that nothing came: facts only, no guess at the cause.
fn nothing_arrived(relay: &RelayPorts) -> String {
    match relay {
        RelayPorts::NotReachable { relayed, probes, .. } => {
            format!("none of {probes} probes sent to {relayed} arrived")
        }
        _ => String::new(),
    }
}

/// The relay port test as a line of the verbose checklist; `·` is for not tested.
fn relay_check_line(relay: &RelayPorts) -> Option<String> {
    let (mark, detail, ms) = match relay {
        RelayPorts::Reachable { relayed, ms } => ("✓", format!("reachable at {relayed}"), ms),
        RelayPorts::NotReachable { ms, .. } => ("✗", nothing_arrived(relay), ms),
        RelayPorts::NotTested { relayed, reason, ms } => ("·", format!("not tested at {relayed}: {reason}"), ms),
        RelayPorts::NoAllocation => return None,
    };
    Some(format!("  {mark} [{}] Relay ports — {detail} ({ms} ms)\n", Layer::Turn.label()))
}

/// For the `check turn` headline we already say "TURN/STUN"; drop the redundant
/// `STUN — ` / `TURN — ` layer prefix from the cause for that one line.
fn strip_layer_prefix(line: &str) -> String {
    line.split_once(" — ").map(|(_, rest)| rest.to_string()).unwrap_or_else(|| line.to_string())
}

/// Verbose output: the full ordered checklist + the verdict.
pub fn format_verbose(target: Target, results: &[CheckResult], relay: Option<&RelayPorts>, verdict: &Verdict) -> String {
    let mut out = String::new();
    out.push_str("Connectivity diagnostic\n");
    for r in results {
        let mark = if r.ok { "✓" } else { "✗" };
        let timing = match r.latency_ms {
            Some(ms) => format!(" ({ms} ms)"),
            None => String::new(),
        };
        out.push_str(&format!("  {mark} [{}] {} — {}{timing}\n", r.layer.label(), r.name, r.detail));
    }
    if let Some(line) = relay.and_then(relay_check_line) {
        out.push_str(&line);
    }
    out.push('\n');
    out.push_str(&format_normal(target, verdict, None));
    out
}

/// Pipe (`--pipe`) output: compact, machine-readable. One `probe=ok|fail` line
/// per result, `relay_ports=ok|fail|skipped` for `check turn`, plus a final `blocker=…` line. Exit code is authoritative.
pub fn format_pipe(results: &[CheckResult], relay: Option<&RelayPorts>, verdict: &Verdict) -> String {
    let mut out = String::new();
    for r in results {
        out.push_str(&format!("{}={}\n", probe_key(r.layer, r.name), if r.ok { "ok" } else { "fail" }));
    }
    if let Some(relay) = relay {
        let value = match relay {
            RelayPorts::Reachable { .. } => "ok",
            RelayPorts::NotReachable { .. } => "fail",
            RelayPorts::NotTested { .. } | RelayPorts::NoAllocation => "skipped",
        };
        out.push_str(&format!("relay_ports={value}\n"));
    }
    let blocker = match verdict {
        Verdict::Ok => "none".to_string(),
        Verdict::OkButP2pMayFail { blocker_line } | Verdict::Blocked { blocker_line } => blocker_line.clone(),
    };
    out.push_str(&format!("blocker={blocker}"));
    out
}

/// Stable snake_case key for a probe in pipe mode (`dns_core`, `tcp_tls_core`, …).
fn probe_key(layer: Layer, name: &str) -> String {
    let layer_key = match layer {
        Layer::Config => "config",
        Layer::Dns => "dns",
        Layer::TcpTls => "tcp_tls",
        Layer::Web => "web",
        Layer::CoreApi => "core_api",
        Layer::Session => "session",
        Layer::Signaling => "signaling",
        Layer::Stun => "stun",
        Layer::Turn => "turn",
    };
    // Only DNS and TCP/TLS have >1 probe (core host vs web host); disambiguate
    // those with a suffix. All other layers have a single probe → bare key.
    let suffix = if matches!(layer, Layer::Dns | Layer::TcpTls) {
        if name.contains("web") || name.contains("Web") {
            "_web"
        } else if name.contains("core") || name.contains("Core") {
            "_core"
        } else {
            ""
        }
    } else {
        ""
    };
    format!("{layer_key}{suffix}")
}

// ── URL / host resolution (mirrors share.rs, no duplicated probe logic) ───────

/// Resolve the core API base the same way `share`/`get` do: `-s` → env →
/// compile-time fallback. Returns `Err` when nothing is set (which alone explains
/// "can't create a session").
fn resolve_core_url(server: Option<&str>) -> Result<String> {
    server
        .map(str::to_owned)
        .or_else(|| std::env::var("CLI_APPS_CORE_URL").ok())
        .or_else(|| option_env!("CLI_APPS_CORE_URL").map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("CLI_APPS_CORE_URL environment variable is not set"))
}

/// Resolve the web base (`CLI_APPS_USER_URL`), same as `share`/`get`.
fn resolve_user_url() -> Option<String> {
    std::env::var("CLI_APPS_USER_URL")
        .ok()
        .or_else(|| option_env!("CLI_APPS_USER_URL").map(str::to_owned))
}

/// Extract `(host, port)` from a URL, defaulting the port from the scheme
/// (https/wss → 443, http/ws → 80).
pub fn host_port(url_str: &str) -> Result<(String, u16)> {
    let parsed = url::Url::parse(url_str)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("URL has no host: {url_str}"))?
        .to_string();
    let port = parsed.port().unwrap_or(match parsed.scheme() {
        "https" | "wss" => 443,
        _ => 80,
    });
    Ok((host, port))
}

/// Parse a `stun:host:port` URI into `host:port` (port defaults to 3478).
fn parse_stun_uri(uri: &str) -> Option<String> {
    let stripped = uri.strip_prefix("stun:").or_else(|| uri.strip_prefix("stuns:")).unwrap_or(uri);
    let addr_part = stripped.split('?').next().unwrap_or(stripped);
    if addr_part.is_empty() {
        return None;
    }
    if addr_part.contains(':') {
        Some(addr_part.to_string())
    } else {
        Some(format!("{addr_part}:3478"))
    }
}

/// Pull the first `stun:` URI out of an ICE server config.
fn first_stun_uri(ice_servers: &[IceServer]) -> Option<String> {
    ice_servers.iter().find_map(|s| uris_of(s).into_iter().find(|u| u.starts_with("stun:") || u.starts_with("stuns:")))
}

/// Pull the first `turn:` server (uri + creds) out of an ICE server config.
fn first_turn(ice_servers: &[IceServer]) -> Option<(String, String, String)> {
    ice_servers.iter().find_map(|s| {
        let username = s.username.clone()?;
        let credential = s.credential.clone()?;
        let uri = uris_of(s).into_iter().find(|u| u.starts_with("turn:") || u.starts_with("turns:"))?;
        Some((uri, username, credential))
    })
}

/// Normalize an `IceServer.urls` (string or array) into a `Vec<String>`.
fn uris_of(s: &IceServer) -> Vec<String> {
    if let Some(u) = s.urls.as_str() {
        return vec![u.to_string()];
    }
    if let Some(arr) = s.urls.as_array() {
        return arr.iter().filter_map(|u| u.as_str().map(String::from)).collect();
    }
    Vec::new()
}

/// Whether the ICE config advertises any `turn:` server.
fn has_turn_entry(ice_servers: &[IceServer]) -> bool {
    ice_servers.iter().any(|s| uris_of(s).iter().any(|u| u.starts_with("turn:") || u.starts_with("turns:")))
}

// ── Probes (network I/O; each timeout-bounded) ────────────────────────────────

/// DNS-resolve `host:port`, returning the resolved IPs.
async fn probe_dns(layer: Layer, name: &'static str, host: &str, port: u16) -> CheckResult {
    let start = Instant::now();
    let target = format!("{host}:{port}");
    match timeout(PROBE_TIMEOUT, tokio::net::lookup_host(target.clone())).await {
        Ok(Ok(addrs)) => {
            let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            let ms = start.elapsed().as_millis() as u64;
            if ips.is_empty() {
                CheckResult::fail(layer, name, format!("cannot resolve {host} (no addresses)"), Some(ms))
            } else {
                CheckResult::ok(layer, name, format!("{host} → {}", ips.join(", ")), Some(ms))
            }
        }
        Ok(Err(e)) => CheckResult::fail(layer, name, format!("cannot resolve {host}: {e}"), Some(start.elapsed().as_millis() as u64)),
        Err(_) => CheckResult::fail(layer, name, format!("DNS lookup for {host} timed out"), Some(PROBE_TIMEOUT.as_millis() as u64)),
    }
}

/// TCP+TLS reachability: a HEAD to the URL root via reqwest (which does the TCP +
/// TLS handshake using the OS cert store). Any HTTP response — including 4xx —
/// proves the transport layer is up; only connect/timeout/TLS errors fail here.
async fn probe_tcp_tls(layer: Layer, name: &'static str, base_url: &str) -> CheckResult {
    let start = Instant::now();
    let client = crate::tls_provider::new_client();
    let root = base_url.trim_end_matches('/').to_string();
    match timeout(PROBE_TIMEOUT, client.head(&root).send()).await {
        Ok(Ok(resp)) => CheckResult::ok(
            layer,
            name,
            format!("reachable (HTTP {})", resp.status().as_u16()),
            Some(start.elapsed().as_millis() as u64),
        ),
        Ok(Err(e)) => CheckResult::fail(layer, name, tcp_tls_cause(base_url, &e), Some(start.elapsed().as_millis() as u64)),
        Err(_) => CheckResult::fail(layer, name, format!("connection to {root} timed out"), Some(PROBE_TIMEOUT.as_millis() as u64)),
    }
}

/// Factual cause string for a reqwest transport failure (refused / TLS / other).
fn tcp_tls_cause(base_url: &str, e: &reqwest::Error) -> String {
    let host = host_port(base_url).map(|(h, p)| format!("{h}:{p}")).unwrap_or_else(|_| base_url.to_string());
    let msg = e.to_string();
    let low = msg.to_lowercase();
    if low.contains("refused") {
        format!("connection refused to {host}")
    } else if low.contains("certificate") || low.contains("tls") || low.contains("handshake") {
        format!("TLS error to {host}: {msg}")
    } else {
        format!("cannot reach {host}: {msg}")
    }
}

/// HTTP GET the web base `/` — expect 2xx/3xx.
async fn probe_web(base_url: &str) -> CheckResult {
    let layer = Layer::Web; // informational: web-app reachability, NON-critical (session creation uses the core API, not the web app)
    let name = "Web reachable (nullseal.com)";
    let start = Instant::now();
    let client = crate::tls_provider::new_client();
    let root = base_url.trim_end_matches('/').to_string();
    match timeout(PROBE_TIMEOUT, client.get(&root).send()).await {
        Ok(Ok(resp)) => {
            let status = resp.status();
            let ms = start.elapsed().as_millis() as u64;
            if status.is_success() || status.is_redirection() {
                CheckResult::ok(layer, name, format!("HTTP {}", status.as_u16()), Some(ms))
            } else {
                CheckResult::fail(layer, name, format!("HTTP {} from web base", status.as_u16()), Some(ms))
            }
        }
        Ok(Err(e)) => CheckResult::fail(layer, name, tcp_tls_cause(base_url, &e), Some(start.elapsed().as_millis() as u64)),
        Err(_) => CheckResult::fail(layer, name, format!("web GET to {root} timed out"), Some(PROBE_TIMEOUT.as_millis() as u64)),
    }
}

/// Core API liveness: `GET /p2p/ice-servers`. Returns the parsed ICE servers on
/// success (the STUN/TURN probes reuse them) alongside the result.
async fn probe_core_api(client: &ApiClient) -> (CheckResult, Vec<IceServer>) {
    let name = "Core API (get ICE servers)";
    let start = Instant::now();
    match timeout(PROBE_TIMEOUT, client.get_ice_servers()).await {
        Ok(Ok(servers)) => {
            let ms = start.elapsed().as_millis() as u64;
            let turn = if has_turn_entry(&servers) { ", turn: present" } else { ", turn: none" };
            let detail = format!("{} ICE server(s){turn}", servers.len());
            (CheckResult::ok(Layer::CoreApi, name, detail, Some(ms)), servers)
        }
        Ok(Err(e)) => (
            CheckResult::fail(Layer::CoreApi, name, api_cause(&e), Some(start.elapsed().as_millis() as u64)),
            Vec::new(),
        ),
        Err(_) => (
            CheckResult::fail(Layer::CoreApi, name, "ICE-servers request timed out", Some(PROBE_TIMEOUT.as_millis() as u64)),
            Vec::new(),
        ),
    }
}

/// A random password for the probe session: 16 random bytes as hex.
fn throwaway_password() -> String {
    let mut bytes = [0u8; 16];
    crate::crypto::os_fill(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Create-session (headline): `POST /p2p/sessions`, with the proof of a random
/// throwaway password, as `share --p2p` makes it. The session auto-expires
/// (~30 min) — there is no delete endpoint, so we don't try to delete it.
async fn probe_session(client: &ApiClient) -> CheckResult {
    let name = "Create session";
    let start = Instant::now();
    // The proof of a password nobody knows: random, used once, never printed.
    let proof = crate::share_proof::create_share_proof(&throwaway_password());
    match timeout(PROBE_TIMEOUT, client.create_p2p_session(&proof, "p2p")).await {
        Ok(Ok(resp)) => {
            let ms = start.elapsed().as_millis() as u64;
            let sid = truncate_id(&resp.session_id);
            CheckResult::ok(Layer::Session, name, format!("session {sid} created (auto-expires ~30 min)"), Some(ms))
        }
        Ok(Err(e)) => CheckResult::fail(Layer::Session, name, api_cause(&e), Some(start.elapsed().as_millis() as u64)),
        Err(_) => CheckResult::fail(Layer::Session, name, "create-session request timed out", Some(PROBE_TIMEOUT.as_millis() as u64)),
    }
}

/// Factual cause from an `ApiError` (network vs request failed).
fn api_cause(e: &crate::api::ApiError) -> String {
    match e {
        crate::api::ApiError::Network(ne) => {
            let msg = ne.to_string();
            if let Some(status) = ne.status() {
                format!("HTTP {}", status.as_u16())
            } else if msg.to_lowercase().contains("refused") {
                "connection refused".to_string()
            } else {
                format!("network error: {msg}")
            }
        }
        other => other.to_string(),
    }
}

/// Truncate a session id for display (first 8 chars + …).
fn truncate_id(id: &str) -> String {
    if id.len() > 8 {
        format!("{}…", &id[..8])
    } else {
        id.to_string()
    }
}

/// Signaling: connect the Socket.IO `/p2p` namespace, confirm the CONNECT
/// handshake, then drop the transport (disconnect).
async fn probe_signaling(base_url: &str) -> CheckResult {
    let name = "Signaling (Socket.IO /p2p)";
    let start = Instant::now();
    let ws_url = match TungsteniteWs::build_url(base_url) {
        Ok(u) => u,
        Err(e) => return CheckResult::fail(Layer::Signaling, name, format!("bad WS URL: {e}"), None),
    };
    let connect = async {
        let ws = TungsteniteWs::connect(&ws_url).await?;
        let (transport, _evts) = SocketIoTransport::connect(ws, "p2p").await?;
        // Handshake confirmed by a successful connect; drop to disconnect.
        drop(transport);
        Ok::<(), anyhow::Error>(())
    };
    match timeout(PROBE_TIMEOUT, connect).await {
        Ok(Ok(())) => CheckResult::ok(Layer::Signaling, name, format!("handshake OK ({ws_url})"), Some(start.elapsed().as_millis() as u64)),
        Ok(Err(e)) => CheckResult::fail(Layer::Signaling, name, format!("WebSocket handshake failed: {e}"), Some(start.elapsed().as_millis() as u64)),
        Err(_) => CheckResult::fail(Layer::Signaling, name, "WebSocket handshake timed out", Some(PROBE_TIMEOUT.as_millis() as u64)),
    }
}

/// STUN Binding (UDP): send a Binding request to the first `stun:` server, expect
/// the server-reflexive (srflx) address back. No response ⇒ UDP egress filtered.
async fn probe_stun(ice_servers: &[IceServer]) -> CheckResult {
    let name = "STUN Binding (UDP)";
    let start = Instant::now();
    let uri = match first_stun_uri(ice_servers) {
        Some(u) => u,
        None => return CheckResult::fail(Layer::Stun, name, "no stun: server in ICE config", None),
    };
    let host_port = match parse_stun_uri(&uri) {
        Some(hp) => hp,
        None => return CheckResult::fail(Layer::Stun, name, format!("unparseable STUN URI: {uri}"), None),
    };
    let server: SocketAddr = match timeout(PROBE_TIMEOUT, tokio::net::lookup_host(&host_port)).await {
        Ok(Ok(mut it)) => match it.next() {
            Some(a) => a,
            None => return CheckResult::fail(Layer::Stun, name, format!("cannot resolve STUN host {host_port}"), None),
        },
        Ok(Err(e)) => return CheckResult::fail(Layer::Stun, name, format!("cannot resolve STUN host {host_port}: {e}"), None),
        Err(_) => return CheckResult::fail(Layer::Stun, name, format!("DNS for STUN host {host_port} timed out"), None),
    };

    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => return CheckResult::fail(Layer::Stun, name, format!("UDP bind failed: {e}"), None),
    };
    let txn_id = new_txn_id();
    let req = MessageBuilder::new(Method::Binding, Class::Request, txn_id).build_with_fingerprint();
    if let Err(e) = socket.send_to(&req, server).await {
        return CheckResult::fail(Layer::Stun, name, format!("UDP send failed: {e}"), None);
    }
    let mut buf = [0u8; 2048];
    match timeout(STUN_RECV_TIMEOUT, socket.recv_from(&mut buf)).await {
        Ok(Ok((len, _src))) => {
            let ms = start.elapsed().as_millis() as u64;
            match nullseal_turn::message::decode(&buf[..len]) {
                Some(msg) => {
                    let srflx = msg.attrs.iter().find_map(|a| match a {
                        nullseal_turn::attr::Attribute::XorMappedAddress(addr)
                        | nullseal_turn::attr::Attribute::MappedAddress(addr) => Some(*addr),
                        _ => None,
                    });
                    match srflx {
                        Some(addr) => CheckResult::ok(Layer::Stun, name, format!("srflx {addr} (via {uri})"), Some(ms)),
                        None => CheckResult::fail(Layer::Stun, name, "STUN response had no mapped address", Some(ms)),
                    }
                }
                None => CheckResult::fail(Layer::Stun, name, "malformed STUN response", Some(ms)),
            }
        }
        Ok(Err(e)) => CheckResult::fail(Layer::Stun, name, format!("UDP recv error: {e}"), Some(start.elapsed().as_millis() as u64)),
        Err(_) => CheckResult::fail(Layer::Stun, name, "no STUN response — UDP may be filtered", Some(STUN_RECV_TIMEOUT.as_millis() as u64)),
    }
}

/// What a successful TURN Allocate leaves: the socket and what the relay answered, for the
/// relay port test on the same allocation.
struct Allocated {
    socket: UdpSocket,
    server: SocketAddr,
    creds: Credentials,
    alloc: crate::webrtc::turn::TurnAllocation,
}

/// TURN Allocate (UDP): drive a real allocate (long-term cred) against the first
/// `turn:` server and confirm a relayed address. Let the allocation expire (no refresh).
async fn probe_turn(ice_servers: &[IceServer]) -> (CheckResult, Option<Allocated>) {
    let name = "TURN Allocate (UDP)";
    let start = Instant::now();
    let (uri, username, credential) = match first_turn(ice_servers) {
        Some(t) => t,
        None => return (CheckResult::fail(Layer::Turn, name, "no turn: server (with credentials) in ICE config", None), None),
    };
    let server = match crate::webrtc::turn::parse_turn_uri(&uri) {
        Ok(a) => a,
        Err(e) => return (CheckResult::fail(Layer::Turn, name, format!("unparseable TURN URI {uri}: {e}"), None), None),
    };
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => return (CheckResult::fail(Layer::Turn, name, format!("UDP bind failed: {e}"), None), None),
    };
    let creds = Credentials { username, password: credential };
    match timeout(PROBE_TIMEOUT, crate::webrtc::turn::allocate(&socket, server, creds.clone())).await {
        Ok(Ok(alloc)) => {
            let ms = start.elapsed().as_millis() as u64;
            let result = CheckResult::ok(
                Layer::Turn,
                name,
                format!("relayed {} (srflx {}, via {uri}, expires ~{}s)", alloc.relayed, alloc.srflx, alloc.lifetime),
                Some(ms),
            );
            (result, Some(Allocated { socket, server, creds, alloc }))
        }
        Ok(Err(e)) => (CheckResult::fail(Layer::Turn, name, turn_cause(&e), Some(start.elapsed().as_millis() as u64)), None),
        Err(_) => (CheckResult::fail(Layer::Turn, name, "no allocate response (UDP relay blocked)", Some(PROBE_TIMEOUT.as_millis() as u64)), None),
    }
}

/// Factual cause from a TURN allocate failure (auth vs timeout vs other).
fn turn_cause(e: &anyhow::Error) -> String {
    let msg = e.to_string();
    let low = msg.to_lowercase();
    if low.contains("timed out") || low.contains("timeout") {
        "no allocate response (UDP relay blocked)".to_string()
    } else if low.contains("401") || low.contains("403") || low.contains("unauthor") {
        format!("auth failed: {msg}")
    } else {
        format!("allocate failed: {msg}")
    }
}

// ── Runner ────────────────────────────────────────────────────────────────────

/// Build the "resolved config" check (always first; never a blocker on its own
/// unless the core URL is unset).
fn config_result(core_url: &Result<String>, user_url: &Option<String>, ws_url: &Option<String>) -> CheckResult {
    let name = "Resolved config";
    match core_url {
        Ok(core) => {
            let web = user_url.clone().unwrap_or_else(|| "(CLI_APPS_USER_URL unset)".to_string());
            let ws = ws_url.clone().unwrap_or_else(|| "(n/a)".to_string());
            CheckResult::ok(Layer::Config, name, format!("core={core}  web={web}  ws={ws}"), None)
        }
        Err(e) => CheckResult::fail(Layer::Config, name, e.to_string(), None),
    }
}

/// Run all probes for `check server` (full chain) and return the ordered results.
pub async fn run_server_probes(server: Option<&str>, user_url: Option<String>) -> Vec<CheckResult> {
    let core_url = resolve_core_url(server);
    let ws_url = core_url.as_ref().ok().and_then(|c| TungsteniteWs::build_url(c).ok());

    let mut results = vec![config_result(&core_url, &user_url, &ws_url)];

    // Without a core URL nothing downstream is meaningful — config is the blocker.
    let core = match &core_url {
        Ok(c) => c.clone(),
        Err(_) => return results,
    };

    // DNS — core host (and web host if configured).
    if let Ok((host, port)) = host_port(&core) {
        results.push(probe_dns(Layer::Dns, "DNS — core host", &host, port).await);
    }
    if let Some(web) = &user_url {
        if let Ok((host, port)) = host_port(web) {
            results.push(probe_dns(Layer::Dns, "DNS — web host", &host, port).await);
        }
    }

    // TCP/TLS — core (and web reachability).
    results.push(probe_tcp_tls(Layer::TcpTls, "TCP/TLS — core host", &core).await);
    if let Some(web) = &user_url {
        results.push(probe_web(web).await);
    }

    // Core API + session.
    let client = ApiClient::new(&core);
    let (api_result, ice_servers) = probe_core_api(&client).await;
    results.push(api_result);
    results.push(probe_session(&client).await);

    // Signaling.
    results.push(probe_signaling(&core).await);

    // STUN + TURN (reuse the ICE servers from the core-API probe).
    results.push(probe_stun(&ice_servers).await);
    results.push(probe_turn(&ice_servers).await.0);

    results
}

/// Run the `check turn` subset: DNS (core) + STUN + TURN. We still need the ICE
/// config from the core API to know which STUN/TURN servers to probe, so a core
/// failure surfaces factually (and as the blocker) here too.
pub async fn run_turn_probes(server: Option<&str>) -> (Vec<CheckResult>, RelayPorts) {
    let core_url = resolve_core_url(server);
    let ws_url = core_url.as_ref().ok().and_then(|c| TungsteniteWs::build_url(c).ok());
    let mut results = vec![config_result(&core_url, &resolve_user_url(), &ws_url)];

    let core = match &core_url {
        Ok(c) => c.clone(),
        Err(_) => return (results, RelayPorts::NoAllocation),
    };

    if let Ok((host, port)) = host_port(&core) {
        results.push(probe_dns(Layer::Dns, "DNS — core host", &host, port).await);
    }

    let client = ApiClient::new(&core);
    let (api_result, ice_servers) = probe_core_api(&client).await;
    results.push(api_result);

    results.push(probe_stun(&ice_servers).await);
    let (turn, allocated) = probe_turn(&ice_servers).await;
    results.push(turn);
    let relay = match &allocated {
        Some(a) => test_relay_ports(a).await,
        None => RelayPorts::NoAllocation,
    };
    (results, relay)
}

// ── Relay port test (network I/O) ─────────────────────────────────────────────
//
// A relay answers on one port and gives each allocation its own port from a range. With
// that range closed the Allocate still succeeds, so this sends a datagram to the relayed
// address from a second socket and looks for it at the allocation's socket. The stage
// limits below add up to less than `PROBE_TIMEOUT`, which bounds the whole test.

/// Wait for the Binding answer on the second socket.
const RELAY_BINDING_WAIT: Duration = Duration::from_millis(800);
/// The Binding request is sent again this often within that wait: one lost packet must not
/// leave the address a guess.
const RELAY_BINDING_RESEND: Duration = Duration::from_millis(250);
/// Wait for the permission: two transmissions of the request, and a third with a fast relay.
const RELAY_PERMISSION_WAIT: Duration = Duration::from_millis(1600);
/// Probes sent at most, the gap between them, and the wait after the last one.
const RELAY_PROBES: u32 = 5;
const RELAY_PROBE_GAP: Duration = Duration::from_millis(300);
const RELAY_LAST_WAIT: Duration = Duration::from_secs(1);

async fn test_relay_ports(turn: &Allocated) -> RelayPorts {
    let start = Instant::now();
    let outcome = timeout(PROBE_TIMEOUT, relay_probe(turn))
        .await
        .unwrap_or_else(|_| Err("the test did not end in time".to_string()));
    let relayed = turn.alloc.relayed;
    let ms = start.elapsed().as_millis() as u64;
    match outcome {
        Ok(true) => RelayPorts::Reachable { relayed, ms },
        Ok(false) => RelayPorts::NotReachable { relayed, probes: RELAY_PROBES, ms },
        Err(reason) => RelayPorts::NotTested { relayed, reason, ms },
    }
}

/// `Ok(true)` when a probe arrived, `Ok(false)` when none did, `Err` with why no probe could
/// be judged.
async fn relay_probe(turn: &Allocated) -> Result<bool, String> {
    let second = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| format!("second UDP socket: {e}"))?;
    // The address the relay will see the probes come from.
    // With no answer the allocation's address is a guess (a NAT may give this socket another
    // public IP): a probe that arrives still counts, silence then says nothing.
    let mapped = mapped_address(&second, turn.server).await?;
    let own = mapped.unwrap_or(turn.alloc.srflx);
    permit(turn, own).await?;

    // Random bytes and nothing else: no ID, name, address, version or marker.
    let mut probe = [0u8; 32];
    crate::crypto::os_fill(&mut probe);

    let mut buf = [0u8; 2048];
    let mut sent = 0;
    let mut deadline = tokio::time::Instant::now();
    loop {
        match tokio::time::timeout_at(deadline, turn.socket.recv_from(&mut buf)).await {
            Ok(Ok((len, from))) => {
                let arrived = from == turn.server
                    && matches!(
                        parse_data_indication(&buf[..len]),
                        Some((peer, data)) if peer.ip() == own.ip() && data == probe
                    );
                if arrived {
                    return Ok(true);
                }
            }
            Ok(Err(e)) => return Err(format!("UDP recv error: {e}")),
            Err(_) if sent < RELAY_PROBES => {
                second
                    .send_to(&probe, turn.alloc.relayed)
                    .await
                    .map_err(|e| format!("second UDP socket: send failed: {e}"))?;
                sent += 1;
                let wait = if sent < RELAY_PROBES { RELAY_PROBE_GAP } else { RELAY_LAST_WAIT };
                deadline = tokio::time::Instant::now() + wait;
            }
            Err(_) if mapped.is_none() => {
                return Err("no Binding answer for the second socket, and no probe arrived".to_string());
            }
            Err(_) => return Ok(false),
        }
    }
}

/// STUN Binding from `socket` to the relay (it answers those on the same port): the public
/// address of that socket, or `None` with no answer in time. The request is sent until then.
async fn mapped_address(socket: &UdpSocket, server: SocketAddr) -> Result<Option<SocketAddr>, String> {
    let txn_id = new_txn_id();
    let request = MessageBuilder::new(Method::Binding, Class::Request, txn_id).build_with_fingerprint();
    let mut resend = tokio::time::Instant::now();
    let deadline = tokio::time::Instant::now() + RELAY_BINDING_WAIT;
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = match tokio::time::timeout_at(resend.min(deadline), socket.recv_from(&mut buf)).await {
            Ok(Ok(got)) => got,
            Ok(Err(e)) => return Err(format!("second UDP socket: recv error: {e}")),
            Err(_) if tokio::time::Instant::now() >= deadline => return Ok(None),
            Err(_) => {
                socket
                    .send_to(&request, server)
                    .await
                    .map_err(|e| format!("second UDP socket: send failed: {e}"))?;
                resend = tokio::time::Instant::now() + RELAY_BINDING_RESEND;
                continue;
            }
        };
        let answer = nullseal_turn::message::decode(&buf[..len]);
        match answer {
            Some(msg) if from == server && msg.txn_id == txn_id => {
                return Ok(msg.attrs.iter().find_map(|a| match a {
                    Attribute::XorMappedAddress(addr) => Some(*addr),
                    _ => None,
                }));
            }
            _ => {}
        }
    }
}

/// Ask the relay, from the allocation's socket, to let `peer`'s IP send to the allocation.
async fn permit(turn: &Allocated, peer: SocketAddr) -> Result<(), String> {
    let alloc = &turn.alloc;
    let mut control = TurnControl::new(
        turn.creds.clone(),
        turn.server,
        &alloc.realm,
        &alloc.nonce,
        alloc.lifetime,
        Instant::now(),
    );
    let deadline = Instant::now() + RELAY_PERMISSION_WAIT;
    let mut outs = control.want_permission(peer, Instant::now());
    let mut buf = [0u8; 2048];
    loop {
        for out in outs {
            match out {
                Out::Send(request) => {
                    turn.socket
                        .send_to(&request.bytes, turn.server)
                        .await
                        .map_err(|e| format!("UDP send failed: {e}"))?;
                }
                Out::Failed(failure) => return Err(permission_cause(failure.cause)),
            }
        }
        if control.is_permitted(peer.ip(), Instant::now()) {
            return Ok(());
        }
        let wake = control.next_deadline().min(deadline);
        outs = match tokio::time::timeout_at(wake.into(), turn.socket.recv_from(&mut buf)).await {
            Ok(Ok((len, from))) => control.handle_packet(from, &buf[..len], Instant::now()),
            Ok(Err(e)) => return Err(format!("UDP recv error: {e}")),
            Err(_) if Instant::now() >= deadline => return Err(permission_cause(Cause::NoAnswer)),
            Err(_) => control.tick(Instant::now()),
        };
    }
}

/// Factual cause of a permission that was not granted.
fn permission_cause(cause: Cause) -> String {
    match cause {
        // The reason is the relay's text and goes to a terminal: escaped. It may be empty.
        Cause::ErrorResponse { code, reason } => {
            let reason = crate::transfer::engine::escape_name(&reason);
            format!("permission refused: {code} {reason}").trim_end().to_string()
        }
        Cause::StaleNonceLimit => "permission refused: 438 again after each new nonce".to_string(),
        Cause::NoAnswer => "no answer to the permission request".to_string(),
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Run the probes of `target`. Only `check turn` has a relay port result.
async fn run_probes(target: Target, server: Option<&str>, user_url: Option<String>) -> (Vec<CheckResult>, Option<RelayPorts>) {
    match target {
        Target::Server => (run_server_probes(server, user_url).await, None),
        Target::Turn => {
            let (results, relay) = run_turn_probes(server).await;
            (results, Some(relay))
        }
    }
}

/// What the command prints in the given mode, and its exit code.
fn report(
    target: Target,
    results: &[CheckResult],
    relay: Option<&RelayPorts>,
    pipe: bool,
    verbose: bool,
) -> (String, i32) {
    let verdict = compute_verdict(results);
    let text = if pipe {
        format_pipe(results, relay, &verdict)
    } else if verbose {
        format_verbose(target, results, relay, &verdict)
    } else {
        format_normal(target, &verdict, relay)
    };
    (text, exit_for(target, &verdict))
}

/// Run `nullseal check <target>` and print the result in the active output mode.
/// Returns the process exit code (0 only when critical checks pass).
pub async fn run(target: Target, server: Option<String>) -> i32 {
    let (results, relay) = run_probes(target, server.as_deref(), resolve_user_url()).await;
    let pipe = super::log::is_pipe();
    let (text, code) = report(target, &results, relay.as_ref(), pipe, super::log::is_verbose());
    if pipe {
        // Compact machine-readable form on stdout; exit code authoritative.
        println!("{text}");
    } else {
        eprintln!("{text}");
    }
    code
}

// ── Tests (pure; no network) ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(layer: Layer, name: &'static str) -> CheckResult {
        CheckResult::ok(layer, name, "fine", Some(10))
    }
    fn fail(layer: Layer, name: &'static str, detail: &str) -> CheckResult {
        CheckResult::fail(layer, name, detail.to_string(), Some(5000))
    }

    fn all_ok() -> Vec<CheckResult> {
        vec![
            ok(Layer::Config, "Resolved config"),
            ok(Layer::Dns, "DNS — core host"),
            ok(Layer::TcpTls, "TCP/TLS — core host"),
            ok(Layer::CoreApi, "Core API"),
            ok(Layer::Session, "Create session"),
            ok(Layer::Signaling, "Signaling"),
            ok(Layer::Stun, "STUN Binding"),
            ok(Layer::Turn, "TURN Allocate"),
        ]
    }

    // ── blocker / layer ordering (via compute_verdict) ───────────────────

    #[test]
    fn no_blocker_when_all_ok() {
        assert_eq!(compute_verdict(&all_ok()), Verdict::Ok);
    }

    #[test]
    fn picks_most_fundamental_failing_layer() {
        // DNS (critical) and TURN both fail → DNS (more fundamental) is the blocker.
        let mut r = all_ok();
        r[1] = fail(Layer::Dns, "DNS — core host", "cannot resolve core.nullseal.com");
        r[7] = fail(Layer::Turn, "TURN Allocate", "no allocate response");
        match compute_verdict(&r) {
            Verdict::Blocked { blocker_line } => assert!(blocker_line.starts_with("DNS")),
            other => panic!("expected Blocked(DNS), got {other:?}"),
        }
    }

    #[test]
    fn config_unset_is_the_blocker() {
        let r = vec![fail(Layer::Config, "Resolved config", "CLI_APPS_CORE_URL environment variable is not set")];
        match compute_verdict(&r) {
            Verdict::Blocked { blocker_line } => assert!(blocker_line.starts_with("Config")),
            other => panic!("expected Blocked(Config), got {other:?}"),
        }
    }

    #[test]
    fn tcp_failure_beats_session_failure() {
        let mut r = all_ok();
        r[2] = fail(Layer::TcpTls, "TCP/TLS — core host", "connection refused to core.nullseal.com:443");
        r[4] = fail(Layer::Session, "Create session", "HTTP 500");
        match compute_verdict(&r) {
            Verdict::Blocked { blocker_line } => assert!(blocker_line.starts_with("TCP/TLS")),
            other => panic!("expected Blocked(TCP/TLS), got {other:?}"),
        }
    }

    // ── verdict / exit-code decision ─────────────────────────────────────

    #[test]
    fn verdict_ok_exits_zero() {
        let v = compute_verdict(&all_ok());
        assert_eq!(v, Verdict::Ok);
        assert_eq!(v.exit_code(), 0);
    }

    // ── B1: web (nullseal.com) is informational, never a blocker ─────────────

    #[test]
    fn web_down_but_core_ok_is_verdict_ok() {
        // Web app unreachable, but the whole core chain + STUN/TURN pass → sessions
        // can be created, so the verdict is OK (web is informational, not a blocker).
        let mut r = all_ok();
        r.push(fail(Layer::Web, "Web reachable (nullseal.com)", "cannot reach nullseal.com:443"));
        let v = compute_verdict(&r);
        assert_eq!(v, Verdict::Ok);
        assert_eq!(exit_for(Target::Server, &v), 0);
    }

    #[test]
    fn critical_failure_after_web_still_blocks() {
        // Web fails AND a critical layer after it (CoreApi) fails → BLOCKED on the
        // critical layer, not silently OK because web came first in the order.
        let mut r = all_ok();
        r.push(fail(Layer::Web, "Web reachable (nullseal.com)", "cannot reach nullseal.com:443"));
        r[3] = fail(Layer::CoreApi, "Core API", "HTTP 503");
        match compute_verdict(&r) {
            Verdict::Blocked { blocker_line } => assert!(blocker_line.starts_with("Core API")),
            other => panic!("expected Blocked(Core API), got {other:?}"),
        }
    }

    // ── B2: `check turn` exit code on a blocked relay ────────────────────────

    #[test]
    fn check_turn_exits_nonzero_when_turn_blocked() {
        let v = Verdict::OkButP2pMayFail { blocker_line: "TURN — no allocate response".into() };
        assert_eq!(exit_for(Target::Turn, &v), 1, "check turn: blocked relay must fail");
        assert_eq!(exit_for(Target::Server, &v), 0, "check server: TURN blocked is only a P2P warning");
    }

    #[test]
    fn server_chain_failure_is_blocked_nonzero() {
        let mut r = all_ok();
        r[3] = fail(Layer::CoreApi, "Core API", "HTTP 403");
        let v = compute_verdict(&r);
        assert!(matches!(v, Verdict::Blocked { .. }));
        assert_ne!(v.exit_code(), 0);
    }

    #[test]
    fn turn_only_failure_is_ok_but_p2p_may_fail_exit_zero() {
        // Server chain healthy, only TURN fails → OK-but-P2P-may-fail, exit 0.
        let mut r = all_ok();
        r[7] = fail(Layer::Turn, "TURN Allocate", "no allocate response (UDP relay blocked)");
        let v = compute_verdict(&r);
        assert!(matches!(v, Verdict::OkButP2pMayFail { .. }));
        assert_eq!(v.exit_code(), 0);
    }

    #[test]
    fn stun_failure_alone_is_p2p_warning_not_blocked() {
        let mut r = all_ok();
        r[6] = fail(Layer::Stun, "STUN Binding", "no STUN response — UDP may be filtered");
        let v = compute_verdict(&r);
        assert!(matches!(v, Verdict::OkButP2pMayFail { .. }));
        assert_eq!(v.exit_code(), 0);
    }

    // ── blocker line is factual ──────────────────────────────────────────

    #[test]
    fn blocker_line_has_layer_and_cause() {
        let r = fail(Layer::TcpTls, "TCP/TLS — core host", "connection refused to core.nullseal.com:443");
        assert_eq!(blocker_line(&r), "TCP/TLS — connection refused to core.nullseal.com:443");
    }

    // ── formatting: normal ───────────────────────────────────────────────

    #[test]
    fn normal_ok_server() {
        assert_eq!(format_normal(Target::Server, &Verdict::Ok, None), "Server connectivity: OK");
    }

    #[test]
    fn normal_blocked_server_shows_single_blocker_no_checklist() {
        let v = Verdict::Blocked { blocker_line: "DNS — cannot resolve core.nullseal.com".to_string() };
        let out = format_normal(Target::Server, &v, None);
        assert!(out.contains("Server connectivity: BLOCKED"));
        assert!(out.contains("Blocker: DNS — cannot resolve core.nullseal.com"));
        // No per-probe checklist in normal mode.
        assert!(!out.contains('✓'));
        assert!(!out.contains('✗'));
    }

    #[test]
    fn normal_p2p_warning_surfaces_turn_blocker() {
        let v = Verdict::OkButP2pMayFail {
            blocker_line: "TURN — no allocate response (UDP relay blocked)".to_string(),
        };
        let out = format_normal(Target::Server, &v, None);
        assert!(out.contains("Server connectivity: OK, but P2P may fail"));
        assert!(out.contains("Blocker: TURN — no allocate response (UDP relay blocked)"));
    }

    #[test]
    fn normal_check_turn_reachable_and_blocked() {
        assert_eq!(format_normal(Target::Turn, &Verdict::Ok, None), "TURN/STUN: reachable");
        let v = Verdict::OkButP2pMayFail {
            blocker_line: "TURN — no allocate response (UDP relay blocked)".to_string(),
        };
        assert_eq!(format_normal(Target::Turn, &v, None), "TURN/STUN: blocked — no allocate response (UDP relay blocked)");
    }

    // ── formatting: verbose shows the full checklist ─────────────────────

    #[test]
    fn verbose_shows_every_probe_with_marks_then_verdict() {
        let mut r = all_ok();
        r[7] = fail(Layer::Turn, "TURN Allocate", "no allocate response (UDP relay blocked)");
        let v = compute_verdict(&r);
        let out = format_verbose(Target::Server, &r, None, &v);
        assert!(out.contains('✓'));
        assert!(out.contains('✗'));
        assert!(out.contains("[STUN]"));
        assert!(out.contains("[TURN]"));
        assert!(out.contains("Server connectivity: OK, but P2P may fail"));
    }

    // ── formatting: pipe ─────────────────────────────────────────────────

    #[test]
    fn pipe_emits_probe_lines_and_blocker() {
        let mut r = all_ok();
        r[3] = fail(Layer::CoreApi, "Core API", "HTTP 403");
        let v = compute_verdict(&r);
        let out = format_pipe(&r, None, &v);
        assert!(out.contains("core_api=fail"));
        assert!(out.contains("dns_core=ok"));
        assert!(out.contains("blocker=Core API — HTTP 403"));
    }

    #[test]
    fn pipe_blocker_none_when_all_ok() {
        let out = format_pipe(&all_ok(), None, &Verdict::Ok);
        assert!(out.contains("blocker=none"));
    }

    // ── host_port parsing ────────────────────────────────────────────────

    #[test]
    fn host_port_defaults_https_443() {
        assert_eq!(host_port("https://core.nullseal.com").unwrap(), ("core.nullseal.com".to_string(), 443));
    }

    #[test]
    fn host_port_explicit_port() {
        assert_eq!(host_port("http://127.0.0.1:9").unwrap(), ("127.0.0.1".to_string(), 9));
    }

    #[test]
    fn host_port_http_defaults_80() {
        assert_eq!(host_port("http://example.com").unwrap(), ("example.com".to_string(), 80));
    }

    // ── stun / turn URI helpers ──────────────────────────────────────────

    #[test]
    fn parse_stun_uri_adds_default_port() {
        assert_eq!(parse_stun_uri("stun:stun.l.google.com").as_deref(), Some("stun.l.google.com:3478"));
    }

    #[test]
    fn parse_stun_uri_keeps_explicit_port() {
        assert_eq!(parse_stun_uri("stun:127.0.0.1:3478").as_deref(), Some("127.0.0.1:3478"));
    }

    #[test]
    fn uris_of_handles_string_and_array() {
        let s = IceServer {
            urls: serde_json::json!("stun:127.0.0.1:3478"),
            username: None,
            credential: None,
        };
        assert_eq!(uris_of(&s), vec!["stun:127.0.0.1:3478".to_string()]);
        let a = IceServer {
            urls: serde_json::json!(["stun:127.0.0.1:3478", "turn:127.0.0.1:3478"]),
            username: Some("u".into()),
            credential: Some("p".into()),
        };
        assert_eq!(uris_of(&a).len(), 2);
        assert!(has_turn_entry(&[a]));
    }

    #[test]
    fn first_turn_requires_credentials() {
        // turn: present but no creds → not selected.
        let no_creds = IceServer { urls: serde_json::json!("turn:127.0.0.1:3478"), username: None, credential: None };
        assert!(first_turn(&[no_creds]).is_none());
        let with_creds = IceServer {
            urls: serde_json::json!("turn:127.0.0.1:3478"),
            username: Some("nullseal".into()),
            credential: Some("secret".into()),
        };
        let (uri, u, c) = first_turn(&[with_creds]).unwrap();
        assert_eq!(uri, "turn:127.0.0.1:3478");
        assert_eq!(u, "nullseal");
        assert_eq!(c, "secret");
    }

    // ── the probe session (task 147) ─────────────────────────────────────

    #[tokio::test]
    async fn the_probe_session_is_one_request_with_a_random_proof_and_the_p2p_mode() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let mut proofs = Vec::new();
        for _ in 0..2 {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/p2p/sessions"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "sessionId": "k7m9xq", "shareUrl": "https://x/p2p/k7m9xq",
                    "expiresAt": "2099-01-01T00:00:00Z", "status": "waiting"
                })))
                .expect(1)
                .mount(&server)
                .await;
            let result = probe_session(&ApiClient::new(server.uri())).await;
            assert!(result.ok, "{result:?}");
            let sent: serde_json::Value = serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
            assert_eq!(sent["mode"], "p2p");
            let proof = sent["passwordProof"].as_str().unwrap().to_owned();
            // Task 156: the salted proof of the throwaway password, with its
            // parameters; the unsalted form of that password cannot be rebuilt
            // here, so the proof is checked against its own stated salt below.
            assert_eq!(sent.as_object().unwrap().len(), 3, "the proof, its parameters and the mode");
            assert_eq!(sent["proofMetadata"]["kdf"], "PBKDF2");
            assert_eq!(sent["proofMetadata"]["iterations"], 250_000);
            assert_eq!(sent["proofMetadata"]["salt"].as_str().unwrap().len(), 24);
            assert_eq!(proof.len(), 64);
            assert!(proof.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_ne!(proof, "0".repeat(64), "not a fixed placeholder");
            proofs.push(proof);
        }
        assert_ne!(proofs[0], proofs[1], "a fresh password each time");
    }

    #[tokio::test]
    async fn a_refused_probe_session_fails_the_check_after_one_request() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST")).and(path("/p2p/sessions")).respond_with(ResponseTemplate::new(400)).expect(1).mount(&server).await;
        let result = probe_session(&ApiClient::new(server.uri())).await;
        assert!(!result.ok, "{result:?}");
    }
}

// ── The relay port test (task 314): a fake relay and a fake core on 127.0.0.1 ──

#[cfg(test)]
mod relay_ports_tests {
    use super::*;
    use nullseal_turn::attr::{encode_error_code, encode_xor_address, Attribute};
    use std::sync::{Arc, Mutex};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const USER: &str = "relay-user";
    const PASS: &str = "relay-pass";

    #[derive(Clone, Copy, PartialEq)]
    enum Permission {
        Grant,
        Refuse,
        Silent,
        StaleOnce,
        LoseFirst,
    }

    /// Which Binding requests the relay answers. "After the Allocate" is the relay port
    /// test's second socket; the checklist's STUN probe comes before.
    #[derive(Clone, Copy, PartialEq)]
    enum Binding {
        Answered,
        Never,
        FirstAfterAllocateLost,
        NeverAfterAllocate,
    }

    /// What the fake relay does with a datagram that reaches its relayed address.
    #[derive(Clone, Copy, PartialEq)]
    enum Forward {
        All,
        Nothing,
        AfterLost(usize),
        FromAnotherSource,
        OtherBytes,
        OtherPeer,
        Bare,
        SendIndication,
        /// A datagram that is nothing, then the right indication.
        StrayFirst,
    }

    #[derive(Clone, Copy)]
    struct Behaviour {
        binding: Binding,
        allocate: bool,
        /// The Allocate answer names an IPv6 relayed address, which an IPv4 socket cannot send to.
        ipv6_relayed: bool,
        /// The Allocate answer claims `127.0.0.1`; otherwise an address the client is not at.
        srflx_is_loopback: bool,
        permission: Permission,
        forward: Forward,
        /// What the Binding answer to the second socket names instead of its real address.
        second_mapped: Option<SocketAddr>,
    }

    const OPEN: Behaviour = Behaviour {
        binding: Binding::Answered,
        allocate: true,
        ipv6_relayed: false,
        srflx_is_loopback: false,
        permission: Permission::Grant,
        forward: Forward::All,
        second_mapped: None,
    };

    #[derive(Default)]
    struct Seen {
        /// Every request at the relay's main port: method code and source.
        requests: Vec<(u16, SocketAddr)>,
        /// The source of the authenticated Allocate.
        client: Option<SocketAddr>,
        /// Every datagram at the relayed address.
        probes: Vec<(SocketAddr, Vec<u8>)>,
        /// The peer IP of every CreatePermission.
        permissions: Vec<std::net::IpAddr>,
    }

    struct Fake {
        addr: SocketAddr,
        relayed: SocketAddr,
        seen: Arc<Mutex<Seen>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn reply(method: Method, class: Class, txn: [u8; 12], add: impl FnOnce(&mut MessageBuilder)) -> Vec<u8> {
        let mut b = MessageBuilder::new(method, class, txn);
        add(&mut b);
        b.build_raw()
    }

    fn data_indication(method: Method, peer: SocketAddr, data: &[u8]) -> Vec<u8> {
        reply(method, Class::Indication, new_txn_id(), |b| {
            b.add_xor_peer_address(&peer);
            b.add_raw_attr(0x0013, data);
        })
    }

    async fn fake_relay(behaviour: Behaviour) -> Fake {
        let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = main.local_addr().unwrap();
        let relayed = relay.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let log = seen.clone();
        let task = tokio::spawn(async move {
            let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut permitted = Vec::new();
            let mut stale_left = 1;
            let (mut lose_binding, mut lose_permission) = (1, 1);
            let (mut a, mut b) = ([0u8; 2048], [0u8; 2048]);
            loop {
                tokio::select! {
                    got = main.recv_from(&mut a) => {
                        let Ok((n, from)) = got else { continue };
                        let Some(msg) = nullseal_turn::message::decode(&a[..n]) else { continue };
                        log.lock().unwrap().requests.push((msg.method, from));
                        let txn = msg.txn_id;
                        let has_user = msg.attrs.iter().any(|x| matches!(x, Attribute::Username(u) if u == USER));
                        let answer = match Method::from_code(msg.method) {
                            Some(Method::Binding) => {
                                let after_allocate = log.lock().unwrap().client.is_some();
                                let silent = match behaviour.binding {
                                    Binding::Answered => false,
                                    Binding::Never => true,
                                    Binding::NeverAfterAllocate => after_allocate,
                                    Binding::FirstAfterAllocateLost => {
                                        let lost = after_allocate && lose_binding > 0;
                                        lose_binding -= usize::from(lost).min(lose_binding);
                                        lost
                                    }
                                };
                                if silent {
                                    None
                                } else {
                                    // First a wrong address from a socket that is not the relay.
                                    let wrong: SocketAddr = "192.0.2.66:6000".parse().unwrap();
                                    let forged = reply(Method::Binding, Class::Success, txn, |m| {
                                        m.add_raw_attr(0x0020, &encode_xor_address(&wrong, &txn));
                                    });
                                    let _ = other.send_to(&forged, from).await;
                                    let named = behaviour.second_mapped.filter(|_| after_allocate).unwrap_or(from);
                                    Some(reply(Method::Binding, Class::Success, txn, |m| {
                                        m.add_raw_attr(0x0020, &encode_xor_address(&named, &txn));
                                    }))
                                }
                            }
                            Some(Method::Allocate) if !behaviour.allocate => Some(reply(Method::Allocate, Class::Error, txn, |m| {
                                m.add_raw_attr(0x0009, &encode_error_code(403, "Forbidden"));
                            })),
                            Some(Method::Allocate) if !has_user => Some(reply(Method::Allocate, Class::Error, txn, |m| {
                                m.add_raw_attr(0x0009, &encode_error_code(401, "Unauthorized"));
                                m.add_realm("the-realm");
                                m.add_nonce("nonce-1");
                            })),
                            Some(Method::Allocate) => {
                                log.lock().unwrap().client = Some(from);
                                let srflx: SocketAddr = if behaviour.srflx_is_loopback {
                                    from
                                } else {
                                    "192.0.2.7:5000".parse().unwrap()
                                };
                                let named: SocketAddr = if behaviour.ipv6_relayed {
                                    "[::1]:9".parse().unwrap()
                                } else {
                                    relayed
                                };
                                Some(reply(Method::Allocate, Class::Success, txn, |m| {
                                    m.add_raw_attr(0x0016, &encode_xor_address(&named, &txn));
                                    m.add_raw_attr(0x0020, &encode_xor_address(&srflx, &txn));
                                    m.add_lifetime(600);
                                }))
                            }
                            Some(Method::CreatePermission) => {
                                let peer = msg.attrs.iter().find_map(|x| match x {
                                    Attribute::XorPeerAddress(p) => Some(p.ip()),
                                    _ => None,
                                });
                                log.lock().unwrap().permissions.extend(peer);
                                let stale = behaviour.permission == Permission::StaleOnce && stale_left > 0;
                                let lost = behaviour.permission == Permission::LoseFirst && lose_permission > 0;
                                match behaviour.permission {
                                    Permission::Silent => None,
                                    _ if lost => {
                                        lose_permission -= 1;
                                        None
                                    }
                                    Permission::Refuse => Some(reply(Method::CreatePermission, Class::Error, txn, |m| {
                                        m.add_raw_attr(0x0009, &encode_error_code(403, "Forbidden IP"));
                                    })),
                                    _ if stale => {
                                        stale_left -= 1;
                                        Some(reply(Method::CreatePermission, Class::Error, txn, |m| {
                                            m.add_raw_attr(0x0009, &encode_error_code(438, "Stale Nonce"));
                                            m.add_realm("the-realm");
                                            m.add_nonce("nonce-2");
                                        }))
                                    }
                                    _ => {
                                        permitted.extend(peer);
                                        Some(reply(Method::CreatePermission, Class::Success, txn, |_| {}))
                                    }
                                }
                            }
                            _ => None,
                        };
                        if let Some(bytes) = answer {
                            let _ = main.send_to(&bytes, from).await;
                        }
                    }
                    got = relay.recv_from(&mut b) => {
                        let Ok((n, from)) = got else { continue };
                        let data = b[..n].to_vec();
                        let (client, count) = {
                            let mut seen = log.lock().unwrap();
                            seen.probes.push((from, data.clone()));
                            (seen.client, seen.probes.len())
                        };
                        let Some(client) = client else { continue };
                        if !permitted.contains(&from.ip()) {
                            continue;
                        }
                        let ind = data_indication(Method::Data, from, &data);
                        match behaviour.forward {
                            Forward::All => { let _ = main.send_to(&ind, client).await; }
                            Forward::Nothing => {}
                            Forward::StrayFirst => {
                                let _ = main.send_to(b"stray", client).await;
                                let _ = main.send_to(&ind, client).await;
                            }
                            Forward::AfterLost(lost) if count > lost => { let _ = main.send_to(&ind, client).await; }
                            Forward::AfterLost(_) => {}
                            Forward::FromAnotherSource => { let _ = other.send_to(&ind, client).await; }
                            Forward::OtherBytes => {
                                let mut wrong = data.clone();
                                wrong[0] ^= 1;
                                let _ = main.send_to(&data_indication(Method::Data, from, &wrong), client).await;
                            }
                            Forward::OtherPeer => {
                                let peer: SocketAddr = "192.0.2.9:4000".parse().unwrap();
                                let _ = main.send_to(&data_indication(Method::Data, peer, &data), client).await;
                            }
                            Forward::Bare => { let _ = main.send_to(&data, client).await; }
                            Forward::SendIndication => {
                                let _ = main.send_to(&data_indication(Method::Send, from, &data), client).await;
                            }
                        }
                    }
                }
            }
        });
        Fake { addr, relayed, seen, task }
    }

    /// A fake core that hands out the fake relay.
    async fn fake_core(relay: &Fake) -> MockServer {
        let core = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/p2p/ice-servers"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "urls": format!("stun:{}", relay.addr) },
                { "urls": [format!("turn:{}", relay.addr)], "username": USER, "credential": PASS },
            ])))
            .mount(&core)
            .await;
        core
    }

    /// `check turn` against the fake: the results and the relay port result.
    async fn check_turn(behaviour: Behaviour) -> (Fake, Vec<CheckResult>, RelayPorts) {
        let relay = fake_relay(behaviour).await;
        let core = fake_core(&relay).await;
        let (results, ports) = run_probes(Target::Turn, Some(&core.uri()), None).await;
        (relay, results, ports.expect("check turn has a relay port result"))
    }

    fn assert_reachable(ports: &RelayPorts, relay: &Fake) {
        match ports {
            RelayPorts::Reachable { relayed, .. } => assert_eq!(*relayed, relay.relayed),
            other => panic!("expected reachable, got {other:?}"),
        }
    }

    fn assert_not_reachable(ports: &RelayPorts, relay: &Fake) {
        match ports {
            RelayPorts::NotReachable { relayed, probes, .. } => {
                assert_eq!((*relayed, *probes), (relay.relayed, 5));
            }
            other => panic!("expected not reachable, got {other:?}"),
        }
    }

    fn reason_of(ports: &RelayPorts) -> &str {
        match ports {
            RelayPorts::NotTested { reason, .. } => reason,
            other => panic!("expected not tested, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_open_range_is_reachable_and_the_probe_comes_from_a_second_socket() {
        let (relay, _, ports) = check_turn(OPEN).await;
        assert_reachable(&ports, &relay);
        let seen = relay.seen.lock().unwrap();
        let client = seen.client.unwrap();
        assert!(!seen.probes.is_empty());
        for (from, bytes) in &seen.probes {
            assert_ne!(*from, client, "not the allocation's own socket");
            assert_eq!(bytes.len(), 32);
        }
    }

    #[tokio::test]
    async fn a_closed_range_is_not_reachable_after_five_probes_within_the_time_limit() {
        let started = Instant::now();
        let (relay, _, ports) = check_turn(Behaviour { forward: Forward::Nothing, ..OPEN }).await;
        assert!(started.elapsed() < PROBE_TIMEOUT, "{:?}", started.elapsed());
        assert_not_reachable(&ports, &relay);
        // Four gaps of 300 ms, then the second after the last probe.
        assert!(matches!(ports, RelayPorts::NotReachable { ms, .. } if ms >= 2200), "{ports:?}");
        let seen = relay.seen.lock().unwrap();
        assert_eq!(seen.probes.len(), 5);
        assert!(seen.probes.iter().all(|p| p.1 == seen.probes[0].1), "one value per run");
    }

    #[tokio::test]
    async fn three_lost_probes_are_still_reachable() {
        let (relay, _, ports) = check_turn(Behaviour { forward: Forward::AfterLost(3), ..OPEN }).await;
        assert_reachable(&ports, &relay);
    }

    async fn does_not_count(forward: Forward) {
        let (relay, _, ports) = check_turn(Behaviour { forward, ..OPEN }).await;
        assert_not_reachable(&ports, &relay);
    }

    #[tokio::test]
    async fn the_right_bytes_from_another_source_do_not_count() {
        does_not_count(Forward::FromAnotherSource).await;
    }

    #[tokio::test]
    async fn other_bytes_in_a_data_indication_do_not_count() {
        does_not_count(Forward::OtherBytes).await;
    }

    #[tokio::test]
    async fn the_right_bytes_with_another_peer_ip_do_not_count() {
        does_not_count(Forward::OtherPeer).await;
    }

    #[tokio::test]
    async fn the_right_bytes_bare_do_not_count() {
        does_not_count(Forward::Bare).await;
    }

    #[tokio::test]
    async fn the_right_bytes_in_a_send_indication_do_not_count() {
        does_not_count(Forward::SendIndication).await;
    }

    #[tokio::test]
    async fn a_refused_permission_is_not_tested_with_the_code_and_no_probe_is_sent() {
        let (relay, _, ports) = check_turn(Behaviour { permission: Permission::Refuse, ..OPEN }).await;
        assert_eq!(reason_of(&ports), "permission refused: 403 Forbidden IP");
        assert!(relay.seen.lock().unwrap().probes.is_empty());
    }

    #[tokio::test]
    async fn an_unanswered_permission_is_not_tested() {
        let started = Instant::now();
        let (relay, _, ports) = check_turn(Behaviour { permission: Permission::Silent, ..OPEN }).await;
        assert!(started.elapsed() < PROBE_TIMEOUT, "{:?}", started.elapsed());
        assert_eq!(reason_of(&ports), "no answer to the permission request");
        assert!(relay.seen.lock().unwrap().probes.is_empty());
    }

    #[tokio::test]
    async fn a_stale_nonce_on_the_permission_is_recovered() {
        let (relay, _, ports) = check_turn(Behaviour { permission: Permission::StaleOnce, ..OPEN }).await;
        assert_reachable(&ports, &relay);
    }

    #[tokio::test]
    async fn without_a_binding_answer_the_allocations_address_is_permitted() {
        // The STUN probe of the checklist uses the same relay, so it fails here; TURN does not.
        let (relay, _, ports) = check_turn(Behaviour { binding: Binding::Never, srflx_is_loopback: true, ..OPEN }).await;
        assert_reachable(&ports, &relay);
    }

    #[tokio::test]
    async fn the_permission_names_the_address_the_relay_sees() {
        // Neither the relay's own IP nor the Allocate's mapped address (192.0.2.7).
        let seen_as: SocketAddr = "192.0.2.8:7000".parse().unwrap();
        let (relay, _, _) = check_turn(Behaviour { second_mapped: Some(seen_as), ..OPEN }).await;
        let asked = relay.seen.lock().unwrap().permissions.clone();
        assert!(!asked.is_empty() && asked.iter().all(|ip| *ip == seen_as.ip()), "{asked:?}");
    }

    #[tokio::test]
    async fn each_run_sends_other_bytes_that_name_nothing() {
        let mut probes = Vec::new();
        for _ in 0..2 {
            let (relay, _, ports) = check_turn(OPEN).await;
            assert_reachable(&ports, &relay);
            let probe = relay.seen.lock().unwrap().probes[0].1.clone();
            assert_eq!(probe.len(), 32);
            for text in [USER.to_string(), relay.addr.to_string(), relay.addr.ip().to_string(), "nullseal".into()] {
                assert!(!probe.windows(text.len()).any(|w| w == text.as_bytes()), "{text}");
            }
            probes.push(probe);
        }
        assert_ne!(probes[0], probes[1]);
        assert_ne!(probes[0][..8], probes[1][..8], "no fixed start");
    }

    #[tokio::test]
    async fn a_refused_allocation_has_no_relay_port_line() {
        let (relay, results, ports) = check_turn(Behaviour { allocate: false, ..OPEN }).await;
        assert_eq!(ports, RelayPorts::NoAllocation);
        assert!(relay.seen.lock().unwrap().probes.is_empty());
        let (normal, code) = report(Target::Turn, &results, Some(&ports), false, false);
        assert!(!normal.contains("Relay ports"), "{normal}");
        assert_eq!(code, 1);
        let (verbose, _) = report(Target::Turn, &results, Some(&ports), false, true);
        assert!(!verbose.contains("Relay ports"), "{verbose}");
        let (pipe, _) = report(Target::Turn, &results, Some(&ports), true, false);
        assert!(pipe.contains("\nrelay_ports=skipped\nblocker=TURN — "), "{pipe}");
    }

    #[tokio::test]
    async fn without_a_core_url_answer_the_relay_ports_are_skipped() {
        let core = MockServer::start().await;
        let (results, ports) = run_probes(Target::Turn, Some(&core.uri()), None).await;
        assert_eq!(ports, Some(RelayPorts::NoAllocation));
        let (pipe, _) = report(Target::Turn, &results, ports.as_ref(), true, false);
        assert!(pipe.contains("\nrelay_ports=skipped\nblocker=Core API — "), "{pipe}");
    }

    fn turn_ok() -> Vec<CheckResult> {
        vec![CheckResult::ok(Layer::Turn, "TURN Allocate (UDP)", "relayed", Some(3))]
    }

    /// normal, verbose line, pipe value.
    fn table() -> [(RelayPorts, &'static str, &'static str, &'static str); 3] {
        let relayed: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        [
            (
                RelayPorts::Reachable { relayed, ms: 12 },
                "Relay ports: reachable",
                "  ✓ [TURN] Relay ports — reachable at 127.0.0.1:50000 (12 ms)",
                "ok",
            ),
            (
                RelayPorts::NotReachable { relayed, probes: 5, ms: 2300 },
                "Relay ports: not reachable — none of 5 probes sent to 127.0.0.1:50000 arrived",
                "  ✗ [TURN] Relay ports — none of 5 probes sent to 127.0.0.1:50000 arrived (2300 ms)",
                "fail",
            ),
            (
                RelayPorts::NotTested { relayed, reason: "permission refused: 403 Forbidden IP".into(), ms: 4 },
                "Relay ports: not tested — permission refused: 403 Forbidden IP",
                "  · [TURN] Relay ports — not tested at 127.0.0.1:50000: permission refused: 403 Forbidden IP (4 ms)",
                "skipped",
            ),
        ]
    }

    #[test]
    fn each_result_has_its_lines_and_the_same_blocker_and_exit_code() {
        for (ports, normal, verbose, pipe) in table() {
            assert_eq!(
                report(Target::Turn, &turn_ok(), Some(&ports), false, false),
                (format!("TURN/STUN: reachable\n{normal}"), 0)
            );
            assert_eq!(
                report(Target::Turn, &turn_ok(), Some(&ports), false, true),
                (
                    format!("Connectivity diagnostic\n  ✓ [TURN] TURN Allocate (UDP) — relayed (3 ms)\n{verbose}\n\nTURN/STUN: reachable"),
                    0
                )
            );
            assert_eq!(
                report(Target::Turn, &turn_ok(), Some(&ports), true, false),
                (format!("turn=ok\nrelay_ports={pipe}\nblocker=none"), 0)
            );
        }
    }

    #[test]
    fn a_stun_failure_keeps_its_blocker_and_exit_code_whatever_the_ports_say() {
        let mut results = turn_ok();
        results.insert(0, CheckResult::fail(Layer::Stun, "STUN Binding (UDP)", "no answer", Some(5)));
        for (ports, normal, _, pipe) in table() {
            assert_eq!(
                report(Target::Turn, &results, Some(&ports), false, false),
                (format!("TURN/STUN: blocked — no answer\n{normal}"), 1)
            );
            assert_eq!(
                report(Target::Turn, &results, Some(&ports), true, false),
                (format!("stun=fail\nturn=ok\nrelay_ports={pipe}\nblocker=STUN — no answer"), 1)
            );
        }
    }

    #[tokio::test]
    async fn the_exit_code_of_the_command_is_the_same_for_all_three_results() {
        for behaviour in [
            OPEN,
            Behaviour { forward: Forward::Nothing, ..OPEN },
            Behaviour { permission: Permission::Refuse, ..OPEN },
        ] {
            let relay = fake_relay(behaviour).await;
            let core = fake_core(&relay).await;
            assert_eq!(run(Target::Turn, Some(core.uri())).await, 0);
            assert!(relay.seen.lock().unwrap().requests.iter().any(|r| r.0 == Method::CreatePermission.code()));
        }
    }

    #[tokio::test]
    async fn check_server_opens_no_second_socket_and_sends_no_probe() {
        let relay = fake_relay(OPEN).await;
        let core = fake_core(&relay).await;
        let (results, ports) = run_probes(Target::Server, Some(&core.uri()), None).await;
        assert_eq!(ports, None);
        assert!(results.iter().any(|r| r.layer == Layer::Turn && r.ok), "{results:?}");
        let seen = relay.seen.lock().unwrap();
        let methods: Vec<u16> = seen.requests.iter().map(|r| r.0).collect();
        let allocate = Method::Allocate.code();
        assert_eq!(methods, [Method::Binding.code(), allocate, allocate], "the STUN and TURN probes only");
        assert!(seen.probes.is_empty());
    }

    /// The expected texts are what the code before this task prints for these results.
    #[test]
    fn check_server_output_is_unchanged() {
        let results = vec![
            CheckResult::ok(Layer::Config, "Resolved config", "c", None),
            CheckResult::fail(Layer::Turn, "TURN Allocate (UDP)", "no allocate response", Some(5000)),
        ];
        let verdict_line = "Server connectivity: OK, but P2P may fail\nBlocker: TURN — no allocate response";
        assert_eq!(report(Target::Server, &results, None, false, false), (verdict_line.to_string(), 0));
        assert_eq!(
            report(Target::Server, &results, None, false, true).0,
            format!(
                "Connectivity diagnostic\n  ✓ [Config] Resolved config — c\n  \
                 ✗ [TURN] TURN Allocate (UDP) — no allocate response (5000 ms)\n\n{verdict_line}"
            )
        );
        assert_eq!(
            report(Target::Server, &results, None, true, false).0,
            "config=ok\nturn=fail\nblocker=TURN — no allocate response"
        );
    }

    // ── Fix pass 1 ──────────────────────────────────────────────────────────

    /// The allocation's address is not the second socket's here (`srflx_is_loopback: false`).
    async fn check_turn_in_time(behaviour: Behaviour) -> (Fake, RelayPorts) {
        let started = Instant::now();
        let (relay, _, ports) = check_turn(behaviour).await;
        assert!(started.elapsed() < PROBE_TIMEOUT, "{:?}", started.elapsed());
        (relay, ports)
    }

    const UNLEARNED: &str = "no Binding answer for the second socket, and no probe arrived";

    #[tokio::test]
    async fn a_lost_binding_request_is_sent_again() {
        let (relay, ports) = check_turn_in_time(Behaviour { binding: Binding::FirstAfterAllocateLost, ..OPEN }).await;
        assert_reachable(&ports, &relay);
    }

    #[tokio::test]
    async fn an_unlearned_address_with_the_range_open_is_not_tested() {
        let (_relay, ports) = check_turn_in_time(Behaviour { binding: Binding::NeverAfterAllocate, ..OPEN }).await;
        assert_eq!(reason_of(&ports), UNLEARNED);
    }

    #[tokio::test]
    async fn an_unlearned_address_with_the_range_closed_is_not_tested() {
        let behaviour = Behaviour { binding: Binding::NeverAfterAllocate, forward: Forward::Nothing, ..OPEN };
        let (_relay, ports) = check_turn_in_time(behaviour).await;
        assert_eq!(reason_of(&ports), UNLEARNED);
    }

    #[tokio::test]
    async fn a_stray_datagram_does_not_end_the_wait() {
        let (relay, _, ports) = check_turn(Behaviour { forward: Forward::StrayFirst, ..OPEN }).await;
        assert_reachable(&ports, &relay);
        assert_eq!(relay.seen.lock().unwrap().probes.len(), 1);
    }

    #[tokio::test]
    async fn a_lost_permission_request_is_sent_again() {
        let (relay, _, ports) = check_turn(Behaviour { permission: Permission::LoseFirst, ..OPEN }).await;
        assert_reachable(&ports, &relay);
    }

    #[tokio::test]
    async fn a_probe_that_cannot_be_sent_is_not_tested() {
        let (_relay, _, ports) = check_turn(Behaviour { ipv6_relayed: true, ..OPEN }).await;
        assert!(reason_of(&ports).starts_with("second UDP socket: send failed: "), "{ports:?}");
    }

    #[test]
    fn the_relays_reason_is_printed_escaped_and_an_empty_one_leaves_no_space() {
        let cause = |reason: &str| permission_cause(Cause::ErrorResponse { code: 403, reason: reason.into() });
        assert_eq!(cause(""), "permission refused: 403");
        assert_eq!(
            cause("a\nb\u{1b}[2J\u{202e}c"),
            "permission refused: 403 a\\u{a}b\\u{1b}[2J\\u{202e}c"
        );
    }
}
