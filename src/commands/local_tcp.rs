//! Single-payload `--local` transfer over one plain TCP connection (task 128).
//!
//! `share --local` / `get --local` of one text, `--file`, `--pwd` or `--zip`
//! payload does not negotiate WebRTC (ICE over UDP) through the sender's local
//! relay: a UDP-blocking endpoint agent stops that cold, and on a LAN it buys
//! nothing. The data travels over one TCP connection, the way `--sync
//! --local` already does (`sync_tcp`), and the relay only pairs the two peers.
//!
//! ## What crosses which socket
//!
//! * **Relay (signalling):** `join` (the recipient's carries a transport marker,
//!   [`join_marker`]), `both-ready`, the sender's data-port announcement
//!   ([`announce`]) and the completion handshake. Network coordinates and a
//!   version — nothing derived from the content.
//! * **Data connection:** the key-agreement handshake (`sync_tcp::handshake`:
//!   magic, version, salt, base IV, KDF name and iteration count — the encryption
//!   invariant's exception 1) in the clear, then **only sealed frames**
//!   (`[len u32 BE][sealed]`). Everything about the content — the file details,
//!   the size, every chunk, the recipient's resume request and its completion —
//!   is inside a sealed frame. There is no unsealed byte after the handshake.
//!
//! ## The messages (the plaintext inside a sealed frame)
//!
//! ```text
//! recipient -> sender   Need  { from_chunk }     first frame: where to (re)start
//! sender -> recipient   Meta  { contentType, fileMetadata, totalSize, startChunk }
//! sender -> recipient   Chunk { index, bytes }   one per chunk, in order
//! recipient -> sender   Done                     everything received and checked
//! sender -> recipient   Reject                   sent when the first frame did not unseal
//! recipient -> sender   Refused { reason }         the received name is refused (task 160); the
//!                                                  reason padded to a fixed 256 bytes
//! ```
//!
//! ## Nonces never repeat, also across a reconnect
//!
//! Every connection builds a **fresh** [`Sealer`] on each side: a new random
//! 16-byte salt and base IV, hence a new AES-256-GCM key, with the frame counter
//! starting at 0. A resumed transfer is a new connection, so it is a new key and
//! a new nonce sequence. Within one connection the counter only goes up. A
//! `(key, nonce)` pair therefore never encrypts two different plaintexts.
//!
//! ## No separate content checksum
//!
//! AES-GCM authenticates every chunk, the chunk carries its own index (checked
//! against the expected one, so a replayed or reordered frame is refused), and
//! the recipient checks the exact chunk count and byte total from the sealed
//! `Meta`. A second hash would add nothing, so it is not sent.
//!
//! ## Resume
//!
//! The recipient owns the checkpoint: after a drop it reconnects (the retry
//! budget is the shared `ConnectionMachine`) and its first frame names the next
//! chunk it needs, `buffered bytes / chunk size`. The sender, which keeps its
//! listener open for the whole transfer, accepts the new connection and starts
//! from that chunk. The relay keeps no checkpoint.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::crypto::STREAM_CHUNK_SIZE;
use crate::p2p::connection::{ConnEvent, ConnPhase, ConnectionMachine};

use super::sync_flow::{self, Sealer, Unsealer};
use super::sync_tcp::{self, Handshaken, LOCAL_PROTO as PROTO};

// ── Constants ─────────────────────────────────────────────────────────────────

/// `p2p:metadata.type` value announcing the single-payload data port over the
/// relay. Distinct from sync's `syncTcp`.
pub const ANNOUNCE_KIND: &str = "localTcp";

/// First message on the data socket. Its own value (sync uses
/// `nullseal-sync-tcp`), so a sync peer and a single-payload peer refuse each
/// other instead of misreading each other's frames.
pub(crate) const DATA_MAGIC: &str = "nullseal-local-tcp";

/// Version of this data transport, also the version in the join marker. 2: each side's first sealed
/// message echoes the peer's hello (task 187).
pub const DATA_VERSION: u64 = 2;

/// Shown (and exit 1) by a sender whose recipient's join carries no marker, or a lower version.
pub const OLD_RECIPIENT: &str =
    "The recipient runs an older nullseal that does not support this local transfer. Update it and try again.";

/// Shown (and exit 1) by a recipient that was offered WebRTC.
pub const OLD_SENDER: &str =
    "The sender runs an older nullseal that does not support this local transfer. Update it and try again.";

/// Shown (and exit 1) by a sender whose recipient speaks a newer data
/// transport than this build.
pub const NEWER_RECIPIENT: &str =
    "The recipient runs a newer nullseal than this one. Update this one and try again.";

/// How long either side waits for the other's next message on the data
/// connection before it treats the connection as dropped. The same size as sync's
/// data waits (`SYNC_DATA_TIMEOUT_SECS`): a peer that sent a valid hello and then
/// nothing, or whose machine went to sleep mid-transfer, must not hang the other
/// side forever. Expiry takes the ordinary dropped-connection path (reconnect,
/// retry budget), so a peer that comes back resumes.
pub const IDLE_LIMIT_SECS: u64 = crate::retry::SYNC_DATA_TIMEOUT_SECS;

/// Ends a sender's wait when the relay reports the recipient gone mid-transfer.
pub const RECIPIENT_LEFT: &str = "The recipient left before the transfer finished.";

/// Ends a recipient's wait when the relay reports the sender gone mid-transfer.
pub const SENDER_LEFT: &str = "The sender left before the transfer finished.";

/// Progress is drawn every this many chunks (and on the last one).
const PROGRESS_EVERY_CHUNKS: u64 = 64;

// ── Signalling (pure) ─────────────────────────────────────────────────────────

/// The marker a recipient puts in its `join`: the data transport it speaks
/// and that transport's version.
pub fn join_marker() -> Value {
    json!({ "transport": "tcp", "version": DATA_VERSION })
}

/// The recipient's whole `p2p:join` payload.
pub fn recipient_join() -> Value {
    json!({ "sessionId": "local", "role": "recipient", "localData": join_marker() })
}

/// Join the sender's relay as the recipient, with the marker.
///
/// The control crate's own `join` carries no extra field, so this emits the
/// join itself. It is the one place besides the crate that names the join event
/// (`answers::tests::every_call_of_the_control_join_is_on_the_list` lists this
/// file): a `--local` join carries no password proof, only the marker.
pub fn join_as_recipient<T: nullseal_p2p_control::transport::ControlTransport>(transport: &T) -> Result<()> {
    transport.emit("p2p:join", &recipient_join())
}

/// Does the relay's `both-ready` payload say the recipient speaks this
/// transport? (The relay copies the marker from the recipient's join into
/// `recipientLocalData`; a join without one leaves it `null`.) `Ok` = yes; the
/// error is the sentence to show: [`OLD_RECIPIENT`] for no marker or an older
/// version, [`NEWER_RECIPIENT`] for a newer one.
pub fn check_recipient(both_ready: &Value) -> Result<()> {
    let marker = &both_ready["recipientLocalData"];
    if marker["transport"].as_str() != Some("tcp") {
        bail!(OLD_RECIPIENT);
    }
    match marker["version"].as_u64() {
        Some(DATA_VERSION) => Ok(()),
        Some(newer) if newer > DATA_VERSION => bail!(NEWER_RECIPIENT),
        _ => bail!(OLD_RECIPIENT),
    }
}

/// The `p2p:metadata` payload the sender emits once its data listener is bound:
/// where to connect, nothing else.
pub fn announce(host: &str, port: u16) -> Value {
    json!({ "type": ANNOUNCE_KIND, "host": host, "port": port })
}

/// Is this relayed `p2p:metadata` the single-payload data-port announcement?
pub fn is_announcement(payload: &Value) -> bool {
    payload["type"].as_str() == Some(ANNOUNCE_KIND)
}

/// Where the recipient should open the data connection (see
/// `sync_tcp::data_addr`: the port from the announcement, the host from it too
/// unless unusable, else the signalling host).
pub fn data_addr(signaling_addr: &str, payload: &Value) -> Result<String> {
    sync_tcp::data_addr(signaling_addr, payload)
        .map_err(|_| anyhow!("The sender announced no usable data port."))
}

/// Sender side: wait for the recipient's `both-ready` and return its payload.
/// The relay never sends signalling errors, so the only other ending is the
/// relay socket closing.
pub async fn await_both_ready(events: &mut nullseal_p2p_control::events::P2PEvents) -> Result<Value> {
    let payload = events
        .both_ready
        .recv()
        .await
        .ok_or_else(|| anyhow!("socket closed before the recipient joined"))?;
    super::log::event("both-ready received");
    Ok(payload)
}

// ── Messages ──────────────────────────────────────────────────────────────────

const KIND_NEED: u8 = 1;
const KIND_META: u8 = 2;
const KIND_CHUNK: u8 = 3;
const KIND_DONE: u8 = 4;
const KIND_REJECT: u8 = 5;
const KIND_REFUSED: u8 = 6;
const KIND_KEEPALIVE: u8 = 7;

/// What the recipient needs to write the result. Sent sealed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub content_type: String,
    pub file_metadata: Option<Value>,
    pub total_size: u64,
    /// The chunk the sender starts from (what the recipient asked for).
    pub start_chunk: u64,
}

impl Meta {
    /// Chunks in the whole payload.
    fn total_chunks(&self) -> u64 {
        self.total_size.div_ceil(STREAM_CHUNK_SIZE as u64)
    }
}

/// One plaintext message inside a sealed frame.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Msg {
    Need { from: u64 },
    Meta(Meta),
    Chunk { index: u64, bytes: Vec<u8> },
    Done,
    Reject,
    /// Recipient to sender, sealed (task 160): the recipient will not accept the
    /// name of what it is sent. Carries the reason class of the rule (a fixed
    /// string of the recipient's rules, never a path of its machine).
    Refused { reason: String },
    /// Recipient to sender, sealed (task 166): "still saving". No content at all (a kind and
    /// nothing else): it only tells a sender that waits for `Done` under its idle limit that the
    /// recipient is alive. Only the sender's final read ([`LocalWire::recv_while_waiting_for_done`]) takes it, as a sign of life; anywhere else it is an unexpected message, refused as out of order.
    Keepalive,
}

impl Msg {
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Msg::Need { from } => [&[KIND_NEED][..], &from.to_be_bytes()].concat(),
            Msg::Meta(meta) => {
                let mut out = vec![KIND_META];
                out.extend_from_slice(&serde_json::to_vec(meta).expect("Meta always serialises"));
                out
            }
            Msg::Chunk { index, bytes } => {
                let mut out = vec![KIND_CHUNK];
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(bytes);
                out
            }
            Msg::Done => vec![KIND_DONE],
            Msg::Reject => vec![KIND_REJECT],
            Msg::Keepalive => vec![KIND_KEEPALIVE],
            Msg::Refused { reason } => [&[KIND_REFUSED][..], &crate::transfer::engine::pad_reason(reason)].concat(),
        }
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Msg> {
        let (&kind, body) = bytes.split_first().ok_or_else(|| fatal("the peer sent an empty message"))?;
        // Only called on a body whose length the arm's guard has checked.
        let be = |body: &[u8]| u64::from_be_bytes(body[..8].try_into().expect("length checked"));
        match kind {
            KIND_NEED if body.len() == 8 => Ok(Msg::Need { from: be(body) }),
            KIND_META => serde_json::from_slice(body)
                .map(Msg::Meta)
                .map_err(|_| fatal("the peer sent invalid transfer details")),
            KIND_CHUNK if body.len() >= 8 => Ok(Msg::Chunk { index: be(body), bytes: body[8..].to_vec() }),
            KIND_DONE if body.is_empty() => Ok(Msg::Done),
            KIND_REJECT if body.is_empty() => Ok(Msg::Reject),
            KIND_KEEPALIVE if body.is_empty() => Ok(Msg::Keepalive),
            // Exactly the padded size, and text: the length of a sealed refusal says nothing.
            KIND_REFUSED => crate::transfer::engine::unpad_reason(body)
                .map(|reason| Msg::Refused { reason })
                .ok_or_else(|| fatal("the peer sent a malformed message")),
            KIND_NEED | KIND_CHUNK | KIND_DONE | KIND_REJECT | KIND_KEEPALIVE => Err(fatal("the peer sent a malformed message")),
            other => Err(fatal(&format!("the peer sent an unknown message kind {other}"))),
        }
    }
}

/// A well-formed message at the wrong point of the exchange.
fn out_of_order() -> anyhow::Error {
    fatal("the peer sent a message out of order — transfer aborted")
}

// ── Errors ────────────────────────────────────────────────────────────────────

/// An error no retry can fix: a wrong password, a peer that breaks the
/// protocol. Everything else (a closed or reset connection) is retried within
/// the budget.
#[derive(Debug)]
struct Fatal(String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fatal {}

fn fatal(message: &str) -> anyhow::Error {
    anyhow::Error::new(Fatal(message.to_owned()))
}

fn is_fatal(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Fatal>().is_some()
}

/// The first sealed frame that does not decrypt means the peer does not hold the
/// password. Fatal: there is no legitimate way to produce a bad frame.
pub fn wrong_password_error() -> String {
    "Wrong password — the peer's sealed frame could not be decrypted, so the transfer was aborted."
        .to_string()
}

/// The data connection went quiet for the whole idle limit. Not fatal: it takes
/// the dropped-connection path.
pub fn idle_error(secs: u64) -> String {
    format!("The peer sent nothing for {secs}s — the data connection is treated as dropped.")
}

/// The unconfirmed end of a sender that wrote everything (task 166): the contract's meaning, the
/// sentence of the online sender and the web: everything was sent, the recipient left before
/// confirming, check with them. No number of seconds: which limit ended the wait is no news.
pub fn unconfirmed_error() -> String {
    super::share::UNCONFIRMED.to_owned()
}

/// The relay said the recipient is done while only part of the payload had been written (a connection
/// that dropped mid-transfer, then silence): the words of the online `ENDED_EARLY`.
pub fn partly_sent_unconfirmed_error() -> String {
    "The recipient said it was done, or left, before everything was sent, and did not confirm the \
     transfer. Share again if needed."
        .to_owned()
}

/// The relay said the recipient is done, or gone, before anything was written to it (the wait for a
/// connection): there is nothing the recipient could have confirmed.
pub fn nothing_sent_unconfirmed_error() -> String {
    "The recipient said it was done, or left, before anything was sent, and did not confirm the \
     transfer. Share again if needed."
        .to_owned()
}

/// Shown when no recipient opened the data connection in time.
pub fn accept_timeout_error(port: u16, secs: u64) -> String {
    format!(
        "The recipient did not open the data connection on port {port} within {secs}s. \
         The two sides agreed over signalling, so the data port itself is being blocked — \
         check the local firewall or endpoint-protection agent for inbound TCP {port}."
    )
}

/// Shown when the recipient cannot reach the announced data port.
pub fn connect_error(addr: &str, cause: &str) -> String {
    format!(
        "Cannot reach the sender's data port at {addr}: {cause}. \
         Signalling succeeded, so the sender is up — check that TCP to {addr} is \
         permitted by the firewall or endpoint-protection agent on either host."
    )
}

/// Shown when the connection opens but the handshake never completes.
pub fn connect_timeout_error(addr: &str, secs: u64) -> String {
    format!(
        "No answer from the data port at {addr} within {secs}s — the connection \
         was not completed. Check the firewall or endpoint-protection agent on either host."
    )
}

// ── The retry budget ──────────────────────────────────────────────────────────

/// The shared `ConnectionMachine` used as a retry budget, the way the other
/// flows use it: `failed` is its `DcClosed` → backoff → `RetryTimer` → rejoin
/// sequence, `progress` is `TransferProgress`.
pub struct Retry {
    machine: ConnectionMachine,
}

impl Retry {
    pub fn new(max_retries: u32, backoff_ms: &[u64]) -> Retry {
        let mut machine = ConnectionMachine::new(max_retries, backoff_ms.to_vec(), 10_000);
        machine.handle(ConnEvent::Start);
        machine.handle(ConnEvent::SocketUp);
        machine.handle(ConnEvent::Joined { last_chunk_offset: 0, generation: 0 });
        Retry { machine }
    }

    /// A first connection is up: from now on a drop is retried.
    fn connected(&mut self) {
        self.machine.handle(ConnEvent::DcOpen);
    }

    /// A connection failed. `Some(delay_ms)` = retry after the delay, `None` =
    /// the budget is spent.
    fn failed(&mut self) -> Option<u64> {
        let acts = self.machine.handle(ConnEvent::DcClosed);
        if self.machine.phase() == ConnPhase::Stopped {
            return None;
        }
        let delay = super::p2p_stages::retry_delay_ms(&acts);
        self.machine.handle(ConnEvent::RetryTimer);
        self.machine.handle(ConnEvent::Joined { last_chunk_offset: 0, generation: 0 });
        Some(delay)
    }

    /// Real progress after a reconnect resets the budget.
    fn progress(&mut self) {
        if self.machine.attempts() > 0 {
            self.machine.handle(ConnEvent::TransferProgress);
        }
    }

    fn attempts(&self) -> u32 {
        self.machine.attempts()
    }
}

// ── The wire ──────────────────────────────────────────────────────────────────

/// Sealed messages over the handshaken socket. One keyed [`Sealer`] and one
/// [`Unsealer`] per connection (one key per direction).
pub(crate) struct LocalWire {
    read: BufReader<OwnedReadHalf>,
    write: OwnedWriteHalf,
    sealer: Sealer,
    unsealer: Unsealer,
    /// Set on the first unseal failure: every later `recv` fails the same way
    /// without reading more attacker-chosen bytes.
    poisoned: bool,
    /// Why it ended: a wrong password, or a message out of order (task 179).
    reason: String,
    peer: SocketAddr,
    /// A `recv` that gets nothing for this long fails (see [`IDLE_LIMIT_SECS`]).
    idle: Duration,
}

impl LocalWire {
    fn new(handshaken: Handshaken, sealer: Sealer, unsealer: Unsealer, idle: Duration) -> LocalWire {
        let (read, write, peer, _peer_meta) = handshaken;
        LocalWire { read, write, sealer, unsealer, poisoned: false, reason: String::new(), peer, idle }
    }

    /// Write one sealed message. Bounded by the idle limit like every read: a
    /// peer that stops reading while its kernel keeps answering (a suspended
    /// process, a full pipe) fills the socket buffers and would otherwise block
    /// the write for ever. Expiry is the same non-fatal [`idle_error`], so the
    /// reconnect and the retry budget take over.
    pub(crate) async fn send(&mut self, msg: &Msg) -> Result<()> {
        let sealed = self.sealer.seal(&msg.encode())?;
        match tokio::time::timeout(self.idle, sync_tcp::write_sealed_for(&mut self.write, &sealed, &PROTO)).await {
            Ok(written) => written,
            Err(_) => Err(anyhow!(idle_error(self.idle.as_secs()))),
        }
    }

    pub(crate) async fn recv(&mut self) -> Result<Msg> {
        if self.poisoned {
            return Err(fatal(&self.reason));
        }
        let sealed = match tokio::time::timeout(self.idle, sync_tcp::read_message_for(&mut self.read, &PROTO)).await {
            Ok(read) => read?,
            Err(_) => return Err(anyhow!(idle_error(self.idle.as_secs()))),
        };
        let plaintext = match self.unsealer.unseal(&sealed) {
            Ok(p) => p,
            Err(e) => {
                self.poisoned = true;
                // A wrong password in the local words; an authentic message out of order, or one sealed
                // for another session (task 187), as it is.
                self.reason = if let Some(order) = e.downcast_ref::<sync_flow::OutOfOrder>() {
                    order.to_string()
                } else if e.downcast_ref::<sync_flow::WrongSession>().is_some() {
                    sync_flow::WrongSession.to_string()
                } else {
                    wrong_password_error()
                };
                return Err(fatal(&self.reason));
            }
        };
        Msg::decode(&plaintext)
    }

    /// [`LocalWire::recv`] for the one place a keepalive belongs: the sender's final read, waiting for
    /// the recipient's `Done` after everything was sent. A keepalive there is a sign of life and
    /// nothing else: it starts the idle limit afresh (each read has its own) and the next message is
    /// read. Everywhere else a keepalive is an unexpected message like any other (`recv` returns it and
    /// the caller refuses it as out of order).
    async fn recv_while_waiting_for_done(&mut self) -> Result<Msg> {
        loop {
            let msg = self.recv().await?;
            if msg != Msg::Keepalive {
                return Ok(msg);
            }
        }
    }

    /// Whether the peer has already sent something that is waiting to be read (a
    /// byte in the buffer or on the socket). A peek, so nothing is consumed and no
    /// frame is ever cut in half; a closed socket (EOF) is not "something".
    async fn has_incoming(&mut self) -> bool {
        if !self.read.buffer().is_empty() {
            return true;
        }
        let mut probe = [0u8; 1];
        matches!(tokio::time::timeout(Duration::ZERO, self.read.get_mut().peek(&mut probe)).await, Ok(Ok(n)) if n > 0)
    }

    /// Half-close so the peer sees EOF rather than a reset once we are done.
    async fn shutdown(&mut self) {
        let _ = self.write.shutdown().await;
    }
}

// ── Sender ────────────────────────────────────────────────────────────────────

/// What the sender transfers.
pub struct SendJob<'a> {
    pub bytes: &'a [u8],
    pub content_type: &'a str,
    pub file_metadata: Option<Value>,
}

/// Sender knobs; production values come from `retry`, tests shrink them.
pub struct SendOptions {
    /// How long to wait for the first connection.
    pub first_accept: Duration,
    /// How long to wait for the recipient to come back after a drop.
    pub reaccept: Duration,
    pub max_retries: u32,
    pub backoff_ms: Vec<u64>,
    /// How long a silent connection is waited on before it counts as dropped.
    pub idle: Duration,
    /// How long an accepted connection has to send its hello before it is
    /// dropped as a stray.
    pub hello_limit: Duration,
    /// After the relay reports the recipient gone once everything is sent, how
    /// long the read already in progress is still awaited for what the recipient
    /// wrote before it left (a sealed `Refused` is how a name is refused).
    pub drain: Duration,
    /// Test seam: drop the connection once, after this many bytes, to exercise
    /// the resume path. Not in a non-test build.
    #[cfg(test)]
    pub drop_after_bytes: Option<u64>,
}

impl SendOptions {
    pub fn production() -> SendOptions {
        SendOptions {
            first_accept: Duration::from_secs(crate::retry::SYNC_DATA_TIMEOUT_SECS),
            reaccept: Duration::from_secs(crate::retry::PEER_TIMEOUT_SECS),
            max_retries: crate::retry::DEFAULT.max_retries,
            backoff_ms: crate::retry::DEFAULT.backoff_ms.to_vec(),
            idle: Duration::from_secs(IDLE_LIMIT_SECS),
            hello_limit: sync_tcp::HELLO_LIMIT,
            drain: sync_tcp::HELLO_LIMIT,
            #[cfg(test)]
            drop_after_bytes: None,
        }
    }
}

/// The relay's two signals the sender watches besides the data connection.
pub struct SenderSignals<'a> {
    /// The recipient's `p2p:complete`: it says it there as well, which settles a
    /// connection that broke right after the last chunk.
    pub complete: &'a mut UnboundedReceiver<Value>,
    /// `p2p:peer-disconnected`: the recipient left the relay.
    pub peer_gone: &'a mut UnboundedReceiver<Value>,
}

/// `true` once the signal fires. A closed channel never fires (it is not the
/// peer saying anything), so a `select!` branch on this is simply disabled.
async fn signalled(signal: &mut UnboundedReceiver<Value>) -> bool {
    signal.recv().await.is_some()
}

/// `true` once the relay reports that the peer in `role` left. The relay
/// announces every departure in the room with the role of whoever left, so
/// another peer's (a second recipient, an observer) is skipped: only the
/// counterpart's departure ends this side's transfer. A closed channel never
/// fires.
async fn left(peer_gone: &mut UnboundedReceiver<Value>, role: &str) -> bool {
    while let Some(payload) = peer_gone.recv().await {
        if payload["role"].as_str() == Some(role) {
            return true;
        }
    }
    false
}

/// Serve the recipient on `listener` until it confirms the whole payload.
///
/// The one success is the recipient's own sealed `Msg::Done` (task 166), which it sends only after it
/// has saved the content (the relay's `complete` is core's word, never proof). Once every chunk has
/// been written the transfer is **fully sent**: a data connection lost after that is not a failure by
/// itself. The sender then waits for the recipient to come back on a new connection (a recipient that
/// lost the tail of the stream asks again, and its `Done` ends the transfer), or for the relay's word
/// that it is done or has left: that is **not** success, it ends with [`unconfirmed_error`] (exit 1),
/// after the read already in progress had `drain` to deliver a `Done` that is still in flight. The
/// wait is bounded by the idle limit: with nothing within it, the sender fails with
/// [`unconfirmed_error`] too. Nothing here waits without a bound.
pub async fn send(
    listener: &TcpListener,
    password: &str,
    job: &SendJob<'_>,
    opts: &SendOptions,
    signals: &mut SenderSignals<'_>,
) -> Result<()> {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut retry = Retry::new(opts.max_retries, &opts.backoff_ms);
    let mut connected_once = false;
    #[cfg(test)]
    let mut drop_after = opts.drop_after_bytes;
    let mut resumed_from = 0u64;
    let mut fully_sent = false;
    // Whether anything (the details, a chunk) was ever written to a recipient. A reconnect does not clear it.
    let mut wrote_any = false;

    // A fresh key for every connection: see "Nonces never repeat" above. A
    // sealer is only spent once a connection has been accepted with it, so one
    // that nobody connected to (an accept that timed out) is kept for the next
    // wait instead of paying for another key derivation.
    let mut spare: Option<Sealer> = None;
    loop {
        let mut sealer = spare.take().unwrap_or_else(|| Sealer::new(password));
        let budget = if fully_sent {
            opts.idle
        } else if connected_once {
            opts.reaccept
        } else {
            opts.first_accept
        };
        let accepted = tokio::select! {
            biased;
            // The relay's word that the recipient is done, or has left, with no connection to
            // read a `Done` from: not success (task 166), the recipient did not confirm.
            true = signalled(signals.complete) => {
                bail!(if fully_sent {
                    unconfirmed_error()
                } else if wrote_any {
                    partly_sent_unconfirmed_error()
                } else {
                    nothing_sent_unconfirmed_error()
                });
            }
            true = left(signals.peer_gone, "recipient") => {
                if fully_sent {
                    bail!(unconfirmed_error());
                }
                bail!(RECIPIENT_LEFT);
            }
            a = sync_tcp::accept_handshaken(listener, &mut sealer, password, budget, opts.hello_limit, &PROTO) => a?,
        };
        let Some((handshaken, unsealer)) = accepted else {
            spare = Some(sealer);
            if fully_sent {
                bail!(unconfirmed_error());
            }
            if !connected_once {
                bail!(accept_timeout_error(port, budget.as_secs()));
            }
            if retry.failed().is_none() {
                bail!("The recipient did not reconnect after {} retries.", opts.max_retries);
            }
            continue;
        };
        let mut wire = LocalWire::new(handshaken, sealer, unsealer, opts.idle);
        if !connected_once {
            connected_once = true;
            retry.connected();
        }
        super::log::event(&format!("data connection from {} (plain TCP)", wire.peer));

        let mut run = Serving { retry: &mut retry, resumed_from: &mut resumed_from, #[cfg(test)] drop_after: &mut drop_after, fully_sent: &mut fully_sent, wrote_any: &mut wrote_any, drain: opts.drain };
        let outcome = serve(&mut wire, job, &mut run, signals).await;
        match outcome {
            Ok(()) => {
                wire.shutdown().await;
                return Ok(());
            }
            Err(e) if is_fatal(&e) => return Err(e),
            Err(e) if fully_sent => {
                // Everything was written; this broken connection settles nothing: the recipient
                // may come back for the tail, and only its `Done` ends the transfer.
                super::log::event(&format!("data connection ended after the last chunk: {e}"));
            }
            Err(e) => {
                super::log::step("Receiver disconnected — reconnecting…");
                match retry.failed() {
                    None => bail!("Transfer failed after {} retries: {e}", opts.max_retries),
                    Some(_) => super::log::event(&format!("transfer interrupted: {e}")),
                }
            }
        }
    }
}

/// What one connection's `serve` reads and updates across connections.
struct Serving<'a> {
    retry: &'a mut Retry,
    resumed_from: &'a mut u64,
    #[cfg(test)]
    drop_after: &'a mut Option<u64>,
    /// `true` once every chunk of the current connection has been written.
    fully_sent: &'a mut bool,
    /// `true` once anything was written to a recipient (never cleared by a reconnect).
    wrote_any: &'a mut bool,
    /// [`SendOptions::drain`].
    drain: Duration,
}

/// One connection: read the resume request, send the details and the chunks
/// from there, wait for the completion.
async fn serve(
    wire: &mut LocalWire,
    job: &SendJob<'_>,
    run: &mut Serving<'_>,
    signals: &mut SenderSignals<'_>,
) -> Result<()> {
    let first = tokio::select! {
        biased;
        true = left(signals.peer_gone, "recipient") => Err(fatal(RECIPIENT_LEFT)),
        msg = wire.recv() => msg,
    };
    let from = match first {
        Ok(Msg::Need { from }) => from,
        Ok(_) => return Err(out_of_order()),
        Err(e) => {
            if is_fatal(&e) && wire.poisoned {
                // The first read did not open: usually the recipient's key is not ours.
                // Tell it (sealed with OUR key, which it cannot open either — its own
                // unseal failure is what names the wrong password) so it stops instead of
                // retrying. A first frame that opened but was out of order (tampering,
                // task 179) poisons the wire the same way; there the recipient has the same
                // key, opens the sealed, empty `Reject` and shows "The sender refused the
                // transfer." The run is fatal either way.
                let _ = wire.send(&Msg::Reject).await;
            }
            return Err(e);
        }
    };

    // Only a sealed resume request that decoded clears the latch: a connection
    // that merely completed the hello and then dropped (a stray, a scanner, a
    // recipient that died on its way in) says nothing about whether the one that
    // got everything still has to be waited for.
    *run.fully_sent = false;

    // A recipient that comes back asking for a later chunk than last time has
    // received something in between: real progress, so the retry budget starts
    // afresh (the sender has no acknowledgements to tell it any other way).
    if from > *run.resumed_from {
        run.retry.progress();
    }
    *run.resumed_from = from;

    let total_size = job.bytes.len() as u64;
    let meta = Meta {
        content_type: job.content_type.to_owned(),
        file_metadata: job.file_metadata.clone(),
        total_size,
        start_chunk: from,
    };
    let total_chunks = meta.total_chunks();
    if from > total_chunks {
        return Err(fatal("the recipient asked to resume beyond the end of the payload"));
    }
    if from > 0 {
        super::log::step_glyph("↻", &format!("Resuming from chunk {from}"));
    }
    send_unless_gone(wire, &Msg::Meta(meta), signals).await?;
    *run.wrote_any = true;

    for index in from..total_chunks {
        // The recipient checks the name when the details arrive and may say so while
        // chunks are still being written: stop at once, it will not read them.
        if wire.has_incoming().await {
            return match wire.recv().await? {
                Msg::Refused { reason } => Err(refused_by_recipient(&reason)),
                _ => Err(out_of_order()),
            };
        }
        let start = index as usize * STREAM_CHUNK_SIZE;
        let end = (start + STREAM_CHUNK_SIZE).min(job.bytes.len());
        send_unless_gone(wire, &Msg::Chunk { index, bytes: job.bytes[start..end].to_vec() }, signals).await?;
        if (index + 1) % PROGRESS_EVERY_CHUNKS == 0 || index + 1 == total_chunks {
            super::display::transfer_progress(end, job.bytes.len());
        }
        #[cfg(test)]
        if let Some(threshold) = *run.drop_after {
            if end as u64 >= threshold && index + 1 < total_chunks {
                *run.drop_after = None; // fire once
                return Err(anyhow!("test-induced drop"));
            }
        }
    }
    *run.fully_sent = true;
    super::log::event(&format!("sent {} chunk(s) — waiting for the recipient to confirm", total_chunks - from));

    // The read is pinned, not restarted: a frame read is not cancel-safe, and a
    // recipient that refuses writes its sealed `Refused` and then leaves, so the
    // departure and the refusal can be ready together (mirror of `recv_unless_gone`).
    let read = wire.recv_while_waiting_for_done();
    tokio::pin!(read);
    //
    // The relay's `complete`, or the recipient leaving the relay, is not a confirmation (task 166):
    // either only gives the read, already in progress, `drain` to deliver a `Done` (the recipient
    // writes it before it says `complete` and leaves) or a refusal; without one the end is
    // unconfirmed (fatal: nothing can still confirm it, the recipient is gone).
    tokio::select! {
        biased;
        true = signalled(signals.complete) => settle_after_relay_word(read, run.drain).await,
        true = left(signals.peer_gone, "recipient") => settle_after_relay_word(read, run.drain).await,
        msg = &mut read => match msg? {
            Msg::Done => Ok(()),
            Msg::Refused { reason } => Err(refused_by_recipient(&reason)),
            _ => Err(out_of_order()),
        },
    }
}

/// What the sender's read of the recipient's last word comes to once the relay has said the recipient is
/// done or gone: a `Done` that was still in flight is the confirmation, a refusal is a refusal, and
/// anything else (the connection closed, silence for `drain`, another message) is unconfirmed.
async fn settle_after_relay_word(
    read: std::pin::Pin<&mut impl std::future::Future<Output = Result<Msg>>>,
    drain: Duration,
) -> Result<()> {
    match tokio::time::timeout(drain, read).await {
        Ok(Ok(Msg::Done)) => Ok(()),
        Ok(Ok(Msg::Refused { reason })) => Err(refused_by_recipient(&reason)),
        _ => Err(fatal(&unconfirmed_error())),
    }
}

/// The sender's end when the recipient refused the name (fatal: no retry can help).
fn refused_by_recipient(reason: &str) -> anyhow::Error {
    fatal(&crate::transfer::engine::peer_refused_sentence(reason))
}

/// Write one message, or stop with [`RECIPIENT_LEFT`] (fatal) if the relay
/// reports the recipient gone first — a write into a connection nobody reads
/// any more must not sit out the whole idle limit.
async fn send_unless_gone(wire: &mut LocalWire, msg: &Msg, signals: &mut SenderSignals<'_>) -> Result<()> {
    tokio::select! {
        biased;
        true = left(signals.peer_gone, "recipient") => Err(fatal(RECIPIENT_LEFT)),
        sent = wire.send(msg) => sent,
    }
}

// ── Recipient ─────────────────────────────────────────────────────────────────

/// What a finished receive hands back.
#[derive(Debug, PartialEq, Eq)]
pub struct Received {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub file_metadata: Option<Value>,
}

/// Whether the recipient accepts what the details describe (task 160): `Err` is a
/// name it refuses, checked before a chunk is read.
pub type Vet = Box<dyn Fn(&Meta) -> std::result::Result<(), crate::transfer::engine::NameRefusal> + Send + Sync>;

/// Recipient knobs; production values come from `retry`, tests shrink them.
pub struct ReceiveOptions {
    /// Bound on connecting and on the handshake.
    pub connect: Duration,
    pub max_retries: u32,
    pub backoff_ms: Vec<u64>,
    /// How long a silent connection is waited on before it counts as dropped.
    pub idle: Duration,
    /// After the relay reports the sender gone, how long the read already in
    /// progress is still awaited for what the sender wrote before leaving (a
    /// sealed `Reject` is how a wrong password is told).
    pub drain: Duration,
    /// The recipient's name check, run on the details of every connection. When it
    /// refuses, the recipient says so to the sender (sealed `Refused`, the rule's
    /// reason), reads nothing more and ends with the refusal; `None` accepts.
    pub vet: Option<Vet>,
    /// How often a recipient that is saving what it received says so to the sender (a sealed
    /// [`Msg::Keepalive`]), so the sender's wait for `Done` stays under its idle limit.
    pub keepalive: Duration,
}

/// How often production recipients say "still saving": well inside the sender's idle limit.
pub const KEEPALIVE_EVERY: Duration = Duration::from_secs(5);

impl ReceiveOptions {
    pub fn production() -> ReceiveOptions {
        ReceiveOptions {
            connect: Duration::from_secs(crate::retry::SYNC_DATA_TIMEOUT_SECS),
            max_retries: crate::retry::DEFAULT.max_retries,
            backoff_ms: crate::retry::DEFAULT.backoff_ms.to_vec(),
            idle: Duration::from_secs(IDLE_LIMIT_SECS),
            drain: sync_tcp::HELLO_LIMIT,
            vet: None,
            keepalive: KEEPALIVE_EVERY,
        }
    }
}

/// What survives a dropped connection.
#[derive(Default)]
struct Progress {
    buf: Vec<u8>,
    meta: Option<Meta>,
    connected_once: bool,
}

/// Connect to the sender's announced data port and receive the payload,
/// reconnecting (and resuming from the chunks already held) after a drop.
///
/// `peer_gone` is the relay's `p2p:peer-disconnected`: the sender left (the
/// departure of any other peer is skipped), so no reconnect can succeed — the
/// wait ends with [`SENDER_LEFT`].
#[cfg(test)]
pub async fn receive(
    addr: &str,
    password: &str,
    opts: &ReceiveOptions,
    peer_gone: &mut UnboundedReceiver<Value>,
) -> Result<Received> {
    let (received, confirm) = receive_unconfirmed(addr, password, opts, peer_gone).await?;
    confirm.done().await;
    Ok(received)
}

/// What a recipient holds once it has every chunk and has not yet said so: the sender's connection,
/// on which the sealed `Done` goes only when the content is **saved** (task 166), and until then a
/// sealed keepalive from time to time.
pub struct Confirm {
    wire: LocalWire,
    keepalive: Duration,
}

impl Confirm {
    /// Run `work` (the save, on a blocking thread) and, every `keepalive`, tell the sender
    /// "still saving" in a sealed message with no content. A send that fails (the sender is gone) is
    /// not the save's business: the save goes on and `Done` is then best effort.
    pub async fn while_working<T: Send + 'static>(&mut self, work: impl FnOnce() -> T + Send + 'static) -> T {
        let task = tokio::task::spawn_blocking(work);
        tokio::pin!(task);
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + self.keepalive, self.keepalive);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                done = &mut task => return done.unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic())),
                _ = ticks.tick() => {
                    let _ = self.wire.send(&Msg::Keepalive).await;
                }
            }
        }
    }

    /// The content is saved: say so, sealed. Best effort: the recipient also says `complete` over
    /// signalling, but the sender's success is this message.
    pub async fn done(mut self) {
        let _ = self.wire.send(&Msg::Done).await;
        self.wire.shutdown().await;
    }
}

/// Connect to the sender's announced data port and receive the payload, reconnecting after a drop
/// (see [`receive`]), but do not say `Done`: the caller saves what it got and then calls
/// [`Confirm::done`]. A failed save simply drops the [`Confirm`]: the sender gets no `Done`.
pub async fn receive_unconfirmed(
    addr: &str,
    password: &str,
    opts: &ReceiveOptions,
    peer_gone: &mut UnboundedReceiver<Value>,
) -> Result<(Received, Confirm)> {
    let mut retry = Retry::new(opts.max_retries, &opts.backoff_ms);
    let mut state = Progress::default();
    loop {
        match attempt(addr, password, opts, &mut state, &mut retry, peer_gone).await {
            Ok(wire) => {
                let meta = state.meta.expect("a finished receive has its details");
                let received = Received { bytes: state.buf, content_type: meta.content_type, file_metadata: meta.file_metadata };
                return Ok((received, Confirm { wire, keepalive: opts.keepalive }));
            }
            Err(e) if is_fatal(&e) || !state.connected_once => return Err(e),
            Err(e) => {
                super::log::blank();
                let Some(delay_ms) = retry.failed() else {
                    bail!("Transfer failed after {} retries: {e}", opts.max_retries);
                };
                super::log::step("Sender disconnected — reconnecting…");
                crate::retry::log_retry(retry.attempts(), opts.max_retries, &format!("transfer interrupted: {e}"));
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
    }
}

/// One connection's worth of receiving.
async fn attempt(
    addr: &str,
    password: &str,
    opts: &ReceiveOptions,
    state: &mut Progress,
    retry: &mut Retry,
    peer_gone: &mut UnboundedReceiver<Value>,
) -> Result<LocalWire> {
    let mut wire = connect(addr, password, opts.connect, opts.idle).await?;
    if !state.connected_once {
        state.connected_once = true;
        retry.connected();
    }
    super::log::event(&format!("data connection to {} established (plain TCP)", wire.peer));

    // The recipient owns the checkpoint: the chunks it holds in full.
    let from = (state.buf.len() / STREAM_CHUNK_SIZE) as u64;
    wire.send(&Msg::Need { from }).await?;

    let meta = match recv_unless_gone(&mut wire, peer_gone, opts.drain).await? {
        Msg::Meta(meta) => meta,
        Msg::Reject => return Err(fatal("The sender refused the transfer.")),
        _ => return Err(out_of_order()),
    };
    if meta.start_chunk != from {
        return Err(fatal("the sender did not resume where this recipient asked"));
    }
    if let Some(vet) = &opts.vet {
        if let Err(refusal) = vet(&meta) {
            // Tell the sender, sealed, then half-close and keep reading until it
            // leaves (bounded): closing with chunks still arriving would reset the
            // connection and could discard the refusal before the sender reads it.
            let _ = wire.send(&Msg::Refused { reason: refusal.reason().to_owned() }).await;
            wire.shutdown().await;
            let _ = tokio::time::timeout(opts.drain, async { while wire.recv().await.is_ok() {} }).await;
            return Err(fatal(&refusal.to_string()));
        }
    }
    match &state.meta {
        Some(first) if first.total_size != meta.total_size || first.content_type != meta.content_type => {
            return Err(fatal("the sender changed the payload mid-transfer"));
        }
        Some(_) => {}
        None => {
            super::log::event(&format!(
                "metadata received ({}, {}, resume from chunk {from})",
                crate::transfer::engine::escape_name(&meta.content_type),
                super::format_size(meta.total_size as usize),
            ));
            state.meta = Some(meta.clone());
        }
    }

    let total_chunks = meta.total_chunks();
    let total_size = meta.total_size as usize;
    for expected in from..total_chunks {
        let (index, bytes) = match recv_unless_gone(&mut wire, peer_gone, opts.drain).await? {
            Msg::Chunk { index, bytes } => (index, bytes),
            _ => return Err(out_of_order()),
        };
        let want = if expected + 1 == total_chunks { total_size - expected as usize * STREAM_CHUNK_SIZE } else { STREAM_CHUNK_SIZE };
        if index != expected || bytes.len() != want {
            return Err(fatal(&format!("the sender's chunk {index} is not the expected chunk {expected}")));
        }
        state.buf.extend_from_slice(&bytes);
        if expected == from {
            retry.progress();
        }
        if (expected + 1) % PROGRESS_EVERY_CHUNKS == 0 || expected + 1 == total_chunks {
            super::display::receive_progress(state.buf.len(), total_size);
        }
    }
    // Everything is here; `Done` is not said yet: it means "saved" (task 166).
    Ok(wire)
}

/// The next message, or [`SENDER_LEFT`] (fatal) if the relay reports the sender
/// gone first.
///
/// The departure does not cancel the read: a frame read is not cancel-safe, and
/// a sender that refuses (a wrong password) writes its sealed `Reject` and then
/// leaves, so both can be ready together. The same read is awaited for at most
/// `drain` more: a fatal error (the wrong password) or a `Reject` is what the
/// sender said and is returned; anything else is [`SENDER_LEFT`].
async fn recv_unless_gone(wire: &mut LocalWire, peer_gone: &mut UnboundedReceiver<Value>, drain: Duration) -> Result<Msg> {
    let read = wire.recv();
    tokio::pin!(read);
    tokio::select! {
        biased;
        true = left(peer_gone, "sender") => match tokio::time::timeout(drain, read).await {
            Ok(Err(e)) if is_fatal(&e) => Err(e),
            Ok(Ok(Msg::Reject)) => Ok(Msg::Reject),
            _ => Err(fatal(SENDER_LEFT)),
        },
        msg = &mut read => msg,
    }
}

/// Open the connection and complete the handshake, both together bounded by
/// `budget`.
async fn connect(addr: &str, password: &str, budget: Duration, idle: Duration) -> Result<LocalWire> {
    super::log::event(&format!("opening a TCP data connection to {addr}"));
    let mut sealer = Sealer::new(password);
    let establishing = async {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| anyhow!(connect_error(addr, &e.to_string())))?;
        super::log::event("data connection open; exchanging keys");
        sync_tcp::handshake(stream, &sealer, &PROTO).await
    };
    let handshaken = match tokio::time::timeout(budget, establishing).await {
        Ok(result) => result?,
        Err(_) => bail!(connect_timeout_error(addr, budget.as_secs())),
    };
    let unsealer = sealer.unsealer_for(&handshaken.3, password)?;
    Ok(LocalWire::new(handshaken, sealer, unsealer, idle))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::sync::mpsc::unbounded_channel;

    const PW: &str = "local-tcp-pass";
    const CS: usize = STREAM_CHUNK_SIZE;
    /// A hang guard, not an assertion: it only stops a test that would otherwise run for ever.
    /// Every behaviour a test pins is asserted after the guard, and 90 s is well beyond any run
    /// seen at a high load average, so the guard never decides an outcome.
    const HANG_GUARD: Duration = Duration::from_secs(90);

    fn payload(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8).collect()
    }

    fn fast_send(drop_after_bytes: Option<u64>) -> SendOptions {
        SendOptions {
            first_accept: Duration::from_secs(60),
            reaccept: Duration::from_secs(60),
            max_retries: 3,
            backoff_ms: vec![5],
            idle: Duration::from_secs(60),
            hello_limit: Duration::from_secs(5),
            drain: Duration::from_secs(5),
            drop_after_bytes,
        }
    }

    fn fast_receive() -> ReceiveOptions {
        ReceiveOptions { connect: Duration::from_secs(30), max_retries: 3, backoff_ms: vec![5], idle: Duration::from_secs(60), drain: Duration::from_secs(5), vet: None, keepalive: Duration::from_millis(50) }
    }

    fn job(bytes: &[u8]) -> SendJob<'_> {
        SendJob { bytes, content_type: "file", file_metadata: Some(json!({"filename": "a.bin"})) }
    }

    async fn listener() -> (TcpListener, String) {
        let l = sync_tcp::bind_data_listener("127.0.0.1").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        (l, addr)
    }

    /// A recipient the test drives by hand: connects like production does and
    /// remembers the salt the sender put in its key-agreement hello.
    async fn scripted_recipient(addr: &str) -> (LocalWire, String) {
        scripted_recipient_with(addr, Sealer::new(PW)).await
    }

    /// The same, with a key derived beforehand (a derivation is slow in a debug
    /// build and would otherwise eat into the wait the test is timing).
    async fn scripted_recipient_with(addr: &str, mut sealer: Sealer) -> (LocalWire, String) {
        let stream = TcpStream::connect(addr).await.unwrap();
        let handshaken = sync_tcp::handshake(stream, &sealer, &PROTO).await.unwrap();
        let salt = handshaken.3.salt.clone();
        let unsealer = sealer.unsealer_for(&handshaken.3, PW).unwrap();
        (LocalWire::new(handshaken, sealer, unsealer, Duration::from_secs(60)), salt)
    }

    /// A recipient the test drives by hand that asks for `from` right after the
    /// handshake and never derives the key for the sender's direction: it only
    /// counts the sender's sealed frames (`take_frames`), which spares a key
    /// derivation (slow in a debug build) and keeps the sender's `idle` limit,
    /// already running, from being eaten by it.
    async fn raw_recipient_needing(addr: &str, from: u64) -> Handshaken {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut sealer = Sealer::new(PW);
        let mut handshaken = sync_tcp::handshake(stream, &sealer, &PROTO).await.unwrap();
        // (It never opens the sender's frames, so it needs the binding only to seal its own.)
        sealer.bind(&handshaken.3).unwrap();
        let need = sealer.seal(&Msg::Need { from }.encode()).unwrap();
        sync_tcp::write_sealed_for(&mut handshaken.1, &need, &PROTO).await.unwrap();
        handshaken
    }

    /// Read `count` of the sender's sealed frames off the wire without opening them.
    async fn take_frames(handshaken: &mut Handshaken, count: usize) {
        for _ in 0..count {
            sync_tcp::read_message_for(&mut handshaken.0, &PROTO).await.unwrap();
        }
    }

    /// A sender the test drives by hand: accepts one connection.
    async fn scripted_sender(l: &TcpListener) -> LocalWire {
        scripted_sender_with(l, Sealer::new(PW)).await
    }

    /// The same, with a key derived beforehand.
    async fn scripted_sender_with(l: &TcpListener, mut sealer: Sealer) -> LocalWire {
        let (handshaken, unsealer) =
            sync_tcp::accept_handshaken(l, &mut sealer, PW, Duration::from_secs(30), sync_tcp::HELLO_LIMIT, &PROTO)
                .await
                .unwrap()
                .expect("a recipient connected");
        LocalWire::new(handshaken, sealer, unsealer, Duration::from_secs(60))
    }

    async fn run_send(l: &TcpListener, data: &[u8], opts: SendOptions, rx: &mut UnboundedReceiver<Value>) -> Result<()> {
        run_send_job(l, &job(data), opts, rx).await
    }

    /// `rx` is the relay's `complete` channel; the relay's `peer-disconnected`
    /// stays silent (its sender is held for the length of the call).
    async fn run_send_job(l: &TcpListener, j: &SendJob<'_>, opts: SendOptions, rx: &mut UnboundedReceiver<Value>) -> Result<()> {
        let (_gone_tx, mut gone_rx) = unbounded_channel::<Value>();
        send(l, PW, j, &opts, &mut SenderSignals { complete: rx, peer_gone: &mut gone_rx }).await
    }

    async fn run_receive(addr: &str, password: &str) -> Result<Received> {
        run_receive_opts(addr, password, &fast_receive()).await
    }

    async fn run_receive_with(addr: &str, opts: ReceiveOptions) -> Result<Received> {
        run_receive_opts(addr, PW, &opts).await
    }

    async fn run_receive_opts(addr: &str, password: &str, opts: &ReceiveOptions) -> Result<Received> {
        let (_gone_tx, mut gone_rx) = unbounded_channel::<Value>();
        receive(addr, password, opts, &mut gone_rx).await
    }

    /// A peer task that keeps what it holds (an open connection) until it is told
    /// to leave, and then ends normally — so nothing is cancelled mid-await.
    struct Peer {
        release: tokio::sync::oneshot::Sender<()>,
        task: tokio::task::JoinHandle<()>,
    }

    /// Run `act` (which returns the connection to keep open) as a background peer.
    fn peer<F, T>(act: F) -> Peer
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _held = act.await;
            let _ = released.await;
        });
        Peer { release, task }
    }

    impl Peer {
        /// Let it close its connection and finish; a panic inside it surfaces here.
        async fn leave(self) {
            let _ = self.release.send(());
            self.task.await.unwrap();
        }
    }

    fn meta(total_size: u64, start_chunk: u64) -> Meta {
        Meta { content_type: "file".into(), file_metadata: None, total_size, start_chunk }
    }

    // ── Signalling (pure) ────────────────────────────────────────────────────

    #[test]
    fn the_announcement_is_recognisable_distinct_from_sync_and_carries_only_the_address() {
        let ann = announce("192.168.1.20", 54321);
        assert!(is_announcement(&ann));
        assert!(!sync_tcp::is_sync_announcement(&ann), "a sync recipient must not take it");
        assert!(!is_announcement(&sync_tcp::announce("192.168.1.20", 1)));
        assert!(!is_announcement(&json!({})));
        let mut fields: Vec<&str> = ann.as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort_unstable();
        assert_eq!(fields, ["host", "port", "type"]);
    }

    #[test]
    fn the_data_address_comes_from_the_announcement_and_a_bad_port_is_refused() {
        assert_eq!(data_addr("127.0.0.1:1", &announce("192.168.1.20", 5000)).unwrap(), "192.168.1.20:5000");
        let err = data_addr("127.0.0.1:1", &json!({"type": ANNOUNCE_KIND, "port": 0})).unwrap_err();
        assert_eq!(err.to_string(), "The sender announced no usable data port.");
    }

    #[test]
    fn the_join_marker_names_the_tcp_transport_and_its_version() {
        // The exact value: a comparison of the helper with itself would pass
        // whatever it said.
        assert_eq!(
            recipient_join().to_string(),
            r#"{"localData":{"transport":"tcp","version":2},"role":"recipient","sessionId":"local"}"#
        );
        assert_eq!(
            recipient_join(),
            json!({"sessionId": "local", "role": "recipient", "localData": {"transport": "tcp", "version": 2}})
        );
        assert_eq!(join_marker(), json!({"transport": "tcp", "version": 2}));
        assert_eq!(DATA_VERSION, 2);
    }

    #[test]
    fn the_recipient_joins_with_the_marker_through_the_transport() {
        use nullseal_p2p_control::transport::ControlTransport;
        struct Recorder(std::sync::Mutex<Vec<(String, Value)>>);
        impl ControlTransport for Recorder {
            fn emit(&self, event: &str, payload: &Value) -> Result<()> {
                self.0.lock().unwrap().push((event.to_owned(), payload.clone()));
                Ok(())
            }
            fn is_alive(&self) -> bool {
                true
            }
        }
        let transport = Recorder(Default::default());
        assert!(transport.is_alive());
        join_as_recipient(&transport).unwrap();
        assert_eq!(*transport.0.lock().unwrap(), [("p2p:join".to_owned(), recipient_join())]);
    }

    #[test]
    fn only_a_recipient_that_sent_the_marker_is_supported() {
        let with = |marker: Value| json!({"generation": 1, "recipientLocalData": marker});
        let refusal = |both_ready: Value| check_recipient(&both_ready).unwrap_err().to_string();
        check_recipient(&with(join_marker())).unwrap();
        assert_eq!(refusal(json!({"generation": 1})), OLD_RECIPIENT, "no field at all");
        assert_eq!(refusal(with(Value::Null)), OLD_RECIPIENT, "a join without a marker");
        assert_eq!(refusal(with(json!({"transport": "udp", "version": DATA_VERSION}))), OLD_RECIPIENT);
        assert_eq!(refusal(with(json!({"transport": "tcp"}))), OLD_RECIPIENT, "no version");
        assert_eq!(refusal(with(json!({"transport": "tcp", "version": DATA_VERSION - 1}))), OLD_RECIPIENT, "an older version");
    }

    #[test]
    fn a_recipient_with_a_newer_data_transport_version_is_told_to_update_this_one() {
        let newer = json!({"recipientLocalData": {"transport": "tcp", "version": DATA_VERSION + 1}});
        let err = check_recipient(&newer).unwrap_err().to_string();
        assert_eq!(err, "The recipient runs a newer nullseal than this one. Update this one and try again.");
        assert_eq!(err, NEWER_RECIPIENT);
    }

    #[test]
    fn the_two_update_sentences_are_exact() {
        assert_eq!(
            OLD_RECIPIENT,
            "The recipient runs an older nullseal that does not support this local transfer. Update it and try again."
        );
        assert_eq!(
            OLD_SENDER,
            "The sender runs an older nullseal that does not support this local transfer. Update it and try again."
        );
    }

    #[test]
    fn the_error_texts_name_the_port_the_address_and_the_firewall() {
        assert!(accept_timeout_error(4242, 30).contains("inbound TCP 4242"));
        assert!(connect_error("10.0.0.2:9", "refused").contains("10.0.0.2:9: refused"));
        assert!(connect_timeout_error("10.0.0.2:9", 7).contains("within 7s"));
        assert!(wrong_password_error().starts_with("Wrong password"));
    }

    // ── Messages ─────────────────────────────────────────────────────────────

    #[test]
    fn every_message_round_trips() {
        for msg in [
            Msg::Need { from: 9 },
            Msg::Meta(Meta { content_type: "text".into(), file_metadata: Some(json!({"filename": "x"})), total_size: 5, start_chunk: 0 }),
            Msg::Chunk { index: 3, bytes: vec![1, 2, 3] },
            Msg::Chunk { index: 0, bytes: vec![] },
            Msg::Done,
            Msg::Reject,
            Msg::Keepalive,
            Msg::Refused { reason: "reserved Windows device name".into() },
            Msg::Refused { reason: String::new() },
            Msg::Refused { reason: "\u{e9}".repeat(crate::transfer::engine::MAX_PEER_REASON_BYTES / 2) },
        ] {
            assert_eq!(Msg::decode(&msg.encode()).unwrap(), msg);
        }
    }

    #[test]
    fn a_malformed_message_is_a_fatal_protocol_error() {
        for bad in [
            vec![],
            vec![0],
            vec![99, 1],
            vec![KIND_NEED, 1, 2],
            vec![KIND_CHUNK, 1, 2],
            vec![KIND_DONE, 0],
            vec![KIND_REJECT, 0],
            vec![KIND_KEEPALIVE, 0],
            [&[KIND_META][..], b"not json"].concat(),
            // A refusal that is not text, or longer than the limit, is malformed.
            vec![KIND_REFUSED, 0xff, 0xfe],
            // Not the padded size: a short, unpadded reason is malformed.
            [&[KIND_REFUSED][..], b"reserved Windows device name"].concat(),
            vec![KIND_REFUSED],
            [&[KIND_REFUSED][..], &vec![b'a'; crate::transfer::engine::MAX_PEER_REASON_BYTES + 1]].concat(),
        ] {
            let err = Msg::decode(&bad).unwrap_err();
            assert!(is_fatal(&err), "{bad:?} must be fatal, got {err}");
        }
    }

    #[test]
    fn the_total_chunk_count_rounds_up() {
        assert_eq!(meta(0, 0).total_chunks(), 0);
        assert_eq!(meta(1, 0).total_chunks(), 1);
        assert_eq!(meta(CS as u64, 0).total_chunks(), 1);
        assert_eq!(meta(CS as u64 + 1, 0).total_chunks(), 2);
    }

    // ── A refused name (task 160) ────────────────────────────────────────────

    const REASON: &str = "reserved Windows device name";

    /// Recipient options whose name check refuses every payload with `reason`.
    fn refusing(reason: &'static str) -> ReceiveOptions {
        let mut opts = fast_receive();
        opts.vet = Some(Box::new(move |_| {
            Err(crate::transfer::engine::NameRefusal::new(
                "bad",
                &crate::transfer::protocol::TransferError::UnsafePath { path: "bad".into(), reason: reason.into() },
            ))
        }));
        opts
    }

    fn the_refusal_the_recipient_shows() -> String {
        format!("Refused the received file name \"bad\": {REASON}. Nothing was written.")
    }

    #[tokio::test]
    async fn a_recipient_that_refuses_the_name_ends_the_sender_with_the_sentence_and_neither_retries() {
        // No chunk, one byte, and far more chunks than the socket buffers hold.
        for size in [0usize, 1, 300 * CS] {
            let (l, addr) = listener().await;
            let data = payload(size);
            let (_tx, mut rx) = unbounded_channel::<Value>();
            let (sent, got) = tokio::time::timeout(HANG_GUARD, async {
                tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), run_receive_with(&addr, refusing(REASON)))
            })
            .await
            .expect("a refusal must end both sides: a side that retried would hang here");
            let sent = sent.unwrap_err();
            assert!(is_fatal(&sent), "{size}: a refusal is not retried");
            assert_eq!(sent.to_string(), crate::transfer::engine::peer_refused_sentence(REASON), "{size}");
            let got = got.unwrap_err();
            assert!(is_fatal(&got), "{size}");
            assert_eq!(got.to_string(), the_refusal_the_recipient_shows(), "{size}");
        }
    }

    #[tokio::test]
    async fn a_recipient_that_accepts_the_name_is_served() {
        let (l, addr) = listener().await;
        let data = payload(2 * CS + 5);
        let (_tx, mut rx) = unbounded_channel::<Value>();
        let mut opts = fast_receive();
        opts.vet = Some(Box::new(|m: &Meta| {
            assert_eq!(m.file_metadata, Some(json!({"filename": "a.bin"})), "the check is given the details");
            Ok(())
        }));
        let (sent, got) = tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), run_receive_with(&addr, opts));
        sent.unwrap();
        assert_eq!(got.unwrap().bytes, data);
    }

    #[tokio::test]
    async fn the_recipient_says_so_before_it_reads_a_chunk_and_then_waits_for_the_sender_to_go() {
        let (l, addr) = listener().await;
        let recipient = tokio::spawn(async move { run_receive_with(&addr, refusing(REASON)).await });
        let mut sender = scripted_sender(&l).await;
        assert_eq!(sender.recv().await.unwrap(), Msg::Need { from: 0 });
        sender.send(&Msg::Meta(Meta { content_type: "file".into(), file_metadata: None, total_size: 3 * CS as u64, start_chunk: 0 })).await.unwrap();
        // The next thing the recipient writes is the refusal, with the reason alone.
        assert_eq!(sender.recv().await.unwrap(), Msg::Refused { reason: REASON.to_owned() });
        // It is still reading: chunks sent now are taken without a reset, and it ends only when we leave.
        for index in 0..3 {
            sender.send(&Msg::Chunk { index, bytes: vec![0; CS] }).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert!(!recipient.is_finished(), "it keeps reading until the sender leaves");
        drop(sender);
        let got = tokio::time::timeout(HANG_GUARD, recipient).await.expect("it ends once the connection closes").unwrap();
        assert_eq!(got.unwrap_err().to_string(), the_refusal_the_recipient_shows());
    }

    /// What the sender, waiting for the confirmation of a payload it has sent, makes of
    /// the recipient's last words and its departure from the relay arriving together.
    async fn the_sender_after(last_words: Option<Msg>, leave_the_relay: bool) -> Result<()> {
        the_sender_after_draining(last_words, leave_the_relay, fast_send(None).drain).await
    }

    /// [`the_sender_after`] with the bound on the read after the departure (`drain`) chosen.
    async fn the_sender_after_draining(last_words: Option<Msg>, leave_the_relay: bool, drain: Duration) -> Result<()> {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (gone_tx, mut gone_rx) = unbounded_channel::<Value>();
        let (_complete_tx, mut complete_rx) = unbounded_channel::<Value>();
        let (the_job, mut opts) = (job(&data), fast_send(None));
        opts.drain = drain;
        let mut signals = SenderSignals { complete: &mut complete_rx, peer_gone: &mut gone_rx };
        let sender = send(&l, PW, &the_job, &opts, &mut signals);
        let recipient = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            assert_eq!(wire.recv().await.unwrap().encode()[0], KIND_META);
            assert_eq!(wire.recv().await.unwrap().encode()[0], KIND_CHUNK);
            if let Some(msg) = last_words {
                wire.send(&msg).await.unwrap();
            }
            if leave_the_relay {
                gone_tx.send(json!({"role": "recipient"})).unwrap();
            }
            wire // held open until the sender is done
        };
        let (result, _wire) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(sender, recipient) }).await.expect("the sender ends");
        result
    }

    #[tokio::test]
    async fn a_refusal_that_arrives_with_the_departure_is_not_taken_for_success() {
        let refused = the_sender_after(Some(Msg::Refused { reason: REASON.to_owned() }), true).await.unwrap_err();
        assert!(is_fatal(&refused));
        assert_eq!(refused.to_string(), crate::transfer::engine::peer_refused_sentence(REASON));
        // Without the departure, the refusal is the read that ends the wait.
        let refused = the_sender_after(Some(Msg::Refused { reason: REASON.to_owned() }), false).await.unwrap_err();
        assert_eq!(refused.to_string(), crate::transfer::engine::peer_refused_sentence(REASON));
    }

    /// Task 166: the recipient's sealed `Done` is the success, with or without its departure from the
    /// relay; a departure that says nothing on the connection is no longer one (it was): it ends
    /// unconfirmed, fatally, once the read in progress had `drain` to deliver a `Done`.
    // ── "Done" means saved (task 166, item 7) ───────────────────────────────

    /// Short limits so that a save is longer than the sender's idle limit: the sender waits for `Done`
    /// under fifteen seconds of silence (task 245: a key derivation in a debug build under load can take several seconds), the
    /// recipient says "still saving" every half second. (The recipient's own idle limit stays long.)
    fn save_opts() -> (SendOptions, ReceiveOptions) {
        let mut send = fast_send(None);
        send.idle = Duration::from_secs(15);
        let mut recv = fast_receive();
        recv.keepalive = Duration::from_millis(500);
        (send, recv)
    }

    /// A save well past the sender's idle limit of [`save_opts`].
    const LONG_SAVE: Duration = Duration::from_secs(20);

    /// A real recipient that receives, saves for `save` and says `Done`, against a real sender, over a
    /// recording proxy. Returns the sender's result and everything the recipient wrote.
    async fn save_then_done(save: Duration, succeed: bool) -> (Result<()>, Vec<u8>) {
        let (l, target) = listener().await;
        let tapped = tap::tapped(target).await;
        let data = payload(CS * 2);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (_gone_tx, mut gone) = unbounded_channel::<Value>();
        let (send_opts, recv_opts) = save_opts();
        let addr = tapped.addr.clone();
        let recipient = async {
            let (received, mut confirm) = receive_unconfirmed(&addr, PW, &recv_opts, &mut gone).await.unwrap();
            assert_eq!(received.bytes, data);
            let saved = confirm.while_working(move || { std::thread::sleep(save); succeed }).await;
            if saved {
                confirm.done().await;
            }
            // (a failed save drops the connection without a Done)
        };
        let (sent, ()) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send_opts(&l, &data, send_opts, &mut rx), recipient) }).await.expect("no hang");
        tapped.settle().await;
        (sent, tapped.up())
    }

    async fn run_send_opts(l: &TcpListener, data: &[u8], opts: SendOptions, rx: &mut UnboundedReceiver<Value>) -> Result<()> {
        run_send_job(l, &job(data), opts, rx).await
    }

    /// A save that takes longer than the sender's idle limit (20 s against 15 s) still ends in
    /// "complete": the sealed keepalives keep the sender's wait alive, and `Done` follows the save.
    #[tokio::test]
    async fn a_save_longer_than_the_senders_idle_limit_still_ends_complete_under_sealed_keepalives() {
        let (sent, up) = save_then_done(LONG_SAVE, true).await;
        sent.expect("Done after the save is the confirmation");
        // Only the key-agreement hello is in the clear; every later frame, keepalives included, is sealed.
        tap::assert_only_the_handshake_is_unsealed("recipient to sender", &up);
        let frames = tap::frames(&up).len();
        assert!(frames >= 2 + 8, "the hello, Need, many keepalives and Done: {frames} frames");
    }

    /// A save that fails sends no `Done`: the sender, whose recipient is silent after the connection
    /// closes, ends unconfirmed (never complete).
    #[tokio::test]
    async fn a_failed_save_sends_no_done_and_the_sender_ends_unconfirmed() {
        let (sent, _up) = save_then_done(Duration::from_millis(100), false).await;
        assert_eq!(sent.unwrap_err().to_string(), unconfirmed_error());
    }

    /// Without keepalives the same long save outlasts the idle limit: the sender ends unconfirmed. (It
    /// is what the keepalives are for.)
    #[tokio::test]
    async fn a_silent_save_longer_than_the_idle_limit_ends_the_sender_unconfirmed() {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (send_opts, _) = save_opts();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            for _ in 0..2 {
                wire.recv().await.unwrap();
            }
            tokio::time::sleep(LONG_SAVE).await;
            let _ = wire.send(&Msg::Done).await;
        };
        let (sent, ()) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send_opts(&l, &data, send_opts, &mut rx), script) }).await.expect("no hang");
        assert_eq!(sent.unwrap_err().to_string(), unconfirmed_error());
    }

    /// A keepalive is read as nothing only by the sender's final read (waiting for `Done`): its next message
    /// is the one after it. Anywhere else the reader hands it back as the unexpected message it is. It is
    /// sealed like every other frame (its plaintext is one byte, a kind).
    #[tokio::test]
    async fn a_keepalive_is_swallowed_only_by_the_final_read_and_carries_no_content() {
        let (l, addr) = listener().await;
        let (recipient, sender) = tokio::join!(scripted_recipient(&addr), scripted_sender(&l));
        let (mut recipient, _) = recipient;
        let mut sender = sender;
        assert_eq!(Msg::Keepalive.encode(), vec![KIND_KEEPALIVE]);
        recipient.send(&Msg::Keepalive).await.unwrap();
        assert_eq!(sender.recv().await.unwrap(), Msg::Keepalive, "any other read hands it back");
        recipient.send(&Msg::Keepalive).await.unwrap();
        recipient.send(&Msg::Keepalive).await.unwrap();
        recipient.send(&Msg::Done).await.unwrap();
        assert_eq!(sender.recv_while_waiting_for_done().await.unwrap(), Msg::Done);
    }

    /// N2: a keepalive straight after the hello, where the sender expects the recipient's `Need`, is
    /// refused like any unexpected message (the fatal out-of-order error).
    #[tokio::test]
    async fn a_keepalive_in_place_of_the_resume_request_is_refused() {
        let (l, addr) = listener().await;
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Keepalive).await.unwrap();
            wire
        };
        let data = payload(CS);
        let (sent, _wire) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script) }).await.expect("no hang");
        let err = sent.unwrap_err();
        assert_eq!(err.to_string(), out_of_order().to_string());
        assert!(is_fatal(&err));
    }

    /// N2: a keepalive while the sender is still writing chunks is refused too (it is caught by the check
    /// the sender makes before each chunk for a refusal in flight).
    #[tokio::test]
    async fn a_keepalive_during_the_chunk_phase_is_refused() {
        let (l, addr) = listener().await;
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            wire.send(&Msg::Keepalive).await.unwrap();
            wire
        };
        let data = payload(CS * 40);
        let (sent, _wire) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script) }).await.expect("no hang");
        let err = sent.unwrap_err();
        assert_eq!(err.to_string(), out_of_order().to_string());
        assert!(is_fatal(&err));
    }

    /// N2: the recipient takes no keepalive either (from a sender, before the details and between chunks).
    #[tokio::test]
    async fn a_recipient_refuses_a_keepalive_from_the_sender() {
        for after_the_details in [false, true] {
            let (l, addr) = listener().await;
            let script = async {
                let mut wire = scripted_sender(&l).await;
                assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
                if after_the_details {
                    wire.send(&Msg::Meta(meta(CS as u64 * 2, 0))).await.unwrap();
                }
                wire.send(&Msg::Keepalive).await.unwrap();
                wire
            };
            let (got, _wire) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_receive(&addr, PW), script) }).await.expect("no hang");
            let err = got.unwrap_err();
            assert_eq!(err.to_string(), out_of_order().to_string(), "after the details: {after_the_details}");
            assert!(is_fatal(&err));
        }
    }

    /// N4: a panic in the save is raised again as it was (its own message), and no `Done` was sent.
    #[tokio::test]
    async fn a_panic_in_the_save_is_raised_again_with_its_own_message_and_sends_no_done() {
        let (l, target) = listener().await;
        let tapped = tap::tapped(target).await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (send_opts, _) = save_opts();
        let addr = tapped.addr.clone();
        let recipient = tokio::spawn(async move {
            let (_gone_tx, mut gone) = unbounded_channel::<Value>();
            // Task 245: the frame count below is exact, so no keepalive may race the panic hook (with
            // RUST_BACKTRACE=1 the hook takes 150-250 ms, and a 50 ms keepalive added 3-4 frames).
            let mut quiet = fast_receive();
            quiet.keepalive = Duration::from_secs(60);
            let (_, mut confirm) = receive_unconfirmed(&addr, PW, &quiet, &mut gone).await.unwrap();
            confirm.while_working(|| -> u8 { panic!("the save broke in its own way") }).await
        });
        let (sent, joined) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send_opts(&l, &data, send_opts, &mut rx), recipient) }).await.expect("no hang");
        let panic = joined.unwrap_err().into_panic();
        assert_eq!(panic.downcast_ref::<&str>().copied(), Some("the save broke in its own way"));
        assert_eq!(sent.unwrap_err().to_string(), unconfirmed_error(), "no Done: unconfirmed");
        tapped.settle().await;
        let after_need = tap::frames(&tapped.up()).len();
        assert_eq!(after_need, 2, "only the hello and the Need went up: no Done");
    }

    /// N1: three ends of the same relay word, three sentences: nothing written, some written (a drop in
    /// the middle), everything written.
    #[tokio::test]
    async fn the_relays_complete_is_answered_by_what_was_actually_sent_nothing_some_or_all() {
        // Nothing: no connection ever.
        let (l, _addr) = listener().await;
        let (tx, mut rx) = unbounded_channel::<Value>();
        tx.send(json!({"role": "recipient"})).unwrap();
        let none = tokio::time::timeout(HANG_GUARD, run_send(&l, &payload(CS), fast_send(None), &mut rx)).await.expect("no hang");
        assert_eq!(none.unwrap_err().to_string(), nothing_sent_unconfirmed_error());

        // Some: the connection is cut after chunk 0 of 3 and the recipient does not come back; core says done.
        let (l, addr) = listener().await;
        let (tx, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            wire.recv().await.unwrap();
            wire.recv().await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            tx.send(json!({"role": "recipient"})).unwrap();
        };
        let mut opts = fast_send(Some(CS as u64));
        opts.reaccept = Duration::from_secs(30);
        let data = payload(CS * 3);
        let (some, ()) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send(&l, &data, opts, &mut rx), script) }).await.expect("no hang");
        assert_eq!(some.unwrap_err().to_string(), partly_sent_unconfirmed_error());

        // All: the existing late-complete case.
        assert_ne!(unconfirmed_error(), partly_sent_unconfirmed_error());
        assert_ne!(nothing_sent_unconfirmed_error(), partly_sent_unconfirmed_error());
        assert!(partly_sent_unconfirmed_error().contains("before everything was sent"));
    }

    /// Review 166a, item 5: the sentences carry the contract's meaning and no seconds.
    #[test]
    fn the_local_unconfirmed_sentences_say_what_happened_without_a_number_of_seconds() {
        assert_eq!(unconfirmed_error(), crate::commands::share::UNCONFIRMED, "the contract's meaning, as the online sender and the web say it");
        assert!(!unconfirmed_error().contains("within") && !unconfirmed_error().chars().any(|c| c.is_ascii_digit()));
        let none = nothing_sent_unconfirmed_error();
        assert!(none.contains("before anything was sent") && !none.contains("after the last chunk"), "{none}");
        assert!(!none.chars().any(|c| c.is_ascii_digit()));
    }

    #[tokio::test]
    async fn a_done_is_success_and_a_silent_departure_is_unconfirmed() {
        the_sender_after(Some(Msg::Done), true).await.unwrap();
        the_sender_after(Some(Msg::Done), false).await.unwrap();
        let drain = Duration::from_millis(200);
        let silent = the_sender_after_draining(None, true, drain).await.unwrap_err();
        assert_eq!(silent.to_string(), unconfirmed_error());
        assert!(is_fatal(&silent), "the recipient is gone: nothing can still confirm it, so no retry");
    }

    #[tokio::test]
    async fn a_message_that_is_not_a_refusal_in_the_middle_of_the_chunks_is_out_of_order() {
        let (l, addr) = listener().await;
        let data = payload(4 * CS);
        let (_tx, mut rx) = unbounded_channel::<Value>();
        let recipient = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            assert_eq!(wire.recv().await.unwrap().encode()[0], KIND_META);
            wire.send(&Msg::Done).await.unwrap(); // not allowed before the chunks
            wire
        };
        let (sent, _wire) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), recipient) })
            .await
            .unwrap();
        let sent = sent.unwrap_err();
        assert!(is_fatal(&sent));
        assert_eq!(sent.to_string(), out_of_order().to_string());
    }

    #[tokio::test]
    async fn the_wire_sees_a_message_that_is_waiting_buffered_or_on_the_socket_and_not_a_close() {
        let (l, addr) = listener().await;
        let recipient = tokio::spawn(async move {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 1 }).await.unwrap();
            wire.send(&Msg::Need { from: 2 }).await.unwrap();
            wire
        });
        let mut sender = scripted_sender(&l).await;
        let wire = recipient.await.unwrap();
        assert_eq!(sender.has_incoming().await, true, "on the socket");
        // Reading one frame buffers the whole of what had arrived, so the second is in the buffer.
        assert_eq!(sender.recv().await.unwrap(), Msg::Need { from: 1 });
        assert_eq!(sender.has_incoming().await, true, "already buffered");
        assert_eq!(sender.recv().await.unwrap(), Msg::Need { from: 2 });
        assert_eq!(sender.has_incoming().await, false, "nothing waiting");
        drop(wire);
        assert_eq!(sender.has_incoming().await, false, "a closed connection is not a message");
    }

    #[tokio::test]
    async fn a_frame_cut_off_in_the_middle_of_the_chunks_is_a_dropped_connection_not_a_refusal() {
        let (l, addr) = listener().await;
        let data = payload(4 * CS);
        let (_tx, mut rx) = unbounded_channel::<Value>();
        let recipient = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            assert_eq!(wire.recv().await.unwrap().encode()[0], KIND_META);
            // A length prefix that promises nine bytes, then the connection closes.
            wire.write.write_all(&[0, 0, 0, 9, 1]).await.unwrap();
            wire.shutdown().await;
        };
        let mut opts = fast_send(None);
        opts.reaccept = Duration::from_millis(300);
        let (sent, ()) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send(&l, &data, opts, &mut rx), recipient) }).await.unwrap();
        let sent = sent.unwrap_err().to_string();
        assert!(sent.contains("did not reconnect") && !sent.contains("refused"), "{sent}");
    }

    /// The content type is the sender's text: the recipient's verbose line shows it escaped.
    #[tokio::test]
    async fn the_content_type_the_sender_names_is_shown_escaped_in_the_recipients_verbose_line() {
        let (l, addr) = listener().await;
        let data = payload(3);
        let (_tx, mut rx) = unbounded_channel::<Value>();
        let hostile = SendJob { bytes: &data, content_type: "te\u{1b}[2Jxt", file_metadata: None };
        let _ = crate::commands::log::take_captured();
        let (sent, got) = tokio::join!(run_send_job(&l, &hostile, fast_send(None), &mut rx), run_receive(&addr, PW));
        sent.unwrap();
        got.unwrap();
        let text = crate::commands::log::take_captured().join("\n");
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("metadata received (te\\u{1b}[2Jxt,"), "{text}");
    }

    // ── The retry budget ─────────────────────────────────────────────────────

    #[test]
    fn the_retry_budget_runs_out_after_max_retries_and_resets_on_progress() {
        let mut retry = Retry::new(3, &[10, 20]);
        retry.connected();
        retry.progress(); // nothing to reset yet: a no-op
        assert_eq!(retry.failed(), Some(10));
        assert_eq!(retry.failed(), Some(20));
        assert_eq!(retry.attempts(), 2);
        retry.progress();
        assert_eq!(retry.attempts(), 0, "progress after a reconnect starts the budget afresh");
        assert_eq!(retry.failed(), Some(10));
        assert_eq!(retry.failed(), Some(20));
        assert_eq!(retry.failed(), Some(20));
        assert_eq!(retry.failed(), None, "the fourth failure in a row exhausts three retries");
    }

    // ── The data connection, end to end (real sockets, real sealing) ─────────

    #[tokio::test]
    async fn a_payload_arrives_intact_with_its_details_over_one_tcp_connection() {
        let (l, addr) = listener().await;
        let data = payload(CS * 3 + 123);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (sent, got) = tokio::join!(
            run_send(&l, &data, fast_send(None), &mut rx),
            run_receive(&addr, PW),
        );
        sent.unwrap();
        assert_eq!(
            got.unwrap(),
            Received { bytes: data, content_type: "file".into(), file_metadata: Some(json!({"filename": "a.bin"})) }
        );
    }

    #[tokio::test]
    async fn an_empty_payload_and_a_one_byte_payload_transfer() {
        for len in [0usize, 1] {
            let (l, addr) = listener().await;
            let data = payload(len);
            let (_keep, mut rx) = unbounded_channel::<Value>();
            let job = SendJob { bytes: &data, content_type: "text", file_metadata: None };
            let (sent, got) = tokio::join!(
                run_send_job(&l, &job, fast_send(None), &mut rx),
                run_receive(&addr, PW),
            );
            sent.unwrap();
            let got = got.unwrap();
            assert_eq!(got.bytes, data);
            assert_eq!((got.content_type.as_str(), got.file_metadata), ("text", None));
        }
    }

    #[tokio::test]
    async fn a_dropped_connection_resumes_and_the_bytes_equal_the_bytes_sent() {
        let (l, addr) = listener().await;
        let data = payload(CS * 8 - 5);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        // Drop after two chunks' worth of bytes; the same receiver reconnects.
        let (sent, got) = tokio::join!(
            run_send(&l, &data, fast_send(Some(2 * CS as u64)), &mut rx),
            run_receive(&addr, PW),
        );
        sent.unwrap();
        assert_eq!(got.unwrap().bytes, data);
    }

    /// Replaces the old binary-level integration test (task 171): a real sender and a
    /// real receiver over real 127.0.0.1 TCP, a recording proxy between them that
    /// accepts every connection, the sender's `drop_after_bytes` seam cutting the first
    /// one mid-transfer. The same receiver reconnects; the bytes are identical; the
    /// second connection carries only the chunks after the resume point (N > 0) under
    /// a different key-agreement hello.
    #[tokio::test]
    async fn a_cut_connection_is_resumed_by_the_same_receiver_from_a_chunk_after_zero_under_a_fresh_key() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (l, target) = listener().await;
        let total_chunks = 8usize;
        let data = payload(CS * total_chunks);
        let (_keep, mut rx) = unbounded_channel::<Value>();

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap().to_string();
        let downs: Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = downs.clone();
        let accepting = tokio::spawn(async move {
            for _ in 0..2 {
                let (client, _) = proxy.accept().await.unwrap();
                let server = TcpStream::connect(&target).await.unwrap();
                let down = Arc::new(Mutex::new(Vec::new()));
                recorded.lock().unwrap().push(down.clone());
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(n) = client_read.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let _ = server_write.write_all(&buf[..n]).await;
                    }
                    let _ = server_write.shutdown().await;
                });
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(n) = server_read.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        down.lock().unwrap().extend_from_slice(&buf[..n]);
                        let _ = client_write.write_all(&buf[..n]).await;
                    }
                    let _ = client_write.shutdown().await;
                });
            }
        });

        // Under the hang guard (task 166, item 8): a seam that never fires leaves a single connection,
        // and the proxy's second `accept` would wait for ever. The joins, and the accept loop below,
        // are bounded, so that mutant fails on the assertions (`one cut, one reconnect`) instead.
        let (sent, got) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(
                run_send(&l, &data, fast_send(Some(2 * CS as u64)), &mut rx),
                run_receive(&proxy_addr, PW),
            )
        })
        .await
        .expect("no hang");
        sent.unwrap();
        assert_eq!(got.unwrap().bytes, data);
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Both connections were accepted if the cut happened; if the proxy still waits for the second
        // (the cut never came) it is stopped here, and the connection count below says why.
        accepting.abort();
        let _ = tokio::time::timeout(HANG_GUARD, accepting).await.expect("the accept loop ends");

        let downs: Vec<Vec<u8>> = downs.lock().unwrap().iter().map(|d| d.lock().unwrap().clone()).collect();
        assert_eq!(downs.len(), 2, "one cut, one reconnect");
        let (first, second) = (tap::frames(&downs[0]), tap::frames(&downs[1]));
        // Frame 0 is the key-agreement hello, frame 1 the sealed details, the rest chunks.
        let (sent_first, sent_second) = (first.len() - 2, second.len() - 2);
        assert!(sent_first < total_chunks, "the first connection was cut mid-transfer: {sent_first} chunks");
        assert!(sent_second < total_chunks, "the second connection resumed from a chunk after zero: it carried {sent_second}");
        let resumed_from = total_chunks - sent_second;
        assert!(resumed_from > 0 && resumed_from <= sent_first, "resumed from chunk {resumed_from}, having been sent {sent_first}");
        // A new connection is a new key: the salts of the two hellos differ (as in
        // `the_sender_resumes_from_the_chunk_the_recipient_names_under_a_fresh_key`), not just the bytes.
        let salt_of = |hello: &[u8]| -> String {
            let hello: Value = serde_json::from_slice(hello).expect("the first message is the hello");
            hello["streamEncryptionMetadata"]["salt"].as_str().expect("the hello announces a salt").to_owned()
        };
        assert_ne!(salt_of(first[0]), salt_of(second[0]), "a new connection is a new key");
    }

    #[tokio::test]
    async fn the_sender_resumes_from_the_chunk_the_recipient_names_under_a_fresh_key() {
        let (l, addr) = listener().await;
        let data = payload(CS * 6);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            // Connection 1: ask for everything, take two chunks, then the test
            // hook drops the connection.
            let (mut first, salt_one) = scripted_recipient(&addr).await;
            first.send(&Msg::Need { from: 0 }).await.unwrap();
            assert_eq!(first.recv().await.unwrap(), Msg::Meta(Meta { content_type: "file".into(), file_metadata: Some(json!({"filename": "a.bin"})), total_size: data.len() as u64, start_chunk: 0 }));
            for want in 0..2u64 {
                let expected = Msg::Chunk { index: want, bytes: data[want as usize * CS..(want as usize + 1) * CS].to_vec() };
                assert_eq!(first.recv().await.unwrap(), expected);
            }
            let dropped = first.recv().await.unwrap_err();
            assert!(!is_fatal(&dropped), "a closed connection is retried, not fatal: {dropped}");

            // Connection 2: name chunk 2. The sender must start exactly there.
            let (mut second, salt_two) = scripted_recipient(&addr).await;
            second.send(&Msg::Need { from: 2 }).await.unwrap();
            assert_eq!(second.recv().await.unwrap(), Msg::Meta(Meta { content_type: "file".into(), file_metadata: Some(json!({"filename": "a.bin"})), total_size: data.len() as u64, start_chunk: 2 }));
            for want in 2..6u64 {
                // Exactly the chunk named, not chunk zero.
                let expected = Msg::Chunk { index: want, bytes: data[want as usize * CS..(want as usize + 1) * CS].to_vec() };
                assert_eq!(second.recv().await.unwrap(), expected);
            }
            second.send(&Msg::Done).await.unwrap();
            // A new connection is a new key: the salt (and so the AES key) differs,
            // which is what keeps a nonce from ever repeating under one key.
            assert_ne!(salt_one, salt_two);
        };
        let (sent, ()) = tokio::join!(run_send(&l, &data, fast_send(Some(2 * CS as u64)), &mut rx), script);
        sent.unwrap();
    }

    #[tokio::test]
    async fn a_wrong_password_ends_both_sides_at_once_without_a_retry() {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        // A retry would leave the sender waiting for a reconnect for its accept limits, which are
        // raised far above HANG_GUARD here: a side that retried trips the guard instead of
        // passing. (A bound on elapsed time shorter than the guard would fail under a heavy load,
        // where four key derivations alone can take longer than 30 s.)
        let mut opts = fast_send(None);
        opts.first_accept = Duration::from_secs(600);
        opts.reaccept = Duration::from_secs(600);
        opts.idle = Duration::from_secs(600);
        let (sent, got) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(run_send(&l, &data, opts, &mut rx), run_receive(&addr, "a-different-password"))
        })
        .await
        .expect("fatal, so no backoff and no retries");
        assert_eq!(sent.unwrap_err().to_string(), wrong_password_error());
        assert_eq!(got.unwrap_err().to_string(), wrong_password_error());
    }

    #[tokio::test]
    async fn the_first_unseal_failure_poisons_the_wire() {
        let (l, addr) = listener().await;
        let sender = async {
            let mut wire = scripted_sender(&l).await;
            wire.send(&Msg::Done).await.unwrap();
        };
        let recipient = async {
            let stream = TcpStream::connect(&addr).await.unwrap();
            let mut sealer = Sealer::new("not-the-password");
            let handshaken = sync_tcp::handshake(stream, &sealer, &PROTO).await.unwrap();
            let unsealer = sealer.unsealer_for(&handshaken.3, "not-the-password").unwrap();
            let mut wire = LocalWire::new(handshaken, sealer, unsealer, Duration::from_secs(60));
            let first = wire.recv().await.unwrap_err();
            assert_eq!(first.to_string(), wrong_password_error());
            assert!(is_fatal(&first));
            let second = wire.recv().await.unwrap_err();
            assert_eq!(second.to_string(), wrong_password_error(), "poisoned: it does not read again");
        };
        tokio::join!(sender, recipient);
    }

    #[tokio::test]
    async fn a_replayed_sealed_message_is_fatal_and_poisons_the_wire() {
        // Task 179: the connection's sealed messages open in order only; the same message twice is
        // not what its sender sent, and it ends the transfer instead of taking the reconnect path.
        let (l, addr) = listener().await;
        let sender = async {
            let mut wire = scripted_sender(&l).await;
            let sealed = wire.sealer.seal(&Msg::Done.encode()).unwrap();
            for _ in 0..2 {
                sync_tcp::write_sealed_for(&mut wire.write, &sealed, &PROTO).await.unwrap();
            }
            wire
        };
        let recipient = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            assert_eq!(wire.recv().await.unwrap(), Msg::Done);
            let err = wire.recv().await.unwrap_err();
            assert!(is_fatal(&err), "{err}");
            assert!(err.to_string().contains("expected frame 1, got frame 0"), "{err}");
            assert!(wire.poisoned);
            let again = wire.recv().await.unwrap_err();
            assert_eq!(again.to_string(), err.to_string(), "poisoned: the same reason, nothing more is read");
        };
        let (_sender, ()) = tokio::join!(sender, recipient);
    }

    #[tokio::test]
    async fn a_stray_connection_with_another_magic_does_not_take_the_recipients_slot() {
        let (l, addr) = listener().await;
        let data = payload(CS + 1);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let stray = async {
            // A `--sync --local` recipient (or a scanner) on the data port: the
            // handshake carries the sync magic, so it is dropped and ignored.
            let stream = TcpStream::connect(&addr).await.unwrap();
            let sealer = Sealer::new(PW);
            let outcome = sync_tcp::handshake(stream, &sealer, &sync_tcp::SYNC_PROTO).await;
            assert!(outcome.is_err(), "the sender's local hello is not a sync hello");
            let mut junk = TcpStream::connect(&addr).await.unwrap();
            junk.write_all(&[0, 0, 0, 3, b'a', b'b', b'c']).await.unwrap();
        };
        let (sent, got, ()) = tokio::join!(
            run_send(&l, &data, fast_send(None), &mut rx),
            async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                run_receive(&addr, PW).await
            },
            stray,
        );
        sent.unwrap();
        assert_eq!(got.unwrap().bytes, data);
    }

    #[tokio::test]
    async fn a_recipient_that_reaches_a_sync_sender_is_refused_by_its_magic() {
        let (l, addr) = listener().await;
        // A sync sender that keeps listening until a peer of its own kind connects:
        // no wall-clock budget to run out while this thread derives keys.
        let sync_sender = tokio::spawn(async move {
            let mut sealer = Sealer::new(PW);
            sync_tcp::accept_handshaken(&l, &mut sealer, PW, Duration::from_secs(600), sync_tcp::HELLO_LIMIT, &sync_tcp::SYNC_PROTO)
                .await
                .unwrap()
                .is_some()
        });
        let got = run_receive(&addr, PW).await;
        assert_eq!(got.unwrap_err().to_string(), "the peer on the local data port is not a NullSeal local peer");

        // A sync peer is what that listener serves: it ends the sender's wait.
        let stream = TcpStream::connect(&addr).await.unwrap();
        let sealer = Sealer::new(PW);
        sync_tcp::handshake(stream, &sealer, &sync_tcp::SYNC_PROTO).await.unwrap();
        assert!(sync_sender.await.unwrap());
    }

    // ── The sender against a recipient that misbehaves ───────────────────────

    #[tokio::test]
    async fn a_first_message_that_is_not_a_resume_request_is_fatal() {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Done).await.unwrap();
        };
        let (sent, ()) = tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script);
        assert!(sent.unwrap_err().to_string().contains("out of order"));
    }

    #[tokio::test]
    async fn a_message_other_than_done_after_the_last_chunk_is_fatal() {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            wire.recv().await.unwrap(); // the details
            wire.recv().await.unwrap(); // the only chunk
            wire.send(&Msg::Need { from: 0 }).await.unwrap(); // not a Done
        };
        let (sent, ()) = tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script);
        assert!(sent.unwrap_err().to_string().contains("out of order"));
    }

    #[tokio::test]
    async fn a_peer_whose_key_agreement_parameters_are_unusable_is_refused() {
        let (l, addr) = listener().await;
        let hello = json!({
            "magic": DATA_MAGIC,
            "version": DATA_VERSION,
            "streamEncryptionMetadata": {
                "algorithm": "AES-GCM", "kdf": "PBKDF2", "iterations": 250_000,
                "salt": "!!not base64!!", "baseIv": "AAAAAAAAAAAAAAAA", "chunkSize": CS,
                "totalChunks": 0, "totalPlaintextSize": 0
            }
        });
        let peer = async {
            let (mut stream, _) = l.accept().await.unwrap();
            let bytes = serde_json::to_vec(&hello).unwrap();
            stream.write_all(&(bytes.len() as u32).to_be_bytes()).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let (_, got) = tokio::join!(peer, run_receive(&addr, PW));
        assert!(got.unwrap_err().to_string().contains("failed to init the transfer decryptor"));
    }

    #[tokio::test]
    async fn a_resume_request_beyond_the_end_is_fatal() {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 99 }).await.unwrap();
        };
        let (sent, ()) = tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script);
        assert!(sent.unwrap_err().to_string().contains("beyond the end"));
    }

    #[tokio::test]
    async fn a_malformed_first_message_is_fatal_but_not_a_wrong_password() {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            // Sealed correctly, but a Need with a body of the wrong length.
            let sealed = wire.sealer.seal(&[KIND_NEED, 1, 2]).unwrap();
            sync_tcp::write_sealed_for(&mut wire.write, &sealed, &PROTO).await.unwrap();
        };
        let (sent, ()) = tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script);
        assert!(sent.unwrap_err().to_string().contains("malformed"));
    }

    /// Task 166: the relay's `complete` is core's word, not the recipient's confirmation. A recipient
    /// whose `complete` arrives with its connection closed and no `Done` leaves the sender unconfirmed
    /// (it was `Ok` before): the sealed `Done` is the one success.
    #[tokio::test]
    async fn the_recipients_complete_over_signalling_without_its_done_is_not_a_success() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (tx, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            for _ in 0..3 {
                wire.recv().await.unwrap(); // the details and both chunks
            }
            tx.send(json!({"role": "recipient"})).unwrap();
            // ... and the connection closes without a Done.
        };
        let (sent, ()) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script) })
            .await
            .expect("no hang");
        let err = sent.unwrap_err();
        assert_eq!(err.to_string(), unconfirmed_error());
        assert!(is_fatal(&err), "the recipient is gone: nothing can still confirm it");
    }

    /// The same `complete`, with the recipient's `Done` still in flight on the open connection: the
    /// `Done` is the confirmation, and the sender, which read the relay's word first, still takes it.
    #[tokio::test]
    async fn the_recipients_done_that_is_still_in_flight_when_the_relay_says_complete_is_the_confirmation() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (tx, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            for _ in 0..3 {
                wire.recv().await.unwrap();
            }
            tx.send(json!({"role": "recipient"})).unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            wire.send(&Msg::Done).await.unwrap();
            wire
        };
        let (sent, _wire) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script) })
            .await
            .expect("no hang");
        sent.expect("the recipient's own Done, read after core's word, is the confirmation");
    }

    /// The `complete` of a recipient that refuses is not a confirmation either: its refusal, which is in
    /// flight, is what ends the transfer.
    #[tokio::test]
    async fn a_refusal_in_flight_when_the_relay_says_complete_is_a_refusal_not_a_success() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (tx, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            for _ in 0..3 {
                wire.recv().await.unwrap();
            }
            tx.send(json!({"role": "recipient"})).unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            wire.send(&Msg::Refused { reason: "windows drive prefix".into() }).await.unwrap();
            wire
        };
        let (sent, _wire) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script) })
            .await
            .expect("no hang");
        assert_eq!(sent.unwrap_err().to_string(), crate::transfer::engine::peer_refused_sentence("windows drive prefix"));
    }

    #[tokio::test]
    async fn a_recipient_that_never_returns_after_a_drop_ends_the_transfer_after_the_retries() {
        let (l, addr) = listener().await;
        let data = payload(CS * 3);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            wire.recv().await.unwrap();
            // gone, and never reconnects (the hook dropped it after chunk 0)
        };
        let mut opts = fast_send(Some(CS as u64));
        opts.reaccept = Duration::from_millis(200);
        let (sent, ()) = tokio::join!(run_send(&l, &data, opts, &mut rx), script);
        assert_eq!(sent.unwrap_err().to_string(), "The recipient did not reconnect after 3 retries.");
    }

    #[tokio::test]
    async fn a_recipient_that_keeps_dropping_exhausts_the_retry_budget() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let script = async {
            for _ in 0..4 {
                let (_wire, _) = scripted_recipient(&addr).await; // drops before its Need
            }
        };
        let (sent, ()) = tokio::join!(run_send(&l, &data, fast_send(None), &mut rx), script);
        assert!(sent.unwrap_err().to_string().starts_with("Transfer failed after 3 retries"));
    }

    #[tokio::test]
    async fn no_recipient_at_all_is_a_timeout_that_names_the_port() {
        let (l, _addr) = listener().await;
        let port = l.local_addr().unwrap().port();
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let mut opts = fast_send(None);
        opts.first_accept = Duration::from_millis(150);
        let err = run_send(&l, &data, opts, &mut rx).await.unwrap_err();
        assert_eq!(err.to_string(), accept_timeout_error(port, 0));
    }

    /// Task 166: a `complete` with no connection to read a `Done` from ends the wait, unconfirmed.
    #[tokio::test]
    async fn a_complete_that_arrives_while_waiting_for_a_connection_ends_the_wait_unconfirmed() {
        let (l, _addr) = listener().await;
        let data = payload(CS);
        let (tx, mut rx) = unbounded_channel::<Value>();
        tx.send(json!({"role": "recipient"})).unwrap();
        let sent = tokio::time::timeout(HANG_GUARD, run_send(&l, &data, fast_send(None), &mut rx)).await.expect("no hang");
        assert_eq!(sent.unwrap_err().to_string(), nothing_sent_unconfirmed_error(), "nothing was written yet: the sentence says so");
    }

    #[test]
    fn the_production_options_use_the_shared_retry_constants() {
        let send = SendOptions::production();
        assert_eq!(send.drop_after_bytes, None);
        assert_eq!(send.max_retries, crate::retry::DEFAULT.max_retries);
        assert_eq!(send.first_accept, Duration::from_secs(crate::retry::SYNC_DATA_TIMEOUT_SECS));
        assert_eq!(send.idle, Duration::from_secs(IDLE_LIMIT_SECS));
        assert_eq!(send.hello_limit, sync_tcp::HELLO_LIMIT);
        assert_eq!(sync_tcp::HELLO_LIMIT, Duration::from_secs(5));
        assert_eq!(IDLE_LIMIT_SECS, crate::retry::SYNC_DATA_TIMEOUT_SECS, "the size of sync's data waits");
        assert_eq!(send.reaccept, Duration::from_secs(crate::retry::PEER_TIMEOUT_SECS));
        let recv = ReceiveOptions::production();
        assert_eq!(recv.connect, Duration::from_secs(crate::retry::SYNC_DATA_TIMEOUT_SECS));
        assert_eq!(recv.idle, Duration::from_secs(IDLE_LIMIT_SECS));
        assert_eq!(recv.backoff_ms, crate::retry::DEFAULT.backoff_ms.to_vec());
    }

    // ── Nothing waits forever (item 1 of fix pass 1) ─────────────────────────

    /// Run `send` with the relay's two signals handed to the test.
    async fn run_send_signals(
        l: &TcpListener,
        data: &[u8],
        opts: SendOptions,
        complete: &mut UnboundedReceiver<Value>,
        peer_gone: &mut UnboundedReceiver<Value>,
    ) -> Result<()> {
        send(l, PW, &job(data), &opts, &mut SenderSignals { complete, peer_gone }).await
    }

    fn short(mut opts: SendOptions) -> SendOptions {
        opts.idle = Duration::from_millis(150);
        opts.reaccept = Duration::from_millis(150);
        opts
    }

    #[tokio::test]
    async fn a_silent_wire_fails_with_the_idle_sentence_and_is_not_fatal() {
        let (l, addr) = listener().await;
        let (recipient, sender) = tokio::join!(scripted_recipient(&addr), scripted_sender(&l));
        let (mut recipient, _) = recipient;
        let mut sender = sender;
        sender.idle = Duration::from_millis(150);
        recipient.idle = Duration::from_millis(150);
        for wire in [&mut sender, &mut recipient] {
            let err = wire.recv().await.unwrap_err();
            assert_eq!(err.to_string(), idle_error(0));
            assert!(!is_fatal(&err), "an idle expiry is a dropped connection: it is retried");
        }
        assert_eq!(
            idle_error(30),
            "The peer sent nothing for 30s — the data connection is treated as dropped."
        );
    }

    #[tokio::test]
    async fn a_recipient_that_completes_the_handshake_and_goes_silent_does_not_hang_the_sender() {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (_keep_gone, mut gone) = unbounded_channel::<Value>();
        let peer_addr = addr.clone();
        // Sends a valid hello (a 16-byte salt, written without deriving a key) and
        // never says Need.
        let silent = peer(async move {
            let mut stream = TcpStream::connect(&peer_addr).await.unwrap();
            stream.write_all(&hello_with_salt("AAAAAAAAAAAAAAAAAAAAAA==")).await.unwrap();
            stream
        });
        // A hang guard (HANG_GUARD): the sender's own idle limit is what must end this.
        let sent = tokio::time::timeout(HANG_GUARD, run_send_signals(&l, &data, short(fast_send(None)), &mut rx, &mut gone)).await;
        silent.leave().await;
        let err = sent.expect("the sender gave up instead of hanging").unwrap_err();
        assert_eq!(err.to_string(), "The recipient did not reconnect after 3 retries.");
    }

    #[tokio::test]
    async fn a_sender_that_completes_the_handshake_and_goes_silent_does_not_hang_the_recipient() {
        let (l, addr) = listener().await;
        let mut opts = fast_receive();
        opts.idle = Duration::from_millis(150);
        opts.connect = Duration::from_millis(150);
        opts.max_retries = 1;
        let sealer = Sealer::new(PW);
        let silent = peer(async move { scripted_sender_with(&l, sealer).await }); // never answers the Need
        // A hang guard (HANG_GUARD): the recipient's 150 ms idle limit is what must end this.
        let got = tokio::time::timeout(HANG_GUARD, run_receive_with(&addr, opts)).await;
        silent.leave().await;
        let err = got.expect("the recipient gave up instead of hanging").unwrap_err();
        assert!(err.to_string().starts_with("Transfer failed after 1 retries"), "{err}");
    }

    #[tokio::test]
    async fn a_sender_that_stalls_between_chunks_does_not_hang_the_recipient() {
        let (l, addr) = listener().await;
        let mut opts = fast_receive();
        opts.idle = Duration::from_millis(150);
        opts.connect = Duration::from_millis(150);
        opts.max_retries = 1;
        let sealer = Sealer::new(PW);
        let stalled = peer(async move {
            let mut wire = scripted_sender_with(&l, sealer).await;
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            wire.send(&Msg::Meta(meta(CS as u64 * 2, 0))).await.unwrap();
            wire.send(&Msg::Chunk { index: 0, bytes: vec![1; CS] }).await.unwrap();
            wire // chunk 1 never comes
        });
        // A hang guard (HANG_GUARD).
        let got = tokio::time::timeout(HANG_GUARD, run_receive_with(&addr, opts)).await;
        stalled.leave().await;
        assert!(got.expect("no hang").unwrap_err().to_string().starts_with("Transfer failed after 1 retries"));
    }

    // ── The relay reports the peer gone ──────────────────────────────────────

    #[tokio::test]
    async fn a_recipient_that_left_the_relay_before_connecting_ends_the_senders_wait() {
        let (l, _addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (gone_tx, mut gone) = unbounded_channel::<Value>();
        gone_tx.send(json!({"role": "recipient"})).unwrap();
        let err = run_send_signals(&l, &data, fast_send(None), &mut rx, &mut gone).await.unwrap_err();
        assert_eq!(err.to_string(), RECIPIENT_LEFT);
    }

    #[tokio::test]
    async fn a_recipient_that_left_the_relay_while_connected_but_silent_ends_the_senders_wait() {
        let (l, addr) = listener().await;
        let data = payload(CS);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (gone_tx, mut gone) = unbounded_channel::<Value>();
        let script = async {
            let (_wire, _) = scripted_recipient(&addr).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            gone_tx.send(json!({"role": "recipient"})).unwrap();
        };
        let (sent, ()) = tokio::join!(run_send_signals(&l, &data, fast_send(None), &mut rx, &mut gone), script);
        assert_eq!(sent.unwrap_err().to_string(), RECIPIENT_LEFT);
        assert!(is_fatal(&fatal(RECIPIENT_LEFT)));
    }

    #[tokio::test]
    async fn a_sender_that_left_the_relay_ends_the_recipients_wait_for_the_details_and_for_a_chunk() {
        for wait_for_chunk in [false, true] {
            let (l, addr) = listener().await;
            let (gone_tx, mut gone) = unbounded_channel::<Value>();
            let sender = peer(async move {
                let mut wire = scripted_sender(&l).await;
                assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
                if wait_for_chunk {
                    wire.send(&Msg::Meta(meta(CS as u64 * 2, 0))).await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                gone_tx.send(json!({"role": "sender"})).unwrap();
                wire
            });
            let opts = fast_receive();
            // a hang guard, not an assertion; the behaviour is asserted below
            let got = tokio::time::timeout(HANG_GUARD, receive(&addr, PW, &opts, &mut gone)).await;
            sender.leave().await;
            let err = got.expect("the recipient stopped waiting").unwrap_err();
            assert_eq!(err.to_string(), SENDER_LEFT);
            assert!(is_fatal(&err));
        }
    }

    // ── The sender's last words are taken before "the sender left" ───────────

    /// Receive with the sender's departure already queued on the relay, from a
    /// scripted sender that reads the recipient's `Need` and then does `act`.
    /// The scripted sender's key is derived from `sender_pw`; the recipient holds
    /// `PW`. `drain` is the bound on the read after the departure.
    // `drain` stands in for the production 5 s drain limit. A test passing 20 s has a peer that
    // answers at once, so that limit never decides it; it stays below HANG_GUARD so a hang shows
    // as the sender-gone error rather than a guard trip. The 300 ms caller pins the bound itself.
    async fn receive_after_departure<F, Fut>(sender_pw: &'static str, drain: Duration, act: F) -> anyhow::Error
    where
        F: FnOnce(LocalWire) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = LocalWire> + Send + 'static,
    {
        let (l, addr) = listener().await;
        let (gone_tx, mut gone) = unbounded_channel::<Value>();
        gone_tx.send(json!({"role": "sender"})).unwrap();
        let sender = peer(async move {
            let wire = scripted_sender_with(&l, Sealer::new(sender_pw)).await;
            act(wire).await
        });
        let mut opts = fast_receive();
        opts.drain = drain;
        // The recipient's idle limit is far above the guard below, so only `drain` can end a read
        // after the departure; a read it does not bound trips the guard and fails the test.
        opts.idle = Duration::from_secs(600);
        let got = tokio::time::timeout(HANG_GUARD, receive(&addr, PW, &opts, &mut gone)).await;
        sender.leave().await;
        got.expect("the recipient stopped waiting").unwrap_err()
    }

    #[tokio::test]
    async fn a_wrong_password_is_named_even_when_the_sender_has_already_left_the_relay() {
        let err = receive_after_departure("not-the-recipients-password", Duration::from_secs(20), |mut wire| async move {
            // It refuses sealed with a key the recipient's password does not open.
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            wire.send(&Msg::Reject).await.unwrap();
            wire
        })
        .await;
        assert_eq!(err.to_string(), wrong_password_error());
        assert!(is_fatal(&err));
    }

    #[tokio::test]
    async fn a_refusal_is_reported_even_when_the_sender_has_already_left_the_relay() {
        let err = receive_after_departure(PW, Duration::from_secs(20), |mut wire| async move {
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            wire.send(&Msg::Reject).await.unwrap();
            wire
        })
        .await;
        assert_eq!(err.to_string(), "The sender refused the transfer.");
        assert!(is_fatal(&err));
    }

    #[tokio::test]
    async fn a_sender_that_left_the_relay_and_closed_without_a_word_is_reported_as_gone() {
        let err = receive_after_departure(PW, Duration::from_secs(20), |mut wire| async move {
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            wire.shutdown().await;
            wire
        })
        .await;
        assert_eq!(err.to_string(), SENDER_LEFT);
        assert!(is_fatal(&err));
    }

    #[tokio::test]
    async fn a_sender_that_left_the_relay_but_stays_connected_and_silent_is_reported_as_gone_within_the_bound() {
        let err = receive_after_departure(PW, Duration::from_millis(300), |mut wire| async move {
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            wire
        })
        .await;
        assert_eq!(err.to_string(), SENDER_LEFT);
    }

    #[tokio::test]
    async fn details_that_arrive_after_the_sender_left_the_relay_are_not_taken() {
        let err = receive_after_departure(PW, Duration::from_secs(20), |mut wire| async move {
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            wire.send(&Msg::Meta(meta(CS as u64, 0))).await.unwrap();
            wire
        })
        .await;
        assert_eq!(err.to_string(), SENDER_LEFT);
        assert!(is_fatal(&err));
    }

    // ── A connection lost after the last chunk is not a failure ──────────────

    /// The recipient takes the details and every chunk of a two-chunk payload,
    /// then closes the connection without a `Done`.
    async fn take_everything_then_close(addr: &str) {
        let mut wire = raw_recipient_needing(addr, 0).await;
        take_frames(&mut wire, 3).await; // the details and both chunks
    }

    /// Task 166: the wait after a connection lost after the last chunk still ends on the recipient's
    /// late `complete`, but no longer as a success: it is unconfirmed.
    #[tokio::test]
    async fn a_connection_lost_after_the_last_chunk_ends_unconfirmed_on_the_recipients_late_complete() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (complete_tx, mut complete) = unbounded_channel::<Value>();
        let (_keep_gone, mut gone) = unbounded_channel::<Value>();
        let mut opts = fast_send(None);
        opts.reaccept = Duration::from_millis(100); // far shorter than the recipient's write time below
        let script = async {
            take_everything_then_close(&addr).await;
            // The recipient is still writing (or extracting) its output.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            complete_tx.send(json!({"role": "recipient"})).unwrap();
        };
        let (sent, ()) = tokio::join!(run_send_signals(&l, &data, opts, &mut complete, &mut gone), script);
        assert_eq!(sent.unwrap_err().to_string(), unconfirmed_error(), "the fully sent wait is the idle limit's: the complete ended it, not a success");
    }

    #[tokio::test]
    async fn a_connection_lost_after_the_last_chunk_also_ends_unconfirmed_when_the_recipient_leaves_the_relay() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (_keep, mut complete) = unbounded_channel::<Value>();
        let (gone_tx, mut gone) = unbounded_channel::<Value>();
        let mut opts = fast_send(None);
        opts.reaccept = Duration::from_millis(100);
        let script = async {
            take_everything_then_close(&addr).await;
            tokio::time::sleep(Duration::from_millis(1000)).await;
            gone_tx.send(json!({"role": "recipient"})).unwrap();
        };
        let (sent, ()) = tokio::join!(run_send_signals(&l, &data, opts, &mut complete, &mut gone), script);
        assert_eq!(sent.unwrap_err().to_string(), unconfirmed_error());
    }

    #[tokio::test]
    async fn a_recipient_that_leaves_the_relay_while_its_connection_is_still_open_after_the_last_chunk_ends_unconfirmed_after_the_drain() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (_keep, mut complete) = unbounded_channel::<Value>();
        let (gone_tx, mut gone) = unbounded_channel::<Value>();
        let script = async {
            let mut wire = raw_recipient_needing(&addr, 0).await;
            take_frames(&mut wire, 3).await; // the details and both chunks; no Done follows
            tokio::time::sleep(Duration::from_millis(300)).await;
            gone_tx.send(json!({"role": "recipient"})).unwrap();
            wire // still open while the sender decides
        };
        let mut opts = fast_send(None);
        opts.drain = Duration::from_millis(300);
        let (sent, _wire) = tokio::join!(run_send_signals(&l, &data, opts, &mut complete, &mut gone), script);
        assert_eq!(sent.unwrap_err().to_string(), unconfirmed_error(), "no Done within the drain");
    }

    /// The same departure, with the recipient's `Done` written just before it left the relay and still
    /// in flight: the read in progress takes it, and that is a success.
    #[tokio::test]
    async fn a_recipient_that_leaves_the_relay_right_after_writing_its_done_is_confirmed() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (_keep, mut complete) = unbounded_channel::<Value>();
        let (gone_tx, mut gone) = unbounded_channel::<Value>();
        let script = async {
            let (mut wire, _) = scripted_recipient(&addr).await;
            wire.send(&Msg::Need { from: 0 }).await.unwrap();
            for _ in 0..3 {
                wire.recv().await.unwrap();
            }
            gone_tx.send(json!({"role": "recipient"})).unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            wire.send(&Msg::Done).await.unwrap();
            wire
        };
        let (sent, _wire) = tokio::time::timeout(HANG_GUARD, async { tokio::join!(run_send_signals(&l, &data, fast_send(None), &mut complete, &mut gone), script) })
            .await
            .expect("no hang");
        sent.expect("a Done that was in flight when the relay said the recipient left is the confirmation");
    }

    #[tokio::test]
    async fn a_recipient_that_lost_the_tail_of_the_stream_can_still_reconnect_after_the_last_chunk() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (_keep, mut complete) = unbounded_channel::<Value>();
        let (_keep_gone, mut gone) = unbounded_channel::<Value>();
        let mut opts = fast_send(None);
        opts.reaccept = Duration::from_millis(100);
        let script = async {
            take_everything_then_close(&addr).await;
            tokio::time::sleep(Duration::from_millis(400)).await;
            let (mut again, _) = scripted_recipient(&addr).await;
            again.send(&Msg::Need { from: 1 }).await.unwrap();
            again.recv().await.unwrap(); // the details
            assert_eq!(again.recv().await.unwrap(), Msg::Chunk { index: 1, bytes: data[CS..].to_vec() });
            again.send(&Msg::Done).await.unwrap();
        };
        let (sent, ()) = tokio::join!(run_send_signals(&l, &data, opts, &mut complete, &mut gone), script);
        sent.unwrap();
    }

    #[tokio::test]
    async fn a_fully_sent_sender_whose_recipient_never_confirms_gives_up_after_the_idle_limit() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (_keep, mut complete) = unbounded_channel::<Value>();
        let (_keep_gone, mut gone) = unbounded_channel::<Value>();
        let opts = short(fast_send(None));
        let script = take_everything_then_close(&addr);
        // A hang guard (HANG_GUARD): the sender's 150 ms idle limit is what must end this.
        let (sent, ()) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(run_send_signals(&l, &data, opts, &mut complete, &mut gone), script)
        })
        .await
        .expect("no hang");
        assert_eq!(sent.unwrap_err().to_string(), unconfirmed_error());
    }

    #[tokio::test]
    async fn a_connection_that_drops_before_its_resume_request_leaves_the_fully_sent_wait_in_place() {
        let (l, addr) = listener().await;
        let data = payload(CS * 2);
        let (complete_tx, mut complete) = unbounded_channel::<Value>();
        let (_keep_gone, mut gone) = unbounded_channel::<Value>();
        let mut opts = fast_send(None);
        opts.reaccept = Duration::from_millis(100); // what a cleared latch would wait for
        opts.idle = Duration::from_secs(10); // what a set latch waits for
        let second = Sealer::new(PW);
        let script = async {
            take_everything_then_close(&addr).await; // everything was written: fully sent
            tokio::time::sleep(Duration::from_millis(200)).await;
            // Completes the hello, then drops before it says Need: it tells the
            // sender nothing about whether the first recipient got the tail.
            let (wire, _) = scripted_recipient_with(&addr, second).await;
            drop(wire);
            // Well past the whole retry budget at the short limit.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            complete_tx.send(json!({"role": "recipient"})).unwrap();
        };
        // A hang guard (HANG_GUARD); the latch keeps the sender waiting up to its 10 s idle limit.
        let sent = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(run_send_signals(&l, &data, opts, &mut complete, &mut gone), script).0
        })
        .await
        .expect("no hang");
        // The latch kept the sender waiting its idle limit (10 s), not the cleared latch's retry budget
        // (3 retries of 100 ms: "did not reconnect"); the late `complete` ended that wait, and it is
        // unconfirmed (task 166), not a success.
        assert_eq!(sent.unwrap_err().to_string(), unconfirmed_error(), "the stray connection did not undo `fully sent`");
    }

    // ── A stray cannot stall or abort the accept loop ────────────────────────

    /// A framed hello that names our magic, version and iteration count and
    /// carries `salt`: no key is derived to write it.
    fn hello_with_salt(salt: &str) -> Vec<u8> {
        let hello = json!({
            "magic": DATA_MAGIC,
            "version": DATA_VERSION,
            "streamEncryptionMetadata": {
                "algorithm": "AES-GCM", "kdf": "PBKDF2", "iterations": 250_000,
                "salt": salt, "baseIv": "AAAAAAAAAAAAAAAA", "chunkSize": CS,
                "totalChunks": 0, "totalPlaintextSize": 0
            }
        });
        let bytes = serde_json::to_vec(&hello).unwrap();
        [&(bytes.len() as u32).to_be_bytes()[..], &bytes].concat()
    }

    /// A hello whose salt no key can be derived from.
    fn unusable_hello() -> Vec<u8> {
        hello_with_salt("!!not base64!!")
    }

    #[tokio::test]
    async fn a_connection_that_never_sends_its_hello_is_dropped_and_the_real_recipient_is_served() {
        let (l, addr) = listener().await;
        let data = payload(CS + 1);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let mut opts = fast_send(None);
        opts.hello_limit = Duration::from_millis(200);
        let stray_addr = addr.clone();
        // Connects, says nothing, and stays connected for the whole test.
        let stray = peer(async move { TcpStream::connect(&stray_addr).await.unwrap() });
        let transfer = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            tokio::join!(run_send(&l, &data, opts, &mut rx), run_receive(&addr, PW))
        };
        let (sent, got) = tokio::time::timeout(HANG_GUARD, transfer).await.expect("the stray did not hold the accept loop");
        stray.leave().await;
        sent.unwrap();
        assert_eq!(got.unwrap().bytes, data);
    }

    #[tokio::test]
    async fn a_hello_with_an_unusable_salt_is_dropped_as_a_stray_and_does_not_abort_the_sender() {
        let (l, addr) = listener().await;
        let data = payload(CS + 1);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let stray = async {
            let mut junk = TcpStream::connect(&addr).await.unwrap();
            junk.write_all(&unusable_hello()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
        };
        let (sent, got, ()) = tokio::join!(
            run_send(&l, &data, fast_send(None), &mut rx),
            async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                run_receive(&addr, PW).await
            },
            stray,
        );
        sent.unwrap();
        assert_eq!(got.unwrap().bytes, data);
    }

    // ── The recipient against a sender that misbehaves ───────────────────────

    /// Run `receive` against a scripted sender; the script gets the wire after
    /// the recipient's first message has been read.
    async fn receive_from<F, Fut>(script: F) -> anyhow::Error
    where
        F: FnOnce(LocalWire) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let (l, addr) = listener().await;
        let sender = async {
            let mut wire = scripted_sender(&l).await;
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            script(wire).await;
        };
        let (_, got) = tokio::join!(sender, run_receive(&addr, PW));
        got.unwrap_err()
    }

    #[tokio::test]
    async fn a_sender_that_does_not_start_where_asked_is_fatal() {
        let err = receive_from(|mut w| async move { w.send(&Msg::Meta(meta(10, 7))).await.unwrap() }).await;
        assert!(err.to_string().contains("did not resume where"));
    }

    #[tokio::test]
    async fn a_sender_that_starts_with_something_other_than_the_details_is_fatal() {
        let err = receive_from(|mut w| async move { w.send(&Msg::Done).await.unwrap() }).await;
        assert!(err.to_string().contains("out of order"));
    }

    #[tokio::test]
    async fn a_refusal_from_the_sender_is_fatal() {
        let err = receive_from(|mut w| async move { w.send(&Msg::Reject).await.unwrap() }).await;
        assert_eq!(err.to_string(), "The sender refused the transfer.");
    }

    #[tokio::test]
    async fn a_message_other_than_a_chunk_in_the_stream_is_fatal() {
        let err = receive_from(|mut w| async move {
            w.send(&Msg::Meta(meta(CS as u64, 0))).await.unwrap();
            w.send(&Msg::Done).await.unwrap();
        })
        .await;
        assert!(err.to_string().contains("out of order"));
    }

    #[tokio::test]
    async fn a_chunk_with_the_wrong_index_or_length_is_fatal() {
        let err = receive_from(|mut w| async move {
            w.send(&Msg::Meta(meta(CS as u64 * 2, 0))).await.unwrap();
            w.send(&Msg::Chunk { index: 1, bytes: vec![0; CS] }).await.unwrap();
        })
        .await;
        assert!(err.to_string().contains("not the expected chunk 0"), "{err}");

        let err = receive_from(|mut w| async move {
            w.send(&Msg::Meta(meta(CS as u64 + 10, 0))).await.unwrap();
            w.send(&Msg::Chunk { index: 0, bytes: vec![0; 5] }).await.unwrap();
        })
        .await;
        assert!(err.to_string().contains("not the expected chunk 0"), "{err}");
    }

    #[tokio::test]
    async fn a_sender_that_changes_the_payload_between_connections_is_fatal() {
        let (l, addr) = listener().await;
        let sender = async {
            let mut one = scripted_sender(&l).await;
            assert_eq!(one.recv().await.unwrap(), Msg::Need { from: 0 });
            one.send(&Msg::Meta(meta(CS as u64 * 2, 0))).await.unwrap();
            one.send(&Msg::Chunk { index: 0, bytes: vec![1; CS] }).await.unwrap();
            drop(one);
            let mut two = scripted_sender(&l).await;
            assert_eq!(two.recv().await.unwrap(), Msg::Need { from: 1 });
            // The same payload is now a different size.
            two.send(&Msg::Meta(meta(CS as u64 * 3, 1))).await.unwrap();
        };
        let (_, got) = tokio::join!(sender, run_receive(&addr, PW));
        assert!(got.unwrap_err().to_string().contains("changed the payload"));
    }

    #[tokio::test]
    async fn a_sender_that_never_comes_back_ends_the_receive_after_the_retries() {
        let (l, addr) = listener().await;
        let sender = async {
            let mut wire = scripted_sender(&l).await;
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            wire.send(&Msg::Meta(meta(CS as u64 * 2, 0))).await.unwrap();
            wire.send(&Msg::Chunk { index: 0, bytes: vec![1; CS] }).await.unwrap();
            drop(wire);
            drop(l); // nothing listens any more
        };
        let (_, got) = tokio::join!(sender, run_receive(&addr, PW));
        assert!(got.unwrap_err().to_string().starts_with("Transfer failed after 3 retries"));
    }

    #[tokio::test]
    async fn a_closed_data_port_on_the_first_try_names_the_firewall_and_is_not_retried() {
        let (l, addr) = listener().await;
        drop(l);
        let err = run_receive(&addr, PW).await.unwrap_err().to_string();
        assert!(err.contains(&addr) && err.contains("firewall"), "{err}");
    }

    #[tokio::test]
    async fn a_data_port_that_never_answers_the_handshake_times_out() {
        let (l, addr) = listener().await;
        let mut opts = fast_receive();
        opts.connect = Duration::from_millis(200);
        let silent = async {
            let _held = l.accept().await.unwrap(); // accepts, never speaks
            tokio::time::sleep(Duration::from_millis(600)).await;
        };
        let (_, got) = tokio::join!(silent, run_receive_with(&addr, opts));
        assert_eq!(got.unwrap_err().to_string(), connect_timeout_error(&addr, 0));
    }

    #[tokio::test]
    async fn the_first_wait_for_both_ready_returns_its_payload_and_a_closed_socket_is_an_error() {
        use tokio::sync::mpsc;
        let (both_ready_tx, both_ready) = mpsc::unbounded_channel();
        let mut events = nullseal_p2p_control::events::P2PEvents {
            joined: mpsc::unbounded_channel().1,
            both_ready,
            offer: mpsc::unbounded_channel().1,
            answer: mpsc::unbounded_channel().1,
            ice: mpsc::unbounded_channel().1,
            metadata: mpsc::unbounded_channel().1,
            progress: mpsc::unbounded_channel().1,
            complete: mpsc::unbounded_channel().1,
            both_completed: mpsc::unbounded_channel().1,
            peer_disconnected: mpsc::unbounded_channel().1,
            peer_reconnected: mpsc::unbounded_channel().1,
            ack: mpsc::unbounded_channel().1,
            request: mpsc::unbounded_channel().1,
            dc_status: mpsc::unbounded_channel().1,
            deleted: mpsc::unbounded_channel().1,
            error: mpsc::unbounded_channel().1,
        };
        both_ready_tx.send(json!({"generation": 1})).unwrap();
        assert_eq!(await_both_ready(&mut events).await.unwrap(), json!({"generation": 1}));
        drop(both_ready_tx);
        let err = await_both_ready(&mut events).await.unwrap_err();
        assert_eq!(err.to_string(), "socket closed before the recipient joined");
    }

    // ── Nothing but the handshake is unsealed ────────────────────────────────

    #[tokio::test]
    async fn the_only_unsealed_bytes_on_the_data_connection_are_the_two_handshake_messages() {
        let (l, addr) = listener().await;
        let tap = tap::tapped(addr).await;
        let canary = b"NULLSEAL-CANARY-CONTENT-0123456789".repeat(40);
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let job = SendJob {
            bytes: &canary,
            content_type: "file",
            file_metadata: Some(json!({"filename": "NULLSEAL-CANARY-NAME.txt"})),
        };
        let (sent, got) = tokio::join!(
            run_send_job(&l, &job, fast_send(None), &mut rx),
            run_receive(&tap.addr, PW),
        );
        sent.unwrap();
        got.unwrap();
        tap.settle().await;

        for (direction, bytes) in [("recipient to sender", tap.up()), ("sender to recipient", tap.down())] {
            let leaked: Vec<&[u8]> = [&b"NULLSEAL-CANARY"[..], PW.as_bytes(), b"a.bin", b"filename", b"contentType", b"totalSize"]
                .into_iter()
                .filter(|needle| tap::contains(&bytes, needle))
                .collect();
            assert!(leaked.is_empty(), "{direction}: {leaked:?} is on the wire");
            tap::assert_only_the_handshake_is_unsealed(direction, &bytes);
        }
    }

    // ── The needle search of the invariant tests ─────────────────────────────

    fn frame_bytes(message: &[u8]) -> Vec<u8> {
        [&(message.len() as u32).to_be_bytes()[..], message].concat()
    }

    #[test]
    fn the_needle_search_stays_inside_the_hello_and_inside_each_sealed_frame_after_its_counter() {
        let sealed = |counter: u64, body: &[u8]| [&counter.to_be_bytes()[..], body].concat();
        let stream = [
            frame_bytes(b"{hello NEEDLE}"),
            frame_bytes(&sealed(0, &[0xAA, 0xBB, 0xCC])),
            frame_bytes(&sealed(1, &[0xDD, 0xEE])),
        ]
        .concat();
        assert!(tap::contains(&stream, b"NEEDLE"), "in the hello");
        assert!(tap::contains(&stream, &[0xAA, 0xBB]), "inside a sealed frame");
        assert!(tap::contains(&stream, &[0xDD, 0xEE]), "inside the last sealed frame");
        assert!(!tap::contains(&stream, &[0, 0, 0, 0, 0, 0, 0, 0, 0xAA]), "a counter followed by ciphertext");
        assert!(!tap::contains(&stream, &[0xCC, 0, 0, 0, 10]), "the end of a frame and the next length prefix");
        assert!(!tap::contains(&stream, &[0xCC, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 1, 0xDD]), "across a frame boundary");
        assert_eq!(tap::frames(&stream).len(), 3);
    }

    // ── A write is bounded too, and the relay's departures are read by role ──

    /// A recipient that asks for chunk 0 and then never reads again. Its receive
    /// buffer is made tiny before it connects, so the sender's writes back up
    /// after a few kilobytes instead of after whatever the kernel would buffer.
    async fn recipient_that_asks_and_never_reads(addr: &str) -> LocalWire {
        let mut sealer = Sealer::new(PW);
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let stream = socket.connect(addr.parse().unwrap()).await.unwrap();
        let mut handshaken = sync_tcp::handshake(stream, &sealer, &PROTO).await.unwrap();
        let unsealer = sealer.unsealer_for(&handshaken.3, PW).unwrap();
        let need = sealer.seal(&Msg::Need { from: 0 }.encode()).unwrap();
        sync_tcp::write_sealed_for(&mut handshaken.1, &need, &PROTO).await.unwrap();
        LocalWire::new(handshaken, sealer, unsealer, Duration::from_secs(60))
    }

    /// 10 MiB: more than the two socket buffers can hold (the receiving one is
    /// 4 KiB, and the sending one cannot grow past a few MiB while the peer's
    /// window stays that small).
    fn too_big_for_the_buffers() -> Vec<u8> {
        payload(CS * 640)
    }

    #[tokio::test]
    async fn a_recipient_that_stops_reading_does_not_hold_the_senders_write_for_ever() {
        let (l, addr) = listener().await;
        let data = too_big_for_the_buffers();
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (_keep_gone, mut gone) = unbounded_channel::<Value>();
        let mut opts = fast_send(None);
        opts.idle = Duration::from_millis(1500);
        opts.reaccept = Duration::from_millis(150);
        let peer_addr = addr.clone();
        let stuck = peer(async move { recipient_that_asks_and_never_reads(&peer_addr).await });
        let started = std::time::Instant::now();
        // a hang guard, not an assertion; the behaviour is asserted below
        let sent = tokio::time::timeout(HANG_GUARD, run_send_signals(&l, &data, opts, &mut rx, &mut gone)).await;
        stuck.leave().await;
        let err = sent.expect("the write gave up instead of waiting for ever").unwrap_err();
        // The write timed out like a silent read: a dropped connection, so the
        // retry budget took over and, with nobody reconnecting, ran out.
        assert_eq!(err.to_string(), "The recipient did not reconnect after 3 retries.");
        assert!(started.elapsed() >= Duration::from_millis(1500), "it was the idle limit that ended the blocked write");
    }

    #[tokio::test]
    async fn a_write_that_outlasts_the_idle_limit_is_the_non_fatal_idle_error() {
        let (l, addr) = listener().await;
        let (recipient, sender) = tokio::join!(recipient_that_asks_and_never_reads(&addr), scripted_sender(&l));
        let _recipient = recipient;
        let mut sender = sender;
        sender.idle = Duration::from_millis(300);
        assert_eq!(sender.recv().await.unwrap(), Msg::Need { from: 0 });
        let chunk = Msg::Chunk { index: 0, bytes: vec![7; CS] };
        let mut outcome = Ok(());
        for _ in 0..4096 {
            outcome = sender.send(&chunk).await;
            if outcome.is_err() {
                break;
            }
        }
        let err = outcome.expect_err("a peer that never reads must stop the writes");
        assert_eq!(err.to_string(), idle_error(0));
        assert!(!is_fatal(&err), "it takes the dropped-connection path");
    }

    #[tokio::test]
    async fn the_relay_reporting_the_recipient_gone_ends_a_blocked_write_too() {
        let (l, addr) = listener().await;
        let data = too_big_for_the_buffers();
        let (_keep, mut rx) = unbounded_channel::<Value>();
        let (gone_tx, mut gone) = unbounded_channel::<Value>();
        let peer_addr = addr.clone();
        let (writing_tx, writing) = tokio::sync::oneshot::channel::<()>();
        let stuck = peer(async move {
            let mut wire = recipient_that_asks_and_never_reads(&peer_addr).await;
            // The details arrived, so the sender is in its chunk loop; this
            // recipient never reads again.
            assert_eq!(wire.recv().await.unwrap().encode()[0], KIND_META);
            writing_tx.send(()).unwrap();
            wire
        });
        let reports = async {
            writing.await.unwrap();
            // Long enough for the chunk writes to back up against the tiny buffer.
            tokio::time::sleep(Duration::from_millis(700)).await;
            gone_tx.send(json!({"role": "recipient"})).unwrap();
        };
        // A hang guard (HANG_GUARD). The sender's idle limit is raised far above it, so only the
        // relay's report can end the blocked write; a write it does not end trips the guard.
        let mut opts = fast_send(None);
        opts.idle = Duration::from_secs(600);
        let (sent, ()) = tokio::join!(
            tokio::time::timeout(HANG_GUARD, run_send_signals(&l, &data, opts, &mut rx, &mut gone)),
            reports,
        );
        stuck.leave().await;
        assert_eq!(sent.expect("the departure ended the write").unwrap_err().to_string(), RECIPIENT_LEFT);
    }

    #[tokio::test]
    async fn only_the_counterparts_departure_ends_a_wait() {
        // The relay announces every departure in the room with the leaver's role.
        let (tx, mut rx) = unbounded_channel::<Value>();
        tx.send(json!({"role": "observer"})).unwrap();
        tx.send(json!({"role": "recipient"})).unwrap();
        tx.send(json!({})).unwrap();
        drop(tx);
        assert!(!left(&mut rx, "sender").await, "no sender left, and a closed channel is not a departure");

        let (tx, mut rx) = unbounded_channel::<Value>();
        tx.send(json!({"role": "recipient"})).unwrap();
        tx.send(json!({"role": "sender"})).unwrap();
        assert!(left(&mut rx, "sender").await);
        let (tx, mut rx) = unbounded_channel::<Value>();
        tx.send(json!({"role": "observer"})).unwrap();
        tx.send(json!({"role": "recipient"})).unwrap();
        assert!(left(&mut rx, "recipient").await);
    }

    #[tokio::test]
    async fn a_second_recipient_joining_and_leaving_the_relay_does_not_end_the_first_recipients_receive() {
        let (relay_addr, _relay) = crate::local_server::start("127.0.0.1").await.unwrap();
        let mut first = crate::local_server::connect_client(relay_addr, "recipient").await;
        first.events.joined.recv().await.expect("the first recipient joined");
        let (l, addr) = listener().await;
        let (second_gone_tx, second_gone) = tokio::sync::oneshot::channel::<()>();

        let sender = async {
            let mut wire = scripted_sender(&l).await;
            assert_eq!(wire.recv().await.unwrap(), Msg::Need { from: 0 });
            wire.send(&Msg::Meta(meta(CS as u64 * 2, 0))).await.unwrap();
            wire.send(&Msg::Chunk { index: 0, bytes: vec![1; CS] }).await.unwrap();
            second_gone.await.unwrap();
            // Its departure has reached the first recipient by now.
            tokio::time::sleep(Duration::from_millis(500)).await;
            wire.send(&Msg::Chunk { index: 1, bytes: vec![2; CS] }).await.unwrap();
            assert_eq!(wire.recv().await.unwrap(), Msg::Done);
        };
        let second = async {
            let mut other = crate::local_server::connect_client(relay_addr, "recipient").await;
            other.events.joined.recv().await.expect("the second recipient joined");
            drop(other);
            second_gone_tx.send(()).unwrap();
        };
        let opts = fast_receive();
        let receiving = receive(&addr, PW, &opts, &mut first.events.peer_disconnected);
        let (got, (), ()) = tokio::join!(receiving, sender, second);
        assert_eq!(got.expect("another recipient's departure is not the sender's").bytes.len(), CS * 2);
    }
}

/// A TCP proxy that records the data connection, shared with the encryption
/// invariant's tests (`encryption_invariant`).
#[cfg(test)]
pub(crate) mod tap {
    use std::sync::{Arc, Mutex};

    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    pub(crate) struct Tapped {
        /// Where to connect instead of the real listener.
        pub addr: String,
        up: Arc<Mutex<Vec<u8>>>,
        down: Arc<Mutex<Vec<u8>>>,
    }

    impl Tapped {
        /// Everything the connecting side (the recipient) sent.
        pub(crate) fn up(&self) -> Vec<u8> {
            self.up.lock().unwrap().clone()
        }
        /// Everything the listening side (the sender) sent.
        pub(crate) fn down(&self) -> Vec<u8> {
            self.down.lock().unwrap().clone()
        }
        /// The proxy copies a moment after the peers finish.
        pub(crate) async fn settle(&self) {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
    }

    /// Put a recording proxy in front of `target` (one connection).
    pub(crate) async fn tapped(target: String) -> Tapped {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy.local_addr().unwrap().to_string();
        let up = Arc::new(Mutex::new(Vec::new()));
        let down = Arc::new(Mutex::new(Vec::new()));
        let (log_up, log_down) = (up.clone(), down.clone());
        tokio::spawn(async move {
            let (client, _) = proxy.accept().await.unwrap();
            let server = TcpStream::connect(target).await.unwrap();
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = server.into_split();
            let forward_up = tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = client_read.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    log_up.lock().unwrap().extend_from_slice(&buf[..n]);
                    let _ = server_write.write_all(&buf[..n]).await;
                }
                let _ = server_write.shutdown().await;
            });
            let forward_down = tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = server_read.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    log_down.lock().unwrap().extend_from_slice(&buf[..n]);
                    let _ = client_write.write_all(&buf[..n]).await;
                }
                let _ = client_write.shutdown().await;
            });
            let _ = tokio::join!(forward_up, forward_down);
        });
        Tapped { addr, up, down }
    }

    /// One direction split into its messages (`[len u32 BE][message]`, length
    /// prefix removed). The first is the hello, every later one a sealed frame.
    pub(crate) fn frames(bytes: &[u8]) -> Vec<&[u8]> {
        let mut frames: Vec<&[u8]> = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[..4].try_into().expect("a length prefix")) as usize;
            frames.push(&rest[4..4 + len]);
            rest = &rest[4 + len..];
        }
        frames
    }

    /// Is `needle` in one direction? Searched in the hello as a whole and in each
    /// sealed frame after its 8-byte counter — never across a frame boundary, so
    /// a length prefix or a counter followed by ciphertext cannot spell a needle
    /// (a size as 8 bytes is mostly zeros, which is what a counter looks like).
    pub(crate) fn contains(bytes: &[u8], needle: &[u8]) -> bool {
        frames(bytes)
            .iter()
            .enumerate()
            .any(|(i, frame)| crate::crypto::contains_bytes(if i == 0 { frame } else { &frame[8..] }, needle))
    }

    /// Walk one direction as the framing does (`[len u32 BE][message]`) and check
    /// that the first message is the key-agreement hello and every later one is
    /// a sealed frame: the sealer's running counter, then ciphertext that is
    /// not JSON.
    pub(crate) fn assert_only_the_handshake_is_unsealed(direction: &str, bytes: &[u8]) {
        let frames = frames(bytes);
        let hello: Value = serde_json::from_slice(frames[0]).expect("the first message is the hello");
        let mut fields: Vec<&str> = hello.as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort_unstable();
        assert_eq!(fields, ["magic", "streamEncryptionMetadata", "version"], "{direction}");
        assert_eq!(hello["magic"], super::DATA_MAGIC);
        let params = hello["streamEncryptionMetadata"].as_object().unwrap();
        assert_eq!(params["totalPlaintextSize"], 0, "{direction}: the hello must not carry the payload size");
        assert_eq!(params["totalChunks"], 0, "{direction}: nor the chunk count");
        assert!(frames.len() > 1, "{direction}: sealed frames follow the hello");
        for (counter, frame) in frames[1..].iter().enumerate() {
            assert!(frame.len() >= 8 + 16, "{direction}: frame {counter} is too short to be sealed");
            assert_eq!(frame[..8], (counter as u64).to_be_bytes(), "{direction}: frame {counter} counter");
            assert!(serde_json::from_slice::<Value>(frame).is_err(), "{direction}: frame {counter} parses as JSON");
        }
    }
}

// ── Task 187: each side binds the other's hello (the single-payload `--local` path) ──

#[cfg(test)]
mod session_binding {
    use super::*;
    use crate::commands::sync_tcp::recorded;
    use tokio::sync::mpsc::unbounded_channel;

    const PW: &str = "local-binding-pass";
    const GUARD: Duration = Duration::from_secs(120);
    const ANOTHER_SESSION: &str = "another session";

    fn opts_send() -> SendOptions {
        SendOptions {
            first_accept: Duration::from_secs(60),
            reaccept: Duration::from_secs(60),
            max_retries: 0,
            backoff_ms: vec![5],
            idle: Duration::from_secs(60),
            hello_limit: Duration::from_secs(5),
            drain: Duration::from_secs(5),
            drop_after_bytes: None,
        }
    }

    fn opts_receive() -> ReceiveOptions {
        ReceiveOptions { connect: Duration::from_secs(30), max_retries: 0, backoff_ms: vec![5], idle: Duration::from_secs(60), drain: Duration::from_secs(5), vet: None, keepalive: Duration::from_millis(50) }
    }

    async fn send_on(listener: &TcpListener, bytes: &[u8]) -> Result<()> {
        let job = SendJob { bytes, content_type: "file", file_metadata: Some(json!({"filename": "a.bin"})) };
        let (_c, mut complete) = unbounded_channel::<Value>();
        let (_g, mut gone) = unbounded_channel::<Value>();
        send(listener, PW, &job, &opts_send(), &mut SenderSignals { complete: &mut complete, peer_gone: &mut gone }).await
    }

    async fn receive_from(addr: &str) -> Result<Received> {
        let (_g, mut gone) = unbounded_channel::<Value>();
        receive(addr, PW, &opts_receive(), &mut gone).await
    }

    fn data() -> Vec<u8> {
        (0..40_000).map(|i| (i * 7 % 251) as u8).collect()
    }

    async fn record_honest_session() -> recorded::Halves {
        let listener = sync_tcp::bind_data_listener("127.0.0.1").await.unwrap();
        let target = listener.local_addr().unwrap().to_string();
        let (relay_addr, relayed) = recorded::relay(target).await;
        let bytes = data();
        let (sent, received) = tokio::time::timeout(GUARD, async { tokio::join!(send_on(&listener, &bytes), receive_from(&relay_addr)) })
            .await
            .expect("the honest session ends");
        sent.unwrap();
        assert_eq!(received.unwrap().bytes, bytes);
        relayed.await.unwrap()
    }

    /// R3: a recorded recipient half, hello included, replayed to a new sender is not a delivery.
    #[tokio::test]
    async fn a_recorded_recipient_half_replayed_to_a_local_sender_is_not_a_confirmed_delivery() {
        let halves = record_honest_session().await;
        let listener = sync_tcp::bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let replay = recorded::replay_connector(addr, halves.from_connector.clone());
        let bytes = data();
        let sent = tokio::time::timeout(GUARD, send_on(&listener, &bytes)).await.expect("the replay ends, not hangs");
        replay.abort();
        let err = sent.expect_err("a replayed recipient must not confirm a delivery");
        assert!(err.to_string().contains(ANOTHER_SESSION), "{err}");
    }

    /// R3: a recorded sender half replayed to a new recipient delivers nothing.
    #[tokio::test]
    async fn a_recorded_sender_half_replayed_to_a_local_recipient_delivers_nothing() {
        let halves = record_honest_session().await;
        let listener = sync_tcp::bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let replay = recorded::replay_listener(listener, halves.from_listener.clone());
        let received = tokio::time::timeout(GUARD, receive_from(&addr)).await.expect("the replay ends, not hangs");
        replay.abort();
        let err = received.err().expect("a replayed sender must not deliver content");
        assert!(err.to_string().contains(ANOTHER_SESSION), "{err}");
    }

    // ── R4: another build's hello gets one sentence, either way ────────────────

    fn old_local_hello() -> Vec<u8> {
        let meta = Sealer::new(PW).metadata();
        let hello = serde_json::to_vec(&json!({"magic": DATA_MAGIC, "version": DATA_VERSION - 1, "streamEncryptionMetadata": meta})).unwrap();
        let mut out = (hello.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&hello);
        out
    }

    #[tokio::test]
    async fn an_old_recipient_ends_a_local_sender_with_the_one_sentence() {
        let listener = sync_tcp::bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let old = tokio::spawn(async move {
            let mut s = TcpStream::connect(&addr).await.unwrap();
            s.write_all(&old_local_hello()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let err = tokio::time::timeout(GUARD, send_on(&listener, &data())).await.expect("no hang").unwrap_err();
        old.abort();
        assert_eq!(err.to_string(), sync_flow::OLDER_PEER);
    }

    #[tokio::test]
    async fn an_old_sender_ends_a_local_recipient_with_the_one_sentence() {
        let listener = sync_tcp::bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let old = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(&old_local_hello()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let err = tokio::time::timeout(GUARD, receive_from(&addr)).await.expect("no hang").err().expect("refused");
        old.abort();
        assert_eq!(err.to_string(), sync_flow::OLDER_PEER);
    }
}
