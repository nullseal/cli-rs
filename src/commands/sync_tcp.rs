//! TCP data transport for `share --sync --local` (task 062).
//!
//! LAN sync does not ride a WebRTC DataChannel (task 062): that needs UDP. On networks
//! where an endpoint agent blocks UDP (Zscaler and friends) ICE never leaves
//! `checking` and the run dies with `DataChannel open failed` — even with both
//! machines on the same subnet, where NAT traversal buys nothing in the first
//! place. So LAN sync moves its frames over a plain TCP socket instead.
//!
//! Nothing is lost by dropping DTLS: `sync_flow::Sealer` already AES-GCM-seals
//! every frame with the password-derived key **before** it reaches the
//! transport, so DTLS was a redundant second layer here.
//!
//! ## Framing — the thing a byte stream gets wrong
//!
//! A DataChannel is message-oriented: one `send_binary` arrives as exactly one
//! event. TCP has no message boundaries, so every sealed blob is length-prefixed:
//!
//! ```text
//! [len u32 BE][sealed bytes]
//! ```
//!
//! matching the `[tag u8][len u32 BE]` convention of `transfer::protocol`. Reads
//! go through `read_exact`, so a short read is reassembled rather than treated as
//! a frame, and two frames arriving in one segment decode as two frames. A bogus
//! length is rejected **before** the buffer is allocated, mirroring the
//! `MAX_FRAME_BYTES` guard in `transfer::protocol`.
//!
//! ## Authentication
//!
//! Any host on the LAN can open the data port, so the seal is the gate: a peer
//! without the password cannot produce a frame that unseals. The **first** unseal
//! failure is fatal — the wire poisons itself and the run aborts.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

use crate::crypto::{Sealed, StreamEncryptionMetadata};
use crate::transfer::protocol::{
    decode_message, encode_frame, Frame, FRAME_HEADER_LEN, MAX_FRAME_BYTES,
};

use super::sync_flow::{Sealer, Unsealer, Wire};

// ── Constants ─────────────────────────────────────────────────────────────────

/// `p2p:metadata.type` value announcing a LAN sync data port over signaling.
pub const ANNOUNCE_KIND: &str = "syncTcp";

/// First message on the data socket, so a stray LAN connection fails loudly
/// instead of being mistaken for the recipient.
const HANDSHAKE_MAGIC: &str = "nullseal-sync-tcp";
/// Data-transport version. Both ends ship together, so a mismatch is a hard error rather than a
/// negotiation. 2: the hello carries only the four key fields and each side's first sealed frame
/// echoes the peer's hello (task 187).
const HANDSHAKE_VERSION: u64 = 2;

/// What a data connection's first (unsealed, key-agreement only) message must
/// say. Sync and the single-payload `--local` transfer (`local_tcp`, task 128)
/// share the handshake code but each has its own magic, so a peer of the other
/// kind is refused with a clear error instead of being mistaken for ours.
///
/// The fields are private and the only two values live in this file, so the one
/// unsealed write ([`handshake`]) can only ever name one of the two known
/// transports.
pub(crate) struct Proto {
    magic: &'static str,
    version: u64,
    /// Whether the hello carries only the four key-agreement fields (`--sync`, task 187) or the whole
    /// stream metadata (the single-payload `--local` hello, which keeps its fields).
    four_key_fields: bool,
    /// The word the error messages use ("sync", "local").
    what: &'static str,
    // The finished I/O-failure sentences, one per message, so the error paths
    // attach a `&'static str` (no closure, no allocation) and each protocol's
    // wording stays exactly what it was.
    cannot_write: &'static str,
    cannot_flush: &'static str,
    closed_early: &'static str,
    closed_mid_frame: &'static str,
    cannot_accept: &'static str,
    cannot_read_peer: &'static str,
}

/// The `--sync --local` data connection.
pub(crate) const SYNC_PROTO: Proto = Proto {
    magic: HANDSHAKE_MAGIC,
    version: HANDSHAKE_VERSION,
    four_key_fields: true,
    what: "sync",
    cannot_write: "cannot write to the sync data connection",
    cannot_flush: "cannot flush the sync data connection",
    closed_early: "the sync data connection closed before the transfer finished",
    closed_mid_frame: "the sync data connection closed mid-frame",
    cannot_accept: "cannot accept on the sync data port",
    cannot_read_peer: "cannot read the sync peer address",
};

/// The single-payload `--local` data connection (task 128): its own magic, so a
/// sync peer and a single-payload peer refuse each other.
pub(crate) const LOCAL_PROTO: Proto = Proto {
    magic: super::local_tcp::DATA_MAGIC,
    version: super::local_tcp::DATA_VERSION,
    four_key_fields: false,
    what: "local",
    cannot_write: "cannot write to the local data connection",
    cannot_flush: "cannot flush the local data connection",
    closed_early: "the local data connection closed before the transfer finished",
    closed_mid_frame: "the local data connection closed mid-frame",
    cannot_accept: "cannot accept on the local data port",
    cannot_read_peer: "cannot read the local peer address",
};

/// How long one accepted connection has to complete its hello. A LAN host that
/// connects and says nothing must not hold the sender's accept loop.
pub(crate) const HELLO_LIMIT: Duration = Duration::from_secs(5);

/// Length-prefix width, `u32` big-endian (the `transfer::protocol` convention).
const LEN_PREFIX_BYTES: usize = 4;

/// Sealing overhead on top of one encoded frame: `[frame index u64 BE]` plus the
/// AES-GCM tag.
const SEAL_OVERHEAD: usize = 8 + 16;

/// Hard upper bound on one length-prefixed message. Derived from the protocol's
/// own `MAX_FRAME_BYTES` guard so the two can never drift apart: anything larger
/// would be rejected by `decode_message` anyway, and we refuse to allocate for it.
pub const MAX_MESSAGE_BYTES: usize = MAX_FRAME_BYTES + FRAME_HEADER_LEN + SEAL_OVERHEAD;

// ── Signaling announcement (pure) ─────────────────────────────────────────────

/// The `p2p:metadata` payload the sender emits once its data listener is bound.
/// Signaling itself is unchanged — this rides the relay the two peers already use.
pub fn announce(host: &str, port: u16) -> Value {
    json!({
        "type": ANNOUNCE_KIND,
        "transferMode": "sync",
        "contentType": "sync",
        "host": host,
        "port": port,
    })
}

/// Is this relayed `p2p:metadata` a sync data-port announcement?
pub fn is_sync_announcement(payload: &Value) -> bool {
    payload["type"].as_str() == Some(ANNOUNCE_KIND)
}

/// Where the receiver should open the data connection.
///
/// The port always comes from the announcement. The host prefers the announced
/// address, but falls back to the address signaling is already running on — that
/// one is known-reachable, so a sender that announced something unusable still
/// works.
pub fn data_addr(signaling_addr: &str, payload: &Value) -> Result<String> {
    let port = payload["port"]
        .as_u64()
        .filter(|p| *p > 0 && *p <= u16::MAX as u64)
        .ok_or_else(|| anyhow!("The sender announced no usable sync data port."))?
        as u16;
    let host = payload["host"]
        .as_str()
        .filter(|h| h.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .unwrap_or_else(|| host_of(signaling_addr));
    Ok(join_host_port(&host, port))
}

/// Strip the `:port` from an `ip:port` (or bracketed IPv6) signaling address.
pub(crate) fn host_of(addr: &str) -> String {
    if let Some(end) = addr.rfind(']') {
        return addr[..=end].to_string();
    }
    match addr.rsplit_once(':') {
        Some((host, _)) => host.to_string(),
        None => addr.to_string(),
    }
}

/// `host:port`, bracketing a bare IPv6 literal.
pub(crate) fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// ── Error text (pure, so the wording is testable) ─────────────────────────────

/// Shown when no peer opened the data connection in time. Names the one thing an
/// operator can act on — TCP reachability of the data port.
pub fn accept_timeout_error(port: u16, secs: u64) -> String {
    format!(
        "The recipient did not open the sync data connection on port {port} within {secs}s. \
         The two sides agreed over signaling, so the data port itself is being blocked — \
         check the local firewall or endpoint-protection agent for inbound TCP {port}."
    )
}

/// Shown when the receiver cannot reach the announced data port.
pub fn connect_error(addr: &str, cause: &str) -> String {
    format!(
        "Cannot reach the sender's sync data port at {addr}: {cause}. \
         Signaling succeeded, so the sender is up — check that TCP to {addr} is \
         permitted by the firewall or endpoint-protection agent on either host."
    )
}

/// Shown when the connection is accepted but the handshake never completes.
pub fn connect_timeout_error(addr: &str, secs: u64) -> String {
    format!(
        "No answer from the sync data port at {addr} within {secs}s — the connection \
         was not completed. Check the firewall or endpoint-protection agent on either host."
    )
}

/// The first sealed frame that does not decrypt means the peer does not hold the
/// password. It is fatal: there is no legitimate way to produce a bad frame.
pub fn wrong_password_error() -> String {
    "Wrong password — the peer's sealed frame could not be decrypted, so the sync was aborted."
        .to_string()
}

// ── Length-prefixed messages ──────────────────────────────────────────────────

/// Put one **sealed** message on the socket — the only way transfer data
/// reaches this wire.
///
/// Takes [`Sealed`], which only `crate::crypto` can mint, so a future edit
/// cannot write a plaintext frame here without a compile error. `what` is the
/// word the error messages use ("sync", "local"); the finished sentences come
/// from `proto`.
pub(crate) async fn write_sealed_for<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    payload: &Sealed,
    proto: &Proto,
) -> Result<()> {
    write_framed_for(w, payload.as_bytes(), proto).await
}

/// Write one length-prefixed message. Prefix and payload go out in a single
/// `write_all` so a small control frame is never split across two segments for
/// no reason.
///
/// **Plaintext-capable, and private on purpose.** It has exactly two callers:
/// [`write_sealed_for`] above, and the key-agreement handshake, which *must* be in
/// the clear — it carries the salt and base IV the peer needs in order to
/// derive the key in the first place (public parameters, never user data, never
/// the password). Anything else that needs the socket goes through
/// [`write_sealed_for`].
async fn write_framed_for<W: AsyncWriteExt + Unpin>(w: &mut W, payload: &[u8], proto: &Proto) -> Result<()> {
    if payload.len() > MAX_MESSAGE_BYTES {
        bail!(
            "refusing to send a {}-byte {} message (max {MAX_MESSAGE_BYTES})",
            payload.len(),
            proto.what
        );
    }
    let mut out = Vec::with_capacity(LEN_PREFIX_BYTES + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    w.write_all(&out).await.context(proto.cannot_write)?;
    w.flush().await.context(proto.cannot_flush)?;
    Ok(())
}

/// Read exactly one length-prefixed message.
///
/// `read_exact` is what makes this correct on a byte stream: a short read is
/// normal and gets reassembled, and only `len` bytes are consumed, so a second
/// message sharing the same segment stays intact for the next call. `what` is
/// the word the error messages use ("sync", "local").
pub(crate) async fn read_message_for<R: AsyncReadExt + Unpin>(r: &mut R, proto: &Proto) -> Result<Vec<u8>> {
    let what = proto.what;
    let mut len_buf = [0u8; LEN_PREFIX_BYTES];
    r.read_exact(&mut len_buf).await.context(proto.closed_early)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    // Guarded BEFORE the allocation: a bogus prefix must never make us reserve
    // gigabytes (same rule as `transfer::protocol`'s decode guard).
    if len > MAX_MESSAGE_BYTES {
        bail!("the peer announced a {len}-byte {what} message (max {MAX_MESSAGE_BYTES}) — refusing it");
    }
    if len == 0 {
        bail!("the peer sent an empty {what} message");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.context(proto.closed_mid_frame)?;
    Ok(buf)
}

// ── The wire ──────────────────────────────────────────────────────────────────

/// A [`Wire`] over a TCP socket: the same sealed frames the DataChannel carried,
/// length-prefixed so the byte stream keeps its message boundaries.
pub struct TcpWire {
    read: BufReader<OwnedReadHalf>,
    write: OwnedWriteHalf,
    sealer: Sealer,
    unsealer: Unsealer,
    /// Set on the first unseal failure — the run is over, and every later call
    /// fails with the same reason instead of reading more attacker-chosen bytes.
    poisoned: bool,
    /// Why it ended (a wrong password, or a frame out of order, task 179).
    reason: String,
    peer: SocketAddr,
}

/// Never print the keys: only the peer and whether the wire is still usable.
impl std::fmt::Debug for TcpWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpWire")
            .field("peer", &self.peer)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl TcpWire {
    /// The peer this wire is talking to (for the `--verbose` evidence line).
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// Half-close so the peer sees EOF rather than a reset once we are done.
    pub async fn shutdown(&mut self) {
        let _ = self.write.shutdown().await;
    }
}

impl Wire for TcpWire {
    /// One message carries a whole protocol frame: [`MAX_MESSAGE_BYTES`] counts the header, the
    /// index and the tag on top of the frame's largest payload.
    fn max_delete_payload(&self) -> usize {
        MAX_FRAME_BYTES
    }

    async fn send(&mut self, frame: &Frame) -> Result<()> {
        let sealed = self.sealer.seal(&encode_frame(frame)?)?;
        write_sealed_for(&mut self.write, &sealed, &SYNC_PROTO).await
    }

    async fn recv(&mut self) -> Result<Frame> {
        if self.poisoned {
            bail!(self.reason.clone());
        }
        let sealed = read_message_for(&mut self.read, &SYNC_PROTO).await?;
        let plaintext = match self.unsealer.unseal(&sealed) {
            Ok(p) => p,
            Err(e) => {
                self.poisoned = true;
                self.reason = super::sync_flow::unseal_failure(e).to_string();
                bail!(self.reason.clone());
            }
        };
        Ok(decode_message(&plaintext)?)
    }
}

// ── Establishing the connection ───────────────────────────────────────────────

/// Bind the sender's data listener on the same IP the relay already uses, so
/// `-a <ip>` and mDNS discovery keep working unchanged. Port 0 = ephemeral; the
/// caller announces whatever the OS handed out.
pub async fn bind_data_listener(ip: &str) -> Result<TcpListener> {
    let bind = join_host_port(ip, 0);
    TcpListener::bind(&bind)
        .await
        .with_context(|| format!("cannot bind the sync data listener on {bind}"))
}

/// The socket halves plus the peer's stream metadata, once the handshake passed.
pub(crate) type Handshaken = (BufReader<OwnedReadHalf>, OwnedWriteHalf, SocketAddr, StreamEncryptionMetadata);

/// TCP keepalive on every LAN data socket (row 59, decision D2): the first probe after 30 s of
/// silence, then one every 10 s; 5 unanswered probes end the connection (about 80 s). A host on the
/// path that answers the probes is out of scope (D2).
pub(crate) const LAN_KEEPALIVE: socket2::TcpKeepalive = socket2::TcpKeepalive::new()
    .with_time(Duration::from_secs(30))
    .with_interval(Duration::from_secs(10))
    .with_retries(5);

/// Exchange stream-encryption metadata over one connection.
///
/// Both sides write their own metadata before reading the peer's — the messages
/// are small enough to fit the socket buffers, so this never deadlocks. Salt and
/// base IV are public parameters; the password never travels.
///
/// Takes the caller's already-keyed [`Sealer`] rather than a password on purpose:
/// key derivation is 250k PBKDF2 rounds, so a connection that turns out to be LAN
/// noise must not cost one (the accept loop would otherwise burn a derivation per
/// port scan). The only thing it puts in the clear is that sealer's key-agreement
/// parameters, so there is no way to hand it anything else.
pub(crate) async fn handshake(
    stream: TcpStream,
    sealer: &Sealer,
    proto: &Proto,
) -> Result<Handshaken> {
    let our_meta = sealer.metadata();
    // Control frames are tiny and strictly ping-pong per file; Nagle would add a
    // round-trip delay to every one of them.
    let _ = stream.set_nodelay(true);
    // Row 59: a peer that sleeps or leaves mid-transfer sends no FIN or RST, and the side waiting
    // for its next frame has nothing unacknowledged, so TCP alone would wait for good. Probes carry
    // no payload. Best effort, like `set_nodelay`: a platform that refuses keeps today's behaviour.
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&LAN_KEEPALIVE);
    let peer = stream.peer_addr().context(proto.cannot_read_peer)?;
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    // A `--sync` hello names the four key-agreement fields and nothing else (task 187, bug 7).
    let key_params = if proto.four_key_fields { json!(our_meta.sync_key_agreement()) } else { json!(our_meta) };
    let hello = serde_json::to_vec(&json!({
        "magic": proto.magic,
        "version": proto.version,
        "streamEncryptionMetadata": key_params,
    }))?;
    // Deliberately unsealed: this is the key agreement itself (salt + base IV).
    write_framed_for(&mut writer, &hello, proto).await?;

    let peer_meta = parse_handshake_for(&read_message_for(&mut reader, proto).await?, proto)?;
    Ok((reader, writer, peer, peer_meta))
}

/// Assemble the wire once a handshake has passed and the peer's parameters have
/// produced a usable [`Unsealer`] (the second key derivation of the session).
fn wire_from(handshaken: Handshaken, sealer: Sealer, unsealer: Unsealer) -> TcpWire {
    let (read, write, peer, _peer_meta) = handshaken;
    TcpWire { read, write, sealer, unsealer, poisoned: false, reason: String::new(), peer }
}

/// Validate the peer's handshake message and extract its stream metadata. Pure,
/// so the rejection paths are unit-testable without a socket.
pub(crate) fn parse_handshake_for(bytes: &[u8], proto: &Proto) -> Result<StreamEncryptionMetadata> {
    let what = proto.what;
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| anyhow!("the peer on the {what} data port is not a NullSeal {what} peer"))?;
    if value["magic"].as_str() != Some(proto.magic) {
        bail!("the peer on the {what} data port is not a NullSeal {what} peer");
    }
    match value["version"].as_u64() {
        Some(v) if v == proto.version => {}
        Some(v) if v > proto.version => return Err(super::sync_flow::OtherVersion(super::sync_flow::NEWER_PEER).into()),
        _ => return Err(super::sync_flow::OtherVersion(super::sync_flow::OLDER_PEER).into()),
    }
    let key_params = &value["streamEncryptionMetadata"];
    let meta: StreamEncryptionMetadata = if proto.four_key_fields {
        super::sync_flow::read_sync_key_agreement(key_params).map_err(|refusal| match refusal {
            super::sync_flow::KeyFieldsRefusal::Older => anyhow::Error::new(super::sync_flow::OtherVersion(super::sync_flow::OLDER_PEER)),
            super::sync_flow::KeyFieldsRefusal::Invalid(e) => anyhow!("the peer sent invalid {what} encryption metadata: {e}"),
        })?
    } else {
        serde_json::from_value(key_params.clone())
            .map_err(|e| anyhow!("the peer sent invalid {what} encryption metadata: {e}"))?
    };
    // Our own `Sealer` always sends the one fixed iteration count, so a peer of
    // ours never sends another. `validate_kdf_params` only has a floor (a server
    // is allowed to raise the count for the online path); here a larger count
    // would make the sender derive for tens of minutes on its runtime thread for
    // anyone on the LAN who can reach the port, so it is refused outright.
    if meta.iterations != crate::crypto::ITERATIONS {
        bail!("the peer on the {what} data port asked for an unsupported key-derivation setting");
    }
    Ok(meta)
}

/// Where the data connections come from: a bound [`TcpListener`] in production,
/// a scripted source in the tests that need `accept` to fail.
pub(crate) trait Incoming {
    async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)>;
    /// The port to name in the log.
    fn port(&self) -> u16;
}

impl Incoming for TcpListener {
    async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        TcpListener::accept(self).await
    }
    fn port(&self) -> u16 {
        self.local_addr().map(|a| a.port()).unwrap_or(0)
    }
}

/// An `accept` error that belongs to one queued connection, not to the listener:
/// skip it and keep listening. Anything else (no file descriptors left, a closed
/// listener) is a real failure.
fn is_stray_accept_error(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset)
}

/// Accept connections on `listener` until one completes the handshake and its
/// key-agreement parameters give a usable [`Unsealer`], or the budget runs out
/// (`None`).
///
/// A connection that fails — a LAN scanner, a stale process, a peer of the other
/// kind, one whose hello does not arrive within `hello_limit`, one whose salt or
/// IV is malformed — is dropped and the loop keeps listening, so noise cannot end
/// the wait or abort the sender. Strays are served one at a time: a stray that
/// stalls delays a real recipient by at most `hello_limit`. What keeps a stray
/// from getting any data is the seal, not this loop — a peer that passes the
/// hello without the password still fails its first unseal, which is fatal.
/// The listener is only borrowed: a caller that wants one connection per session
/// drops it, a caller that supports a reconnect keeps it.
pub(crate) async fn accept_handshaken<L: Incoming>(
    listener: &L,
    sealer: &mut Sealer,
    password: &str,
    budget: Duration,
    hello_limit: Duration,
    proto: &Proto,
) -> Result<Option<(Handshaken, Unsealer)>> {
    super::log::event(&format!(
        "waiting up to {}s for the recipient's data connection on port {}",
        budget.as_secs(),
        listener.port()
    ));
    let accepting = async {
        loop {
            let (stream, from) = match listener.accept().await {
                Ok(accepted) => accepted,
                // A connection that was reset or aborted while it sat in the
                // queue is a stray like any other: the next one may be the
                // recipient.
                Err(e) if is_stray_accept_error(&e) => {
                    super::log::event(&format!("ignoring a connection lost while queued: {e}"));
                    continue;
                }
                Err(e) => return Err(anyhow::Error::new(e).context(proto.cannot_accept)),
            };
            super::log::event(&format!("data connection accepted from {from}; exchanging keys"));
            let stray = match tokio::time::timeout(hello_limit, handshake(stream, sealer, proto)).await {
                Ok(Ok(handshaken)) => match sealer.unsealer_for(&handshaken.3, password) {
                    Ok(unsealer) => return Ok::<(Handshaken, Unsealer), anyhow::Error>((handshaken, unsealer)),
                    Err(e) => e.to_string(),
                },
                // A NullSeal peer of another version is not noise: it ends the wait, with the sentence.
                Ok(Err(e)) if e.downcast_ref::<super::sync_flow::OtherVersion>().is_some() => return Err(e),
                Ok(Err(e)) => e.to_string(),
                Err(_) => format!("no hello within {}s", hello_limit.as_secs()),
            };
            super::log::event(&format!("ignoring {from} on the {} data port: {stray}", proto.what));
        }
    };
    match tokio::time::timeout(budget, accepting).await {
        Ok(result) => Ok(Some(result?)),
        Err(_) => Ok(None),
    }
}

/// Sender side: accept **one** data connection, bounded by
/// [`crate::retry::SYNC_DATA_TIMEOUT_SECS`].
///
/// The listener is consumed and dropped on return, so any further connection is
/// refused for the rest of the session.
pub async fn accept_data(listener: TcpListener, password: &str) -> Result<TcpWire> {
    accept_data_within(
        listener,
        password,
        Duration::from_secs(crate::retry::SYNC_DATA_TIMEOUT_SECS),
    )
    .await
}

async fn accept_data_within(
    listener: TcpListener,
    password: &str,
    budget: Duration,
) -> Result<TcpWire> {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    // Derived once, outside the loop: a rejected connection must cost no crypto,
    // and nothing sealed was ever emitted on one, so the sealer stays valid.
    let mut sealer = Sealer::new(password);
    let Some((handshaken, unsealer)) =
        accept_handshaken(&listener, &mut sealer, password, budget, HELLO_LIMIT, &SYNC_PROTO).await?
    else {
        bail!(accept_timeout_error(port, budget.as_secs()));
    };
    Ok(wire_from(handshaken, sealer, unsealer))
    // `listener` drops here: one data connection per session.
}

/// Receiver side: connect to the announced data port, bounded the same way.
pub async fn connect_data(addr: &str, password: &str) -> Result<TcpWire> {
    connect_data_within(
        addr,
        password,
        Duration::from_secs(crate::retry::SYNC_DATA_TIMEOUT_SECS),
    )
    .await
}

async fn connect_data_within(addr: &str, password: &str, budget: Duration) -> Result<TcpWire> {
    super::log::event(&format!("opening a TCP data connection to {addr}"));
    // Derived before the connection opens: the sender gives a new connection only
    // `HELLO_LIMIT` to say hello, and this derivation must not eat into it.
    let mut sealer = Sealer::new(password);
    let stream = match tokio::time::timeout(budget, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => bail!(connect_error(addr, &e.to_string())),
        Err(_) => bail!(connect_timeout_error(addr, budget.as_secs())),
    };
    super::log::event("data connection open; exchanging keys");
    let handshaken = match tokio::time::timeout(budget, handshake(stream, &sealer, &SYNC_PROTO)).await {
        Ok(result) => result?,
        Err(_) => bail!(connect_timeout_error(addr, budget.as_secs())),
    };
    let unsealer = sealer.unsealer_for(&handshaken.3, password)?;
    Ok(wire_from(handshaken, sealer, unsealer))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::manage::wire_canary;
    use crate::transfer::protocol::{ControlFrame, TransferMode};

    // ── Announcement / addressing (pure) ─────────────────────────────────────

    #[test]
    fn the_announcement_is_recognisable_and_carries_the_port() {
        let ann = announce("192.168.1.20", 54321);
        assert!(is_sync_announcement(&ann));
        assert_eq!(ann["port"].as_u64(), Some(54321));
        assert_eq!(ann["transferMode"], "sync");
        // Anything else relayed on p2p:metadata must not be mistaken for it.
        assert!(!is_sync_announcement(&json!({"type": "metadata", "contentType": "file"})));
        assert!(!is_sync_announcement(&json!({})));
    }

    /// The one `p2p:metadata` a `--sync --local` sender emits goes through the
    /// relay (task 103 audit): network coordinates and the mode, nothing derived
    /// from the folder. Adding a field here must be a deliberate decision.
    #[test]
    fn the_announcement_carries_only_the_mode_and_the_network_address() {
        let ann = announce("192.168.1.20", 54321);
        let mut fields: Vec<&str> = ann.as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort_unstable();
        assert_eq!(fields, ["contentType", "host", "port", "transferMode", "type"]);
        assert_eq!(ann["contentType"], "sync");
        assert_eq!(ann["host"], "192.168.1.20");
    }

    #[test]
    fn data_addr_prefers_the_announced_host_and_always_takes_the_port() {
        let ann = announce("192.168.1.20", 5000);
        assert_eq!(data_addr("192.168.1.20:7777", &ann).unwrap(), "192.168.1.20:5000");
        // A useless announced host falls back to the signaling host, which is
        // known-reachable — the port is still the announced one.
        let odd = json!({"type": ANNOUNCE_KIND, "host": "not-an-ip", "port": 5000});
        assert_eq!(data_addr("10.0.0.4:9999", &odd).unwrap(), "10.0.0.4:5000");
        let hostless = json!({"type": ANNOUNCE_KIND, "port": 5000});
        assert_eq!(data_addr("127.0.0.1:1234", &hostless).unwrap(), "127.0.0.1:5000");
    }

    #[test]
    fn data_addr_rejects_a_missing_or_impossible_port() {
        for bad in [json!({}), json!({"port": 0}), json!({"port": 70000}), json!({"port": "x"})] {
            assert!(data_addr("127.0.0.1:1", &bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn ipv6_hosts_stay_bracketed() {
        assert_eq!(join_host_port("fe80::1", 42), "[fe80::1]:42");
        assert_eq!(host_of("[fe80::1]:9000"), "[fe80::1]");
        assert_eq!(host_of("127.0.0.1:9000"), "127.0.0.1");
        assert_eq!(host_of("127.0.0.1"), "127.0.0.1");
    }

    // ── Handshake validation (pure) ──────────────────────────────────────────

    #[test]
    fn a_foreign_peer_is_rejected_by_the_handshake() {
        assert!(parse_handshake_for(b"GET / HTTP/1.1", &SYNC_PROTO).is_err());
        assert!(parse_handshake_for(br#"{"magic":"something-else"}"#, &SYNC_PROTO).is_err());
        let wrong_version = format!(
            r#"{{"magic":"{HANDSHAKE_MAGIC}","version":99,"streamEncryptionMetadata":{{}}}}"#
        );
        let err = parse_handshake_for(wrong_version.as_bytes(), &SYNC_PROTO).unwrap_err().to_string();
        assert_eq!(err, crate::commands::sync_flow::NEWER_PEER);
    }

    // ── Framing over a real socket ───────────────────────────────────────────

    /// A connected localhost socket pair, split into "the reader under test" and
    /// "a raw writer we control byte by byte".
    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connecting = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server, _) = listener.accept().await.unwrap();
        (connecting.await.unwrap(), server)
    }

    pub(super) fn framed(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn a_message_split_across_reads_is_reassembled() {
        // The DataChannel→TCP hazard: one logical message arriving in pieces must
        // NOT be read as a short frame.
        let (mut client, server) = socket_pair().await;
        let mut server = BufReader::new(server);
        let payload = vec![0xAB; 40_000];
        let wire_bytes = framed(&payload);

        tokio::spawn(async move {
            // Deliberately split mid-length-prefix, then mid-payload.
            client.write_all(&wire_bytes[..2]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            client.write_all(&wire_bytes[2..9]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            client.write_all(&wire_bytes[9..20_000]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            client.write_all(&wire_bytes[20_000..]).await.unwrap();
            client.flush().await.unwrap();
        });

        assert_eq!(read_message_for(&mut server, &SYNC_PROTO).await.unwrap(), payload);
    }

    #[tokio::test]
    async fn two_messages_in_one_segment_decode_as_two_messages() {
        // The mirror hazard: coalesced writes must not be read as one frame.
        let (mut client, server) = socket_pair().await;
        let mut server = BufReader::new(server);
        let mut both = framed(b"first frame");
        both.extend_from_slice(&framed(b"second frame"));
        client.write_all(&both).await.unwrap();
        client.flush().await.unwrap();

        assert_eq!(read_message_for(&mut server, &SYNC_PROTO).await.unwrap(), b"first frame");
        assert_eq!(read_message_for(&mut server, &SYNC_PROTO).await.unwrap(), b"second frame");
    }

    #[tokio::test]
    async fn an_oversized_length_is_rejected_before_anything_is_allocated() {
        let (mut client, server) = socket_pair().await;
        let mut server = BufReader::new(server);
        // 4 GiB announced, zero bytes ever sent: the guard must fire on the
        // prefix alone, not by trying to fill a 4 GiB buffer.
        client.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        client.flush().await.unwrap();

        let err = tokio::time::timeout(Duration::from_secs(5), read_message_for(&mut server, &SYNC_PROTO))
            .await
            .expect("the guard must fire immediately, not block on a huge read")
            .expect_err("an oversized length must be refused");
        assert!(err.to_string().contains("refusing it"), "{err}");
    }

    #[tokio::test]
    async fn a_message_over_the_cap_is_refused_on_the_way_out_too() {
        let (mut client, _server) = socket_pair().await;
        let err = write_framed_for(&mut client, &vec![0u8; MAX_MESSAGE_BYTES + 1], &SYNC_PROTO)
            .await
            .expect_err("an oversized payload must not be written");
        assert!(err.to_string().contains("refusing to send"), "{err}");
    }

    #[tokio::test]
    async fn a_truncated_stream_is_a_clean_error_not_a_hang() {
        let (client, server) = socket_pair().await;
        let mut server = BufReader::new(server);
        drop(client);
        assert!(read_message_for(&mut server, &SYNC_PROTO).await.is_err());
    }

    // ── The wire end to end (real sockets + real sealing) ────────────────────

    /// A connected `TcpWire` pair, established the way the CLI does it.
    pub(super) async fn wire_pair(sender_pw: &str, receiver_pw: &str) -> (TcpWire, TcpWire) {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let pw = receiver_pw.to_string();
        let connecting = tokio::spawn(async move { connect_data(&addr, &pw).await });
        let accepted = accept_data(listener, sender_pw).await.unwrap();
        (accepted, connecting.await.unwrap().unwrap())
    }

    /// Task 313, fix pass 1: on TCP one frame carries `MAX_FRAME_BYTES` of payload (the message limit
    /// counts the header, the index and the tag on top), so a prune list of that size stays one
    /// `Delete` frame and the sync finishes; one byte more is two.
    #[tokio::test]
    async fn a_prune_list_that_fits_one_frame_on_tcp_is_one_frame_and_one_byte_more_is_two() {
        use super::super::sync_flow::prune_fixture::prune_over;
        for (extra, frames) in [(0, 1), (1, 2)] {
            let (a, b) = within_setup("the wire", wire_pair("prune-pass", "prune-pass")).await;
            let deletes = within_setup("the prune", prune_over(a, b, MAX_FRAME_BYTES + extra)).await;
            assert_eq!(deletes.len(), frames, "{deletes:?}");
            if extra == 0 {
                assert_eq!(deletes[0], MAX_FRAME_BYTES);
            }
        }
    }

    /// Row 59: both ends of a LAN data connection have TCP keepalive on, with the configured idle
    /// time, interval and probe count. A peer that vanishes (no FIN, no RST) cannot be produced on
    /// loopback, so this pins the socket options rather than the ~80 s outcome.
    #[tokio::test]
    async fn both_lan_data_sockets_have_tcp_keepalive_with_the_configured_timings() {
        let (a, b) = wire_pair("pw-t268", "pw-t268").await;
        for (side, w) in [("accepted", &a), ("connected", &b)] {
            let s = socket2::SockRef::from(w.write.as_ref());
            assert!(s.keepalive().unwrap(), "the {side} socket has SO_KEEPALIVE off");
            #[cfg(not(windows))]
            {
                assert_eq!(s.tcp_keepalive_time().unwrap(), Duration::from_secs(30), "{side}");
                assert_eq!(s.tcp_keepalive_interval().unwrap(), Duration::from_secs(10), "{side}");
                assert_eq!(s.tcp_keepalive_retries().unwrap(), 5, "{side}");
            }
        }
    }

    #[tokio::test]
    async fn frames_round_trip_in_both_directions_over_a_real_socket() {
        let (mut a, mut b) = wire_pair("tcp-wire-pass", "tcp-wire-pass").await;
        assert_eq!(a.peer_addr().ip().to_string(), "127.0.0.1");

        a.send(&Frame::Control(ControlFrame::Hello {
            proto_version: 1,
            mode: TransferMode::Sync,
            folder: Some("proj".into()),
        }))
        .await
        .unwrap();
        a.send(&Frame::Chunk(b"payload bytes".to_vec())).await.unwrap();

        assert!(matches!(
            b.recv().await.unwrap(),
            Frame::Control(ControlFrame::Hello { mode: TransferMode::Sync, .. })
        ));
        assert_eq!(b.recv().await.unwrap(), Frame::Chunk(b"payload bytes".to_vec()));

        // …and back the other way, proving each direction has its own keyed stream.
        b.send(&Frame::Control(ControlFrame::FileOk { path: "a.txt".into() })).await.unwrap();
        assert_eq!(
            a.recv().await.unwrap(),
            Frame::Control(ControlFrame::FileOk { path: "a.txt".into() })
        );
    }

    #[tokio::test]
    async fn a_multi_megabyte_payload_survives_the_byte_stream_intact() {
        // Small frames hide framing bugs; megabytes of chunks do not. This is the
        // shape a real file takes: many STREAM_CHUNK_SIZE chunks back to back.
        let (mut a, mut b) = wire_pair("tcp-bulk-pass", "tcp-bulk-pass").await;
        let chunk_size = crate::crypto::STREAM_CHUNK_SIZE;
        let total = 3 * 1024 * 1024;
        let chunks = total / chunk_size;

        let sending = tokio::spawn(async move {
            for i in 0..chunks {
                let body = vec![(i % 251) as u8; chunk_size];
                a.send(&Frame::Chunk(body)).await.unwrap();
            }
            a
        });

        let mut received = 0usize;
        for i in 0..chunks {
            match b.recv().await.unwrap() {
                Frame::Chunk(body) => {
                    assert_eq!(body.len(), chunk_size, "chunk {i} lost its boundary");
                    assert!(
                        body.iter().all(|byte| *byte == (i % 251) as u8),
                        "chunk {i} is corrupt — frames were mis-aligned"
                    );
                    received += body.len();
                }
                other => panic!("expected a chunk, got {other:?}"),
            }
        }
        assert_eq!(received, total);
        sending.await.unwrap();
    }

    #[tokio::test]
    async fn the_first_unseal_failure_is_fatal() {
        // Nothing on the LAN can produce a frame that unseals without the
        // password, so one bad frame ends the run — and stays ended.
        let (mut a, mut b) = wire_pair("the-real-password", "a-different-password").await;
        a.send(&Frame::Control(ControlFrame::Hello {
            proto_version: 1,
            mode: TransferMode::Sync,
            folder: Some("proj".into()),
        }))
        .await
        .unwrap();

        let err = b.recv().await.expect_err("a wrong password must not decode");
        assert_eq!(err.to_string(), wrong_password_error());
        // Poisoned: a second read fails without touching the socket again.
        let err = tokio::time::timeout(Duration::from_secs(5), b.recv())
            .await
            .expect("a poisoned wire must answer at once, not read the socket again")
            .expect_err("the wire stays dead");
        assert_eq!(err.to_string(), wrong_password_error());
    }

    // ── Bounded establishment ────────────────────────────────────────────────

    #[tokio::test]
    async fn accept_times_out_instead_of_waiting_forever() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let err = accept_data_within(listener, "pw", Duration::from_millis(150))
            .await
            .expect_err("an absent recipient must time out, not hang");
        assert_eq!(err.to_string(), accept_timeout_error(port, 0));
        assert!(err.to_string().contains(&port.to_string()));
    }

    #[tokio::test]
    async fn connect_times_out_when_the_data_port_never_answers_the_handshake() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let silent = async {
            let _held = listener.accept().await.unwrap(); // accepts, never speaks
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let (_, got) = tokio::join!(silent, connect_data_within(&addr, "pw", Duration::from_millis(150)));
        assert_eq!(got.unwrap_err().to_string(), connect_timeout_error(&addr, 0));
    }

    #[tokio::test]
    async fn connect_reports_an_unreachable_data_port() {
        // Bind then drop, so the port is (almost certainly) closed.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);
        let err = connect_data_within(&addr, "pw", Duration::from_secs(5))
            .await
            .expect_err("a closed port must be reported, not retried forever");
        assert!(err.to_string().contains(&addr), "{err}");
        assert!(err.to_string().contains("firewall"), "{err}");
    }

    /// Rejecting noise must also be *cheap*: the accept loop derives its key once
    /// up front, so a port scan costs no PBKDF2 and cannot eat the accept budget.
    #[tokio::test]
    async fn stray_lan_noise_does_not_steal_the_recipients_slot() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let noise_addr = addr.clone();
        tokio::spawn(async move {
            // A port scanner: connects, says something that is not our handshake.
            if let Ok(mut junk) = TcpStream::connect(&noise_addr).await {
                let _ = junk.write_all(&framed(b"GET / HTTP/1.1")).await;
                let _ = junk.flush().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let real = tokio::spawn(async move { connect_data(&addr, "slot-pass").await });
        let mut server = accept_data(listener, "slot-pass")
            .await
            .expect("the real recipient must still get through");
        let mut client = real.await.unwrap().unwrap();

        server.send(&Frame::Chunk(b"ok".to_vec())).await.unwrap();
        assert_eq!(client.recv().await.unwrap(), Frame::Chunk(b"ok".to_vec()));
    }

    /// The shared accept helper (sync and `--local` both use it): a connection
    /// that never sends its hello is dropped after the hello limit, so it cannot
    /// hold the accept loop for the whole budget.
    #[tokio::test]
    async fn a_connection_that_never_sends_its_hello_is_dropped_after_the_hello_limit() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut sealer = Sealer::new("hello-pass");
        // The stray holds its connection until the accept is over, so only the hello
        // limit can free the loop for the real peer.
        let (over_tx, over) = tokio::sync::oneshot::channel::<()>();
        let silent = async {
            let held = TcpStream::connect(&addr).await.unwrap(); // says nothing
            let _ = over.await;
            drop(held);
        };
        let real = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let stream = TcpStream::connect(&addr).await.unwrap();
            let theirs = Sealer::new("hello-pass");
            tokio::time::timeout(Duration::from_secs(30), handshake(stream, &theirs, &SYNC_PROTO)).await.map(|r| r.map(|_| ()))
        };
        let accepting = async {
            let accepting = accept_handshaken(&listener, &mut sealer, "hello-pass", Duration::from_secs(60), Duration::from_millis(200), &SYNC_PROTO);
            // The 30 s limit stands in for the 60 s budget: a stray that held the loop would use all of it.
            let accepted = tokio::time::timeout(Duration::from_secs(30), accepting).await;
            let _ = over_tx.send(());
            accepted
        };
        let (accepted, real, ()) = tokio::join!(accepting, real, silent);
        let accepted = accepted.expect("the stray held the accept loop for the budget");
        assert!(accepted.unwrap().is_some(), "the real peer got through");
        real.expect("the real peer was never served").unwrap();
    }

    /// A hello with a malformed salt is a stray too: it must not abort the accept
    /// (it must not surface as an error through `?` from the wire's assembly).
    #[tokio::test]
    async fn a_hello_with_a_malformed_salt_is_dropped_and_the_accept_keeps_listening() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut sealer = Sealer::new("salt-pass");
        let bad = serde_json::to_vec(&json!({
            "magic": HANDSHAKE_MAGIC,
            "version": HANDSHAKE_VERSION,
            "streamEncryptionMetadata": {
                "kdf": "PBKDF2", "iterations": 250_000,
                "salt": "!!not base64!!", "baseIv": "AAAAAAAAAAAAAAAA"
            }
        }))
        .unwrap();
        let stray = async {
            let mut junk = TcpStream::connect(&addr).await.unwrap();
            junk.write_all(&framed(&bad)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
        };
        let real = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            connect_data(&addr, "salt-pass").await
        };
        let accepting = accept_handshaken(&listener, &mut sealer, "salt-pass", Duration::from_secs(60), HELLO_LIMIT, &SYNC_PROTO);
        let (accepted, real, ()) = tokio::join!(accepting, real, stray);
        assert!(accepted.unwrap().is_some(), "the malformed hello did not end the wait");
        real.unwrap();
    }

    /// The I/O failure messages are byte-for-byte what sync always said, and the
    /// local transport says the same thing with its own word.
    #[tokio::test]
    async fn the_io_failure_messages_name_the_transport_they_belong_to() {
        let (client, server) = socket_pair().await;
        let mut reader = BufReader::new(server);
        drop(client);
        let before = read_message_for(&mut reader, &SYNC_PROTO).await.unwrap_err();
        assert_eq!(before.to_string(), "the sync data connection closed before the transfer finished");
        let before = read_message_for(&mut reader, &LOCAL_PROTO).await.unwrap_err();
        assert_eq!(before.to_string(), "the local data connection closed before the transfer finished");

        let (mut client, server) = socket_pair().await;
        let mut reader = BufReader::new(server);
        client.write_all(&[0, 0, 0, 9, 1]).await.unwrap();
        drop(client);
        let mid = read_message_for(&mut reader, &SYNC_PROTO).await.unwrap_err();
        assert_eq!(mid.to_string(), "the sync data connection closed mid-frame");
        assert_eq!(SYNC_PROTO.what, "sync");
        assert_eq!(LOCAL_PROTO.what, "local");

        // A write to a socket whose peer is gone fails eventually; the message
        // names the transport (the flush message is the same wording).
        for (proto, want) in [(&SYNC_PROTO, "cannot write to the sync data connection"), (&LOCAL_PROTO, "cannot write to the local data connection")] {
            let (mut client, server) = socket_pair().await;
            drop(server);
            let mut write_err = None;
            for _ in 0..400 {
                if let Err(e) = write_framed_for(&mut client, &vec![0u8; 65_536], proto).await {
                    write_err = Some(e.to_string());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let write_err = write_err.expect("writing to a closed peer eventually fails");
            assert!(write_err == want || write_err == want.replace("write to", "flush"), "{write_err}");
        }
    }

    // ── The iteration count is fixed ─────────────────────────────────────────

    /// A well-formed hello for `proto` whose key-agreement parameters name
    /// `iterations` rounds.
    fn hello_with_iterations(proto: &Proto, iterations: u32) -> Vec<u8> {
        let mut meta = Sealer::new("iterations-pass").metadata();
        meta.iterations = iterations;
        let key_params = if proto.four_key_fields { json!(meta.sync_key_agreement()) } else { json!(meta) };
        serde_json::to_vec(&json!({
            "magic": proto.magic,
            "version": proto.version,
            "streamEncryptionMetadata": key_params,
        }))
        .unwrap()
    }

    #[test]
    fn a_hello_naming_any_other_iteration_count_is_refused_before_a_key_is_derived() {
        for proto in [&SYNC_PROTO, &LOCAL_PROTO] {
            parse_handshake_for(&hello_with_iterations(proto, crate::crypto::ITERATIONS), proto)
                .expect("the count our own sealer sends is accepted");
            for other in [u32::MAX, 4_000_000_000, crate::crypto::ITERATIONS + 1, crate::crypto::ITERATIONS - 1] {
                let err = parse_handshake_for(&hello_with_iterations(proto, other), proto).unwrap_err().to_string();
                assert_eq!(
                    err,
                    format!("the peer on the {} data port asked for an unsupported key-derivation setting", proto.what),
                    "{other} iterations"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_stray_hello_with_another_iteration_count_is_dropped_and_the_real_peer_is_served() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut sealer = Sealer::new("iter-pass");
        // A count just above the fixed one: cheap to derive, so a missing check
        // shows as the stray being served, not as a hang.
        let stray = async {
            let mut junk = TcpStream::connect(&addr).await.unwrap();
            junk.write_all(&framed(&hello_with_iterations(&SYNC_PROTO, crate::crypto::ITERATIONS + 1))).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
        };
        let real = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let stream = TcpStream::connect(&addr).await.unwrap();
            let local = stream.local_addr().unwrap();
            let theirs = Sealer::new("iter-pass");
            // Bounded: were the stray served instead, nobody would answer this one.
            tokio::time::timeout(Duration::from_secs(10), handshake(stream, &theirs, &SYNC_PROTO))
                .await
                .expect("the real peer was served")
                .unwrap();
            local
        };
        let accepting = accept_handshaken(&listener, &mut sealer, "iter-pass", Duration::from_secs(60), HELLO_LIMIT, &SYNC_PROTO);
        let (accepted, real_peer, ()) = tokio::join!(accepting, real, stray);
        let ((_, _, peer, _), _) = accepted.unwrap().expect("the real peer got through");
        assert_eq!(peer, real_peer, "the connection served is the real peer's, not the stray's");
    }

    #[test]
    fn a_hello_whose_encryption_metadata_is_not_usable_is_refused_by_name() {
        let hello = |metadata: Value| serde_json::to_vec(&json!({"magic": HANDSHAKE_MAGIC, "version": HANDSHAKE_VERSION, "streamEncryptionMetadata": metadata})).unwrap();
        let err = parse_handshake_for(&hello(json!({})), &SYNC_PROTO).unwrap_err().to_string();
        assert!(err.starts_with("the peer sent invalid sync encryption metadata: "), "{err}");
        let err = parse_handshake_for(&hello(Value::Null), &SYNC_PROTO).unwrap_err().to_string();
        assert!(err.starts_with("the peer sent invalid sync encryption metadata: "), "{err}");
    }

    #[tokio::test]
    async fn an_empty_message_is_refused_and_a_wire_has_a_debug_form_that_names_its_peer() {
        let (client, server) = socket_pair().await;
        let mut server = BufReader::new(server);
        let mut client = client;
        client.write_all(&0u32.to_be_bytes()).await.unwrap();
        client.flush().await.unwrap();
        let err = read_message_for(&mut server, &SYNC_PROTO).await.unwrap_err().to_string();
        assert_eq!(err, "the peer sent an empty sync message");

        let (a, _b) = wire_pair("debug-pass", "debug-pass").await;
        let shown = format!("{a:?}");
        assert!(shown.starts_with("TcpWire") && shown.contains("127.0.0.1") && shown.contains("poisoned: false"), "{shown}");
    }

    // ── An accept error that belongs to one queued connection ────────────────

    /// A source of connections whose first `accept`s fail with the given kinds.
    struct Flaky {
        errors: std::sync::Mutex<Vec<std::io::ErrorKind>>,
        real: TcpListener,
    }

    impl Incoming for Flaky {
        async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
            let next = self.errors.lock().unwrap().pop();
            match next {
                Some(kind) => Err(std::io::Error::from(kind)),
                None => self.real.accept().await,
            }
        }
        fn port(&self) -> u16 {
            Incoming::port(&self.real)
        }
    }

    async fn flaky(errors: Vec<std::io::ErrorKind>) -> (Flaky, String) {
        let real = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = real.local_addr().unwrap().to_string();
        (Flaky { errors: std::sync::Mutex::new(errors), real }, addr)
    }

    #[tokio::test]
    async fn a_connection_reset_or_aborted_while_queued_is_skipped_like_a_stray() {
        use std::io::ErrorKind::{ConnectionAborted, ConnectionReset};
        let (source, addr) = flaky(vec![ConnectionReset, ConnectionAborted, ConnectionReset]).await;
        let mut sealer = Sealer::new("queued-pass");
        let real = async {
            let theirs = Sealer::new("queued-pass");
            let stream = TcpStream::connect(&addr).await.unwrap();
            // Bounded: were the sender to give up, nobody would answer this one.
            tokio::time::timeout(Duration::from_secs(10), handshake(stream, &theirs, &SYNC_PROTO))
                .await
                .expect("the real peer was served")
                .unwrap();
        };
        let accepting = accept_handshaken(&source, &mut sealer, "queued-pass", Duration::from_secs(60), HELLO_LIMIT, &SYNC_PROTO);
        let (accepted, ()) = tokio::join!(accepting, real);
        assert!(accepted.unwrap().is_some(), "three lost connections did not end the sender");
        assert!(source.errors.lock().unwrap().is_empty(), "all three were consumed");
    }

    #[tokio::test]
    async fn any_other_accept_error_is_a_real_failure_named_after_the_transport() {
        for (proto, want) in [
            (&SYNC_PROTO, "cannot accept on the sync data port"),
            (&LOCAL_PROTO, "cannot accept on the local data port"),
        ] {
            let (source, _addr) = flaky(vec![std::io::ErrorKind::PermissionDenied]).await;
            let mut sealer = Sealer::new("failing-pass");
            let err = accept_handshaken(&source, &mut sealer, "failing-pass", Duration::from_secs(60), HELLO_LIMIT, proto)
                .await
                .map(|_| ())
                .expect_err("a listener that fails is not a stray");
            assert_eq!(err.to_string(), want);
            assert_eq!(err.root_cause().to_string(), std::io::Error::from(std::io::ErrorKind::PermissionDenied).to_string());
        }
    }

    #[tokio::test]
    async fn a_real_listener_reports_the_port_it_is_bound_to() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        assert_eq!(Incoming::port(&listener), listener.local_addr().unwrap().port());
    }

    #[tokio::test]
    async fn a_second_connection_is_refused_once_the_session_has_its_peer() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let first_addr = addr.clone();
        let first = tokio::spawn(async move { connect_data(&first_addr, "one-peer").await });
        let _server = accept_data(listener, "one-peer").await.unwrap();
        let _first = first.await.unwrap().unwrap();

        // The listener is gone with `accept_data`, so nobody else gets in.
        let second = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await;
        assert!(
            matches!(second, Ok(Err(_))),
            "a second data connection must be refused, got {second:?}"
        );
    }

    // ── Task 174: the hello, every refusal of it, and what a frame may and may not be ──────

    /// Every wait of a new test is bounded: a mutant that hangs fails with `what` instead of stalling the suite.
    async fn within<T>(what: &str, wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), wait).await.expect(what)
    }

    /// Task 245: `within` for a step that derives a key (a PBKDF2 of 250,000 iterations, a few seconds
    /// of CPU in a debug build on a loaded machine) or seals a frame of the largest size. Bounded, so a
    /// hang still fails with `what`, but by the same 120 s as the `GUARD` of the session tests.
    async fn within_setup<T>(what: &str, wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(120), wait).await.expect(what)
    }

    /// A writer that takes every byte and refuses to flush them.
    struct FlushRefuses;

    impl tokio::io::AsyncWrite for FlushRefuses {
        fn poll_write(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::other("flush refused")))
        }
        fn poll_shutdown(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_message_that_cannot_be_flushed_is_the_flush_error_of_its_transport() {
        for (proto, want) in [
            (&SYNC_PROTO, "cannot flush the sync data connection"),
            (&LOCAL_PROTO, "cannot flush the local data connection"),
        ] {
            let err = write_framed_for(&mut FlushRefuses, b"payload", proto).await.unwrap_err();
            assert_eq!(err.to_string(), want);
            assert_eq!(err.root_cause().to_string(), "flush refused");
        }
    }

    /// The bytes `handshake` writes first, read off a raw socket, and the stream the other
    /// end of it answered on: `peer_says` is what that end sends back (nothing when `None`).
    async fn our_hello_and_the_outcome(sealer: &Sealer, proto: &Proto, peer_says: Option<Vec<u8>>) -> (Vec<u8>, Result<SocketAddr>) {
        let (client, server) = socket_pair().await;
        let peer = async move {
            let (read, mut write) = server.into_split();
            let mut read = BufReader::new(read);
            let hello = read_message_for(&mut read, &SYNC_PROTO).await.unwrap();
            if let Some(bytes) = peer_says {
                write_framed_for(&mut write, &bytes, &SYNC_PROTO).await.unwrap();
            }
            hello
        };
        let (outcome, hello) = within_setup("the hello exchange", async { tokio::join!(handshake(client, sealer, proto), peer) }).await;
        (hello, outcome.map(|(_, _, peer, _)| peer))
    }

    /// Exception 1 names four parameters: the salt, the base IV, the KDF name and the iteration count. A
    /// `--sync` hello carries exactly those inside `streamEncryptionMetadata` and nothing else (task 187,
    /// bug 7): no cipher name, chunk size or counters, and nothing derived from the password.
    #[tokio::test]
    async fn the_sync_hello_is_exactly_the_four_key_parameters_and_nothing_of_the_password() {
        use wire_canary::{find_in_bytes, spellings};
        let canary = "Hello-Canary-Pw-4417";
        let sealer = Sealer::new(canary);
        let answer = hello_with_iterations(&SYNC_PROTO, crate::crypto::ITERATIONS);
        let (hello, outcome) = our_hello_and_the_outcome(&sealer, &SYNC_PROTO, Some(answer)).await;
        outcome.unwrap();

        let value: Value = serde_json::from_slice(&hello).unwrap();
        let keys = |v: &Value| -> Vec<String> {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(keys(&value), ["magic", "streamEncryptionMetadata", "version"]);
        assert_eq!(value["magic"], "nullseal-sync-tcp");
        assert_eq!(value["version"], 2);
        // Exactly what the sealer says of itself, four fields of it, and nothing the test adds to it.
        let meta = &value["streamEncryptionMetadata"];
        assert_eq!(meta, &serde_json::to_value(sealer.metadata().sync_key_agreement()).unwrap());
        assert_eq!(keys(meta), ["baseIv", "iterations", "kdf", "salt"]);
        assert_eq!((meta["kdf"].as_str(), meta["iterations"].as_u64()), (Some("PBKDF2"), Some(250_000)));
        use base64::Engine;
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(meta["salt"].as_str().unwrap()).unwrap().len(), 16);
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(meta["baseIv"].as_str().unwrap()).unwrap().len(), 12);

        // Nothing of the password in any spelling (raw, hex, SHA-256 hex, base64 of each form) ...
        assert_eq!(find_in_bytes(&hello, &[canary]), None);
        // ... and the same search does find one: the canary planted in a copy of the hello, in every spelling.
        let spellings = spellings(canary);
        assert_eq!(spellings.len(), 11);
        for (name, needle) in spellings {
            let mut planted = hello.clone();
            planted.extend(needle);
            assert!(find_in_bytes(&planted, &[canary]).is_some(), "{name} is not found in a copy of the hello with it planted");
        }
    }

    #[tokio::test]
    async fn a_peer_that_answers_the_hello_with_anything_but_ours_is_refused_by_name() {
        let sealer = Sealer::new("refusal-pass");
        let sync_hello = hello_with_iterations(&SYNC_PROTO, crate::crypto::ITERATIONS);
        let mut other_version: Value = serde_json::from_slice(&sync_hello).unwrap();
        other_version["version"] = json!(HANDSHAKE_VERSION + 1);
        let mut no_version = other_version.clone();
        no_version.as_object_mut().unwrap().remove("version");
        for (proto, says, want) in [
            (&SYNC_PROTO, None, "the sync data connection closed before the transfer finished".to_owned()),
            (&SYNC_PROTO, Some(b"GET / HTTP/1.1".to_vec()), "the peer on the sync data port is not a NullSeal sync peer".to_owned()),
            (&LOCAL_PROTO, Some(sync_hello.clone()), "the peer on the local data port is not a NullSeal local peer".to_owned()),
            (&SYNC_PROTO, Some(serde_json::to_vec(&other_version).unwrap()), crate::commands::sync_flow::NEWER_PEER.to_owned()),
            (&SYNC_PROTO, Some(serde_json::to_vec(&no_version).unwrap()), crate::commands::sync_flow::OLDER_PEER.to_owned()),
        ] {
            let (_hello, outcome) = our_hello_and_the_outcome(&sealer, proto, says).await;
            assert_eq!(outcome.unwrap_err().to_string(), want);
        }
    }

    #[tokio::test]
    async fn a_hello_that_cannot_be_written_is_the_write_error_of_its_transport() {
        for (proto, want) in [
            (&SYNC_PROTO, "cannot write to the sync data connection"),
            (&LOCAL_PROTO, "cannot write to the local data connection"),
        ] {
            let (mut client, _server) = socket_pair().await;
            client.shutdown().await.unwrap(); // the write half is closed: the hello cannot go
            let err = within_setup("the hello write", handshake(client, &Sealer::new("write-pass"), proto)).await.unwrap_err();
            assert_eq!(err.to_string(), want);
        }
    }

    /// Linux: a socket that has been reset has no peer, and `getpeername` says so.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_reset_before_the_hello_has_no_peer_address_and_is_refused_by_name() {
        for (proto, want) in [
            (&SYNC_PROTO, "cannot read the sync peer address"),
            (&LOCAL_PROTO, "cannot read the local peer address"),
        ] {
            let (client, server) = socket_pair().await;
            client.set_zero_linger().unwrap();
            drop(client); // closes with a reset
            tokio::time::timeout(Duration::from_secs(10), server.readable()).await.expect("the reset never arrived").unwrap();
            let err = within_setup("the handshake on a reset socket", handshake(server, &Sealer::new("reset-pass"), proto)).await.unwrap_err();
            assert_eq!(err.to_string(), want);
        }
    }

    #[tokio::test]
    async fn a_data_listener_that_cannot_be_bound_names_the_address() {
        // An address that is not this host's: nothing is sent anywhere, the bind itself fails.
        let err = bind_data_listener("203.0.113.5").await.unwrap_err();
        assert_eq!(err.to_string(), "cannot bind the sync data listener on 203.0.113.5:0");
    }

    #[tokio::test]
    async fn a_connect_with_no_time_left_is_the_timeout_error_and_not_a_hang() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let err = within("the connect", connect_data_within(&addr, "zero-pass", Duration::ZERO)).await.unwrap_err();
        assert_eq!(err.to_string(), connect_timeout_error(&addr, 0));
    }

    /// Linux: a listener with room for two waiting connections, both taken, drops the next SYN, so the
    /// connect stays pending. The paused clock then runs the budget out at once, with nothing slept.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn a_data_port_that_never_answers_the_connect_is_the_timeout_error_after_the_budget() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let _queued = [std::net::TcpStream::connect(addr).unwrap(), std::net::TcpStream::connect(addr).unwrap()];
        // The 60 s bound is outside the 30 s budget: under the paused clock the budget fires first, and a
        // mutant without a budget fails here instead of waiting for the kernel's SYN retries.
        let err = tokio::time::timeout(Duration::from_secs(60), connect_data_within(&addr.to_string(), "pw", Duration::from_secs(30)))
            .await
            .expect("the connect was not bounded by its budget")
            .unwrap_err();
        assert_eq!(err.to_string(), connect_timeout_error(&addr.to_string(), 30));
    }

    /// A raw listener that reads our hello, then sends `reply` (a framed message) and closes.
    async fn peer_that_answers(reply: Vec<u8>) -> String {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut read = BufReader::new(read);
            let _ = read_message_for(&mut read, &SYNC_PROTO).await;
            let _ = write_framed_for(&mut write, &reply, &SYNC_PROTO).await;
        });
        addr
    }

    #[tokio::test]
    async fn a_connect_to_something_that_is_not_a_nullseal_peer_or_sends_unusable_parameters_fails_by_name() {
        let addr = peer_that_answers(b"GET / HTTP/1.1".to_vec()).await;
        let err = within_setup("the connect", connect_data_within(&addr, "pw", Duration::from_secs(100))).await.unwrap_err();
        assert_eq!(err.to_string(), "the peer on the sync data port is not a NullSeal sync peer");

        // A well-formed hello whose salt is not a salt: the key cannot be derived.
        let mut meta = Sealer::new("pw").metadata();
        meta.salt = "AAAA".into();
        let bad_salt = serde_json::to_vec(&json!({"magic": HANDSHAKE_MAGIC, "version": HANDSHAKE_VERSION, "streamEncryptionMetadata": meta.sync_key_agreement()})).unwrap();
        let addr = peer_that_answers(bad_salt).await;
        let err = within_setup("the connect", connect_data_within(&addr, "pw", Duration::from_secs(100))).await.unwrap_err();
        assert!(err.to_string().starts_with("failed to init the transfer decryptor"), "{err}");
    }

    /// A listener that is not one: the descriptor of a connected socket, made readable so the accept is tried.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_listener_that_cannot_accept_ends_the_wait_with_the_accept_error_of_the_transport() {
        let real = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let connected = std::net::TcpStream::connect(real.local_addr().unwrap()).unwrap();
        let (mut peer, _) = real.accept().unwrap();
        std::io::Write::write_all(&mut peer, b"x").unwrap();
        let not_a_listener = std::net::TcpListener::from(std::os::fd::OwnedFd::from(connected));
        not_a_listener.set_nonblocking(true).unwrap();
        let listener = TcpListener::from_std(not_a_listener).unwrap();
        let err = within_setup("the accept", accept_data_within(listener, "pw", Duration::from_secs(100))).await.unwrap_err();
        assert_eq!(err.to_string(), "cannot accept on the sync data port");
    }

    // ── Frames ───────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_frame_of_the_largest_size_crosses_and_one_byte_more_is_refused_before_anything_is_written() {
        let (mut a, mut b) = within_setup("the wire", wire_pair("big-pass", "big-pass")).await;
        // (The first sealed frame of a run is its hello and carries the session echo: send a small one first.)
        within("the first frame", a.send(&Frame::Chunk(vec![1]))).await.unwrap();
        within("the first frame", b.recv()).await.unwrap();
        let biggest = Frame::Chunk(vec![7; MAX_FRAME_BYTES]);
        let (sent, received) = within_setup("the largest frame", async { tokio::join!(a.send(&biggest), b.recv()) }).await;
        sent.unwrap();
        assert!(received.unwrap() == biggest, "the largest frame arrived unchanged");

        let err = within("the oversized send", a.send(&Frame::Chunk(vec![0; MAX_FRAME_BYTES + 1]))).await.unwrap_err();
        assert_eq!(err.to_string(), format!("frame payload too large: {} bytes (max {MAX_FRAME_BYTES})", MAX_FRAME_BYTES + 1));
        // Nothing of it was written: after the half-close the peer sees the end and no frame.
        a.shutdown().await;
        let err = within("the half-close was not seen", b.recv()).await.unwrap_err();
        assert_eq!(err.to_string(), "the sync data connection closed before the transfer finished");
        assert!(!b.poisoned, "a closed connection is not a wrong password");
    }

    #[tokio::test]
    async fn a_sealed_message_that_is_not_a_frame_is_refused_by_what_it_is_and_the_wire_stays_usable() {
        let (mut a, mut b) = within_setup("the wire", wire_pair("frame-pass", "frame-pass")).await;
        let mut with_trailing = encode_frame(&Frame::Chunk(b"x".to_vec())).unwrap();
        with_trailing.push(0);
        for (plaintext, want) in [
            (vec![0xff, 0, 0, 0, 0], "unknown frame tag 255"),
            (with_trailing, "malformed control frame: 1 trailing byte(s) after the frame"),
            (vec![1, 0], "malformed control frame: truncated frame"),
        ] {
            let sealed = a.sealer.seal(&plaintext).unwrap();
            write_sealed_for(&mut a.write, &sealed, &SYNC_PROTO).await.unwrap();
            assert_eq!(within("the frame", b.recv()).await.unwrap_err().to_string(), want);
            assert!(!b.poisoned, "{want}: it unsealed, so the peer holds the password");
        }
        within("the send", a.send(&Frame::Chunk(b"still fine".to_vec()))).await.unwrap();
        assert_eq!(within("the frame", b.recv()).await.unwrap(), Frame::Chunk(b"still fine".to_vec()));
    }

    #[tokio::test]
    async fn a_message_without_a_frame_index_or_with_one_it_was_not_sealed_at_ends_the_run_as_a_wrong_password() {
        // Too short to hold the 8-byte index, and a real sealed message whose index was changed in transit.
        let (mut a, mut b) = within_setup("the wire", wire_pair("index-pass", "index-pass")).await;
        write_framed_for(&mut a.write, b"1234567", &SYNC_PROTO).await.unwrap();
        assert_eq!(within("the frame", b.recv()).await.unwrap_err().to_string(), wrong_password_error());
        assert!(b.poisoned);

        let (mut a, mut b) = within_setup("the wire", wire_pair("index-pass", "index-pass")).await;
        let sealed = a.sealer.seal(&encode_frame(&Frame::Chunk(b"x".to_vec())).unwrap()).unwrap();
        let mut moved = sealed.as_bytes().to_vec();
        moved[..8].copy_from_slice(&u64::MAX.to_be_bytes());
        write_framed_for(&mut a.write, &moved, &SYNC_PROTO).await.unwrap();
        assert_eq!(within("the frame", b.recv()).await.unwrap_err().to_string(), wrong_password_error());
        assert!(b.poisoned);
    }

    /// The index of a sealed frame must be the next one expected (task 179): the first is 0, then each
    /// one more. A repeat, a gap or a frame out of order is a frame the sender never sent at that
    /// place in its run, so it ends the transfer, and the wire stays ended.
    fn assert_out_of_order(err: &anyhow::Error, expected: u64, got: u64) {
        let text = err.to_string();
        assert!(text.contains("out of order"), "{text}");
        assert!(text.contains(&format!("expected frame {expected}, got frame {got}")), "{text}");
        assert!(!text.contains("Wrong password"), "an authentic frame is not a wrong password: {text}");
    }

    async fn sealed_frame(a: &mut TcpWire, body: &[u8]) -> Sealed {
        a.sealer.seal(&encode_frame(&Frame::Chunk(body.to_vec())).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn a_replayed_sealed_frame_is_refused_and_ends_the_transfer() {
        let (mut a, mut b) = within_setup("the wire", wire_pair("replay-pass", "replay-pass")).await;
        let sealed = sealed_frame(&mut a, b"once").await;
        for _ in 0..2 {
            write_sealed_for(&mut a.write, &sealed, &SYNC_PROTO).await.unwrap();
        }
        assert_eq!(within("the frame", b.recv()).await.unwrap(), Frame::Chunk(b"once".to_vec()));
        let err = within("the replay", b.recv()).await.unwrap_err();
        assert_out_of_order(&err, 1, 0);
        assert!(b.poisoned, "the transfer is over");
        // Over for good: an honest next frame is not read either.
        within("the send", a.send(&Frame::Chunk(b"next".to_vec()))).await.unwrap();
        assert_eq!(within("the frame", b.recv()).await.unwrap_err().to_string(), err.to_string(), "the same reason, nothing more is read");
    }

    #[tokio::test]
    async fn a_frame_that_skips_an_index_is_refused_and_ends_the_transfer() {
        let (mut a, mut b) = within_setup("the wire", wire_pair("gap-pass", "gap-pass")).await;
        let first = sealed_frame(&mut a, b"first").await;
        let second = sealed_frame(&mut a, b"second").await;
        write_sealed_for(&mut a.write, &first, &SYNC_PROTO).await.unwrap();
        // The second never arrives; the third does.
        let _lost = second;
        let third = sealed_frame(&mut a, b"third").await;
        write_sealed_for(&mut a.write, &third, &SYNC_PROTO).await.unwrap();
        assert_eq!(within("the frame", b.recv()).await.unwrap(), Frame::Chunk(b"first".to_vec()));
        let err = within("the gap", b.recv()).await.unwrap_err();
        assert_out_of_order(&err, 1, 2);
        assert!(b.poisoned);
    }

    #[tokio::test]
    async fn frames_that_arrive_in_the_wrong_order_are_refused_and_end_the_transfer() {
        let (mut a, mut b) = within_setup("the wire", wire_pair("order-pass", "order-pass")).await;
        let first = sealed_frame(&mut a, b"first").await;
        let second = sealed_frame(&mut a, b"second").await;
        write_sealed_for(&mut a.write, &second, &SYNC_PROTO).await.unwrap();
        write_sealed_for(&mut a.write, &first, &SYNC_PROTO).await.unwrap();
        let err = within("the reordering", b.recv()).await.unwrap_err();
        assert_out_of_order(&err, 0, 1);
        assert!(b.poisoned);
    }

    #[tokio::test]
    async fn a_frame_that_opens_but_is_not_a_frame_still_takes_its_place_in_the_order() {
        // The refused message of the test above is a sealed message at its own index: the next one is
        // index + 1, not the same index again.
        let (mut a, mut b) = within_setup("the wire", wire_pair("place-pass", "place-pass")).await;
        let bad = a.sealer.seal(&[0xff, 0, 0, 0, 0]).unwrap();
        write_sealed_for(&mut a.write, &bad, &SYNC_PROTO).await.unwrap();
        assert!(within("the frame", b.recv()).await.unwrap_err().to_string().contains("unknown frame tag 255"));
        within("the send", a.send(&Frame::Chunk(b"after".to_vec()))).await.unwrap();
        assert_eq!(within("the frame", b.recv()).await.unwrap(), Frame::Chunk(b"after".to_vec()));
    }
}

// ── Task 187: recording and replaying one side of a session (test support) ────

/// What a relay between a recipient and a sender saw: the bytes each side wrote, in order, hello
/// included. One half of an earlier session is what someone on the network path could keep.
#[cfg(test)]
pub(crate) mod recorded {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Default, Clone)]
    pub(crate) struct Halves {
        /// Everything the connecting side (the recipient, in both transports) wrote.
        pub from_connector: Vec<u8>,
        /// Everything the listening side (the sender) wrote.
        pub from_listener: Vec<u8>,
    }

    /// A relay that accepts one connection, opens one to `target` and copies both ways, recording.
    /// Returns the address to connect to and the task that yields the two halves once both close.
    pub(crate) async fn relay(target: String) -> (String, tokio::task::JoinHandle<Halves>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect(&target).await.unwrap();
            let (mut cr, mut cw) = client.into_split();
            let (mut sr, mut sw) = server.into_split();
            let up = Arc::new(Mutex::new(Vec::new()));
            let down = Arc::new(Mutex::new(Vec::new()));
            let (up2, down2) = (up.clone(), down.clone());
            let a = tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                loop {
                    let n = cr.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    up2.lock().unwrap().extend_from_slice(&buf[..n]);
                    if sw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = sw.shutdown().await;
            });
            let b = tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                loop {
                    let n = sr.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    down2.lock().unwrap().extend_from_slice(&buf[..n]);
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = cw.shutdown().await;
            });
            let _ = tokio::join!(a, b);
            let from_connector = up.lock().unwrap().clone();
            let from_listener = down.lock().unwrap().clone();
            Halves { from_connector, from_listener }
        });
        (addr, task)
    }

    /// Write `bytes` to whoever is on `stream` at once, drain what comes back, and hold the
    /// connection open (no EOF) until the task is aborted.
    async fn replay_on(stream: TcpStream, bytes: Vec<u8>) {
        let (mut r, mut w) = stream.into_split();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while r.read(&mut buf).await.map(|n| n > 0).unwrap_or(false) {}
        });
        let _ = w.write_all(&bytes).await;
        let _ = w.flush().await;
        tokio::time::sleep(Duration::from_secs(300)).await;
    }

    /// A connector that replays a recorded connector half into the listener at `addr`.
    pub(crate) fn replay_connector(addr: String, bytes: Vec<u8>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let stream = TcpStream::connect(&addr).await.unwrap();
            replay_on(stream, bytes).await;
        })
    }

    /// A listener that replays a recorded sender half to the first connection it gets.
    pub(crate) fn replay_listener(listener: TcpListener, bytes: Vec<u8>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            replay_on(stream, bytes).await;
        })
    }
}

#[cfg(test)]
mod key_fields_and_session_binding {
    use super::*;
    use super::tests::framed;
    use crate::commands::sync_flow::{run_receiver, run_sender, scan_source, SyncOptions, SyncSummary};
    use std::path::{Path, PathBuf};

    const PW: &str = "binding-pass";
    const GUARD: Duration = Duration::from_secs(120);

    fn sorted_keys(v: &Value) -> Vec<String> {
        let mut keys: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    /// The exact key-agreement set of a `--sync` hello (bug 7): exception 1, nothing else.
    pub(crate) const FOUR_FIELDS: [&str; 4] = ["baseIv", "iterations", "kdf", "salt"];

    async fn first_message(addr: &str) -> Value {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        let bytes = tokio::time::timeout(GUARD, read_message_for(&mut reader, &SYNC_PROTO)).await.unwrap().unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// R1, TCP, the sender's hello.
    #[tokio::test]
    async fn the_sync_tcp_sender_hello_carries_exactly_the_four_key_fields() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepting = tokio::spawn(async move { accept_data(listener, PW).await.map(|_| ()) });
        let hello = first_message(&addr).await;
        accepting.abort();
        assert_eq!(sorted_keys(&hello), ["magic", "streamEncryptionMetadata", "version"]);
        assert_eq!(hello["magic"], HANDSHAKE_MAGIC);
        assert_eq!(sorted_keys(&hello["streamEncryptionMetadata"]), FOUR_FIELDS);
    }

    /// R1, TCP, the recipient's hello.
    #[tokio::test]
    async fn the_sync_tcp_recipient_hello_carries_exactly_the_four_key_fields() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let connecting = {
            let addr = addr.clone();
            tokio::spawn(async move { connect_data(&addr, PW).await.map(|_| ()) })
        };
        let (stream, _) = tokio::time::timeout(GUARD, listener.accept()).await.unwrap().unwrap();
        let mut reader = BufReader::new(stream);
        let bytes = tokio::time::timeout(GUARD, read_message_for(&mut reader, &SYNC_PROTO)).await.unwrap().unwrap();
        connecting.abort();
        let hello: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(sorted_keys(&hello), ["magic", "streamEncryptionMetadata", "version"]);
        assert_eq!(sorted_keys(&hello["streamEncryptionMetadata"]), FOUR_FIELDS);
    }

    /// The honest session every replay below starts from: one file to send and one stale file on the
    /// receiver, `--replace-delete` on.
    fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"alpha").unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir_all(out.join("proj")).unwrap();
        std::fs::write(out.join("proj/stale.txt"), b"stale").unwrap();
        (tmp, src, out)
    }

    async fn run_sender_on(listener: TcpListener, src: &Path) -> anyhow::Result<SyncSummary> {
        let mut wire = accept_data(listener, PW).await?;
        let (files, _) = scan_source(src, &[])?;
        let result = run_sender(&mut wire, src, files, 16 * 1024).await;
        wire.shutdown().await;
        result
    }

    async fn run_receiver_on(addr: &str, out: &Path) -> anyhow::Result<(PathBuf, SyncSummary)> {
        let mut wire = connect_data(addr, PW).await?;
        let opts = SyncOptions { replace_delete: true, confirm_all: false };
        let result = run_receiver(&mut wire, out, opts).await;
        wire.shutdown().await;
        result
    }

    /// One honest `--sync --local` session through a recording relay.
    async fn record_honest_session() -> recorded::Halves {
        let (_tmp, src, out) = tree();
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let sender_addr = listener.local_addr().unwrap().to_string();
        let (relay_addr, relayed) = recorded::relay(sender_addr).await;
        let send = run_sender_on(listener, &src);
        let recv = run_receiver_on(&relay_addr, &out);
        let (sent, received) = tokio::time::timeout(GUARD, async { tokio::join!(send, recv) }).await.expect("the honest session ends");
        assert_eq!(sent.unwrap().files_sent, 1);
        received.unwrap();
        assert_eq!(std::fs::read(out.join("proj/a.txt")).unwrap(), b"alpha");
        relayed.await.unwrap()
    }

    pub(crate) const ANOTHER_SESSION: &str = "another session";

    /// R2, TCP: a recorded recipient half, hello included, replayed to a new sender with the same
    /// password is refused: no "Synced" summary.
    #[tokio::test]
    async fn a_recorded_recipient_half_replayed_to_a_sync_tcp_sender_is_refused() {
        let halves = record_honest_session().await;
        let (_tmp, src, _out) = tree();
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let replay = recorded::replay_connector(addr, halves.from_connector.clone());
        let sent = tokio::time::timeout(GUARD, run_sender_on(listener, &src)).await.expect("the replay ends, not hangs");
        replay.abort();
        let err = sent.expect_err("a replayed recipient must not be served as a delivery");
        assert!(err.to_string().contains(ANOTHER_SESSION), "{err}");
    }

    /// R2, TCP: a recorded sender half replayed to a new recipient is refused, and nothing is written
    /// or pruned.
    #[tokio::test]
    async fn a_recorded_sender_half_replayed_to_a_sync_tcp_recipient_is_refused_and_writes_nothing() {
        let halves = record_honest_session().await;
        let (_tmp, _src, out) = tree();
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let replay = recorded::replay_listener(listener, halves.from_listener.clone());
        let received = tokio::time::timeout(GUARD, run_receiver_on(&addr, &out)).await.expect("the replay ends, not hangs");
        replay.abort();
        let err = received.expect_err("a replayed sender must not be obeyed");
        assert!(err.to_string().contains(ANOTHER_SESSION), "{err}");
        assert!(!out.join("proj/a.txt").exists(), "nothing was written");
        assert_eq!(std::fs::read(out.join("proj/stale.txt")).unwrap(), b"stale", "nothing was pruned");
    }

    // ── R4: another build's hello gets one sentence, either way ─────────────────

    use crate::commands::sync_flow::{NEWER_PEER, OLDER_PEER};

    /// A hello as an older build wrote it: the whole stream metadata (and its own version).
    fn old_format_hello(version: u64) -> Vec<u8> {
        let meta = Sealer::new(PW).metadata();
        serde_json::to_vec(&json!({"magic": HANDSHAKE_MAGIC, "version": version, "streamEncryptionMetadata": meta})).unwrap()
    }

    #[test]
    fn a_hello_of_another_version_or_format_is_refused_with_the_one_sentence() {
        // Old version, old format at the current version (extra fields), a newer version.
        for (bytes, want) in [
            (old_format_hello(1), OLDER_PEER),
            (old_format_hello(HANDSHAKE_VERSION), OLDER_PEER),
            (old_format_hello(HANDSHAKE_VERSION + 1), NEWER_PEER),
        ] {
            let err = parse_handshake_for(&bytes, &SYNC_PROTO).unwrap_err();
            assert_eq!(err.to_string(), want);
            assert!(err.downcast_ref::<crate::commands::sync_flow::OtherVersion>().is_some());
        }
        // The `--local` hello keeps its fields: only its version decides.
        let local = serde_json::to_vec(&json!({"magic": LOCAL_PROTO.magic, "version": 1, "streamEncryptionMetadata": Sealer::new(PW).metadata()})).unwrap();
        assert_eq!(parse_handshake_for(&local, &LOCAL_PROTO).unwrap_err().to_string(), OLDER_PEER);
        // A four-field hello with a missing field is invalid, not "older".
        let short = serde_json::to_vec(&json!({"magic": HANDSHAKE_MAGIC, "version": HANDSHAKE_VERSION, "streamEncryptionMetadata": {"kdf": "PBKDF2"}})).unwrap();
        assert!(parse_handshake_for(&short, &SYNC_PROTO).unwrap_err().to_string().starts_with("the peer sent invalid sync encryption metadata: "));
    }

    /// R4, an old recipient reaching a new sender: the sender ends with the sentence (it is not
    /// ignored as noise and waited out), well inside the budget.
    #[tokio::test]
    async fn an_old_format_recipient_ends_a_sync_sender_with_the_one_sentence() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let old = tokio::spawn(async move {
            let mut s = TcpStream::connect(&addr).await.unwrap();
            s.write_all(&framed(&old_format_hello(1))).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let err = tokio::time::timeout(GUARD, accept_data(listener, PW)).await.expect("no hang").unwrap_err();
        old.abort();
        assert_eq!(err.to_string(), OLDER_PEER);
    }

    /// R4, a new recipient reaching an old sender.
    #[tokio::test]
    async fn an_old_format_sender_ends_a_sync_recipient_with_the_one_sentence() {
        let listener = bind_data_listener("127.0.0.1").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let old = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(&framed(&old_format_hello(1))).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let err = tokio::time::timeout(GUARD, connect_data(&addr, PW)).await.expect("no hang").err().expect("refused");
        old.abort();
        assert_eq!(err.to_string(), OLDER_PEER);
    }

    // ── The session binding itself ─────────────────────────────────────────────

    /// Honest sessions still work and each side's first sealed frame is bound: a peer that seals
    /// its first frame for other hello values is refused on the first read, before the frame is read.
    #[tokio::test]
    async fn a_first_frame_bound_to_other_hello_values_is_refused_by_the_wire() {
        let (mut a, mut b) = super::tests::wire_pair("bind-pass", "bind-pass").await;
        // `a` re-binds to a hello that is not the one `b` sent, then seals its first frame.
        a.sealer.bind(&Sealer::new("bind-pass").metadata()).unwrap();
        a.send(&Frame::Chunk(b"x".to_vec())).await.unwrap();
        let err = tokio::time::timeout(GUARD, b.recv()).await.unwrap().unwrap_err();
        assert!(err.to_string().contains(ANOTHER_SESSION), "{err}");
        assert!(b.poisoned);
        // And it stays ended.
        assert!(tokio::time::timeout(GUARD, b.recv()).await.unwrap().unwrap_err().to_string().contains(ANOTHER_SESSION));
    }
}
