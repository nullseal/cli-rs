use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde_json::Value;
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::channel::ChannelId;
use str0m::net::Protocol;
use str0m::error::SctpError;
use str0m::{Event, IceConnectionState, Input, Output, Rtc, RtcError};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use nullseal_turn::indication;

use super::ice_log::{self, CandidateInfo};
use super::{LoopCmd, LoopEvent, TurnRelay};

/// Candidate bookkeeping used only for the `--verbose` ICE diagnostics.
///
/// `local` is fixed at construction (the CLI does not trickle — see
/// `ice_log`); `remote` grows as the peer's SDP is applied and as trickled
/// `p2p:ice` candidates arrive, so the selected-pair line can name both types.
pub(crate) struct IceDebug {
    pub local: Vec<CandidateInfo>,
    pub remote: Vec<CandidateInfo>,
    /// `--verbose` was on when the connection was set up. Off: nothing below is kept.
    verbose: bool,
    /// The pair (source, destination) the last data packet left on.
    data_pair: Option<(SocketAddr, SocketAddr)>,
    /// `ICE selected pair changed:` lines said so far.
    pair_changes: usize,
    /// Checks sent and answered, per pair, in the order the pairs were first seen. Said when
    /// this value is dropped, which is when the connection's loop ends.
    checks: Vec<PairChecks>,
    /// Failure lines already emitted. A refused destination fails on *every*
    /// packet, so without this one bad candidate would bury the log.
    seen_failures: std::collections::HashSet<String>,
}

/// Cap on distinct failure lines kept for de-duplication. Far above the number of
/// candidates any real session has; it only bounds memory if something pathological
/// produces endlessly varying errors.
const MAX_LOGGED_FAILURES: usize = 32;

/// The most `ICE selected pair changed:` lines one connection says.
const MAX_PAIR_CHANGE_LINES: usize = 16;

/// The first byte of a DTLS record that carries application data (RFC 6347). A STUN packet
/// begins with 0 to 3.
const DTLS_APPLICATION_DATA: u8 = 23;

/// STUN message types (RFC 5389): a Binding request and a Binding success response.
const STUN_BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
const STUN_BINDING_SUCCESS: [u8; 2] = [0x01, 0x01];
/// Every STUN message carries this in bytes 4 to 7.
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// The most pairs whose checks are counted, and the most `ICE checks:` lines said.
const MAX_CHECKED_PAIRS: usize = 64;
const MAX_CHECK_LINES: usize = 16;

/// Whether `packet` is a STUN message of type `kind`.
fn is_stun(packet: &[u8], kind: [u8; 2]) -> bool {
    packet.len() >= 20 && packet[..2] == kind && packet[4..8] == STUN_MAGIC_COOKIE
}

/// The checks of one pair (source, destination).
struct PairChecks {
    pair: (SocketAddr, SocketAddr),
    sent: u64,
    answered: u64,
    /// Data left on this pair.
    data: bool,
}

impl IceDebug {
    pub fn new(local: Vec<CandidateInfo>, remote: Vec<CandidateInfo>) -> Self {
        IceDebug {
            local,
            remote,
            verbose: tracing_on(),
            data_pair: None,
            pair_changes: 0,
            checks: Vec::new(),
            seen_failures: std::collections::HashSet::new(),
        }
    }

    /// Whether `line` is a failure worth emitting: new, and still under the cap.
    /// Pure bookkeeping — the caller does the logging. (task 075)
    fn record_failure(&mut self, line: &str) -> bool {
        if self.seen_failures.len() >= MAX_LOGGED_FAILURES {
            return false;
        }
        self.seen_failures.insert(line.to_string())
    }

    /// Log a candidate/relay-level failure once (task 075). Verbose-only, and
    /// cheap when verbose is off — nothing is even recorded.
    fn note_failure(&mut self, line: String) {
        if !crate::commands::log::is_verbose() {
            return;
        }
        if self.record_failure(&line) {
            crate::commands::log::event(&line);
        }
    }

    /// A packet for a private peer was dropped instead of going through a public relay
    /// (task 295). Says so once per peer, under the same cap as the failure lines.
    fn note_private_peer_skipped(&mut self, peer: SocketAddr) {
        // No `is_verbose()` guard on purpose: `log::event` checks verbosity itself, and the
        // capture-based tests need the line recorded.
        let line = ice_log::format_private_peer_skipped(peer);
        if self.record_failure(&line) {
            crate::commands::log::event(&line);
        }
    }

    fn note_remote_json(&mut self, v: &Value) {
        if let Some(c) = ice_log::candidate_from_json(v) {
            if !self.remote.contains(&c) {
                self.remote.push(c);
            }
        }
    }

    fn note_remote_sdp(&mut self, sdp: &str) {
        for c in ice_log::parse_sdp_candidates(sdp) {
            if !self.remote.contains(&c) {
                self.remote.push(c);
            }
        }
    }

    /// Look at one packet that left from `source` to `destination`: count a check, and note the
    /// pair of data. Only DTLS application data names the pair the data uses: a connectivity
    /// check may run on any other pair.
    fn note_packet_sent(&mut self, source: SocketAddr, destination: SocketAddr, packet: &[u8]) {
        if !self.verbose {
            return;
        }
        let pair = (source, destination);
        if is_stun(packet, STUN_BINDING_REQUEST) {
            if let Some(c) = self.checks.iter_mut().find(|c| c.pair == pair) {
                c.sent += 1;
            } else if self.checks.len() < MAX_CHECKED_PAIRS {
                // Data never leaves before a check on its pair succeeded.
                let data = self.data_pair == Some(pair);
                self.checks.push(PairChecks { pair, sent: 1, answered: 0, data });
            }
        } else if packet.first() == Some(&DTLS_APPLICATION_DATA) {
            if let Some(c) = self.checks.iter_mut().find(|c| c.pair == pair) {
                c.data = true;
            }
            self.note_data_pair(source, destination);
        }
    }

    /// Look at one packet that reached `local` from `peer`, directly or in a Data indication:
    /// count an answer to a check of that pair.
    fn note_packet_received(&mut self, local: SocketAddr, peer: SocketAddr, packet: &[u8]) {
        if !self.verbose || !is_stun(packet, STUN_BINDING_SUCCESS) {
            return;
        }
        if let Some(c) = self.checks.iter_mut().find(|c| c.pair == (local, peer)) {
            c.answered += 1;
        }
    }

    /// One line per pair that had checks: the pairs with data first, then by checks sent.
    fn check_lines(&self) -> Vec<String> {
        let mut pairs: Vec<&PairChecks> = self.checks.iter().collect();
        pairs.sort_by_key(|c| std::cmp::Reverse((c.data, c.sent)));
        pairs
            .into_iter()
            .take(MAX_CHECK_LINES)
            .map(|c| {
                format!(
                    "ICE checks: {} \u{2014} {} sent, {} answered",
                    ice_log::format_pair(&self.local, &self.remote, c.pair.0, c.pair.1),
                    c.sent,
                    c.answered,
                )
            })
            .collect()
    }

    /// Say the data's pair the first time, and each time it changes (up to a cap).
    fn note_data_pair(&mut self, source: SocketAddr, destination: SocketAddr) {
        let format = match self.data_pair {
            Some(pair) if pair == (source, destination) => return,
            None => ice_log::format_selected_pair,
            Some(_) => {
                self.data_pair = Some((source, destination));
                if self.pair_changes >= MAX_PAIR_CHANGE_LINES {
                    return;
                }
                self.pair_changes += 1;
                ice_log::format_changed_pair
            }
        };
        self.data_pair = Some((source, destination));
        crate::commands::log::event(&format(&self.local, &self.remote, source, destination));
    }
}

/// The loop owns this value, so the checks are said however the loop ends: each of its returns,
/// and a runtime that shuts down while it still runs (`get` does not wait for the loop).
impl Drop for IceDebug {
    fn drop(&mut self) {
        // A print that panics (stderr's reader gone) while unwinding would abort the process.
        if std::thread::panicking() {
            return;
        }
        for line in self.check_lines() {
            crate::commands::log::event(&line);
        }
    }
}

/// Whether this connection keeps the `--verbose` pair and check bookkeeping.
fn tracing_on() -> bool {
    let on = crate::commands::log::is_verbose();
    #[cfg(test)]
    let on = on || test_trace::is_on();
    on
}

/// Test seam (compiled in tests only): turns the `--verbose` bookkeeping on for the connections
/// this thread creates, without changing the process-wide verbosity. The lines themselves are
/// captured at any verbosity.
#[cfg(test)]
pub(super) mod test_trace {
    use std::cell::Cell;

    thread_local! {
        static ON: Cell<bool> = const { Cell::new(false) };
    }

    pub(in crate::webrtc) struct Guard;

    pub(in crate::webrtc) fn on() -> Guard {
        ON.with(|c| c.set(true));
        Guard
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            ON.with(|c| c.set(false));
        }
    }

    pub(super) fn is_on() -> bool {
        ON.with(Cell::get)
    }
}

/// The largest message str0m 0.26.0 can ever take: `Channel::write` accepts a message only if it
/// fits whole in the SCTP send buffer, `DEFAULT_MAX_BUFFERED_AMOUNT` (128 KiB). The constant is
/// private to str0m, and the CLI does not change the buffer.
const MAX_MESSAGE_BYTES: usize = 128 * 1024;

/// How sctp-proto 0.10.9 words `ErrOutboundPacketTooLarge`, a message over the limit the peer
/// announced. The variant belongs to a crate the CLI does not depend on, and the same str0m
/// wrapper carries the errors of a stream that is closing, so the text is what tells them apart.
const OVER_PEER_LIMIT: &str = "outbound packet larger than maximum message size";

/// The error text when a message of `len` bytes can never be sent; `None` when it went out, or
/// when waiting is right (a full buffer, a channel not yet open or already closing).
fn unsendable(written: &Result<bool, RtcError>, len: usize) -> Option<String> {
    let limit = match written {
        Ok(false) if len > MAX_MESSAGE_BYTES => format!(" (at most {MAX_MESSAGE_BYTES} bytes)"),
        Err(RtcError::Sctp(SctpError::Proto(e))) if e.to_string() == OVER_PEER_LIMIT => String::new(),
        _ => return None,
    };
    Some(format!("a message of {len} bytes is too large for this connection{limit}"))
}

/// A pending frame queued for SCTP delivery (text or binary).
///
/// The binary variant holds [`crate::crypto::Sealed`] all the way down to the
/// `write_data` call, so the queue itself cannot hold plaintext payload.
enum PendingFrame {
    Text(String),
    Binary(crate::crypto::Sealed),
}

impl PendingFrame {
    fn is_binary(&self) -> bool {
        matches!(self, PendingFrame::Binary(_))
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            PendingFrame::Text(s) => s.as_bytes(),
            PendingFrame::Binary(b) => b.as_bytes(),
        }
    }
}

/// Max frames written to SCTP per poll cycle. With bounded channel backpressure
/// + 8 MB thread stacks, we can be generous here to maintain throughput.
const MAX_DRAIN_PER_CYCLE: usize = 64;

/// Max frames buffered locally in `pending_sends` before we stop reading from
/// the command channel. This ensures true end-to-end backpressure: when str0m
/// can't keep up, pending_sends fills → we stop reading → channel fills →
/// sender's send_frame().await blocks.  Kept small so that sender-side
/// progress reporting stays close to actual SCTP delivery.
const MAX_PENDING: usize = 24;

/// Parse a browser RTCIceCandidateInit JSON to a str0m Candidate.
fn json_to_ice(v: &Value) -> Option<str0m::Candidate> {
    let s = v["candidate"]
        .as_str()
        .or_else(|| v["candidate"]["candidate"].as_str())?;
    str0m::Candidate::from_sdp_string(s).ok()
}

/// Apply a trickled remote candidate, recording it for the ICE diagnostics.
fn apply_remote_ice(rtc: &mut Rtc, ice_debug: &mut IceDebug, v: &Value) {
    ice_debug.note_remote_json(v);
    if let Some(c) = json_to_ice(v) {
        rtc.add_remote_candidate(c);
    }
}

/// Apply the peer's SDP answer, recording the candidates it carries so the
/// selected-pair line can name the remote candidate's type.
fn apply_remote_answer(
    rtc: &mut Rtc,
    ice_debug: &mut IceDebug,
    pending_offer: &mut Option<SdpPendingOffer>,
    v: &Value,
) {
    if let Some(sdp_str) = v["sdp"]["sdp"].as_str().or_else(|| v["sdp"].as_str()) {
        ice_debug.note_remote_sdp(sdp_str);
        if let Ok(answer) = SdpAnswer::from_sdp_string(sdp_str) {
            if let Some(pending) = pending_offer.take() {
                let _ = rtc.sdp_api().accept_answer(pending, answer);
            }
        }
    }
}

/// What the peer's signalling hands the event loop: the answer to our offer and the peer's trickled
/// ICE candidates. They travel on their own queue, not on the data queue (`LoopCmd`): the data
/// queue is small on purpose (it is the transfer's back-pressure) and the loop reads none of it
/// while `MAX_PENDING` frames wait for SCTP, but a browser sends its answer and every candidate
/// within a millisecond, and none of them may be refused or wait behind data (task 172).
pub(crate) enum Signal {
    Answer(Value),
    Candidate(Value),
}

/// The most ICE candidates one peer connection takes from the signalling channel. Core relays whatever
/// a peer sends, so a peer that sends candidates without end must not grow this process without
/// bound: the first `MAX_REMOTE_CANDIDATES` are applied, in the order they arrived, and the rest are
/// ignored (said once in the `--verbose` log). A real browser sends a handful (one per interface and
/// address family); this is several times what any of them has.
pub(crate) const MAX_REMOTE_CANDIDATES: usize = 64;

/// The sending end of the signalling queue. The queue holds what one connection attempt may ever
/// accept (the answer and `MAX_REMOTE_CANDIDATES` candidates), so a send never waits for room; it
/// still awaits rather than failing when the queue is full, so no signal is lost to a full queue,
/// and the only error is the true one: the loop is gone. The loop reads this queue
/// first, and whatever the data queue holds (it reads nothing from that one while data waits for
/// SCTP).
pub(crate) struct SignalSender {
    tx: mpsc::Sender<Signal>,
    candidates: std::sync::atomic::AtomicUsize,
    answered: std::sync::atomic::AtomicBool,
}

impl SignalSender {
    pub(crate) fn channel() -> (SignalSender, mpsc::Receiver<Signal>) {
        Self::with_capacity(MAX_REMOTE_CANDIDATES + 1)
    }

    /// A queue of another size: tests make it small to prove that a full queue makes a send wait
    /// instead of losing the signal.
    pub(crate) fn with_capacity(capacity: usize) -> (SignalSender, mpsc::Receiver<Signal>) {
        let (tx, rx) = mpsc::channel(capacity);
        (
            SignalSender {
                tx,
                candidates: std::sync::atomic::AtomicUsize::new(0),
                answered: std::sync::atomic::AtomicBool::new(false),
            },
            rx,
        )
    }

    /// Hand the loop the peer's answer. Only the first answer of a connection is applied (the loop
    /// applies one answer to one offer); a later one is ignored.
    pub(crate) async fn answer(&self, sdp: Value) -> anyhow::Result<()> {
        if self.answered.swap(true, std::sync::atomic::Ordering::SeqCst) {
            crate::commands::log::event("ignoring a second answer");
            return Ok(());
        }
        self.send(Signal::Answer(sdp)).await
    }

    /// Hand the loop one of the peer's ICE candidates, unless this connection has taken
    /// `MAX_REMOTE_CANDIDATES` already (then it is ignored).
    pub(crate) async fn candidate(&self, candidate: Value) -> anyhow::Result<()> {
        let taken = self.candidates.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if taken >= MAX_REMOTE_CANDIDATES {
            if taken == MAX_REMOTE_CANDIDATES {
                crate::commands::log::event(&format!(
                    "ignoring ICE candidates beyond the first {MAX_REMOTE_CANDIDATES}"
                ));
            }
            return Ok(());
        }
        self.send(Signal::Candidate(candidate)).await
    }

    async fn send(&self, signal: Signal) -> anyhow::Result<()> {
        self.tx.send(signal).await.map_err(|_| anyhow::anyhow!("event loop closed"))
    }
}

/// Apply one signalling item to the connection.
fn apply_signal(
    rtc: &mut Rtc,
    ice_debug: &mut IceDebug,
    pending_offer: &mut Option<SdpPendingOffer>,
    signal: Signal,
) {
    match signal {
        Signal::Candidate(v) => apply_remote_ice(rtc, ice_debug, &v),
        Signal::Answer(v) => apply_remote_answer(rtc, ice_debug, pending_offer, &v),
    }
}

/// Test seam (task 160, no production effect: compiled in tests only): a loop whose
/// UDP port is muted stops at its next turn without closing anything, as a peer
/// whose process died would, so the other side's ICE agent runs into its own timeout.
#[cfg(test)]
pub(crate) mod test_mute {
    use std::sync::Mutex;

    static PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

    /// Holds one muted port; dropping it unmutes that port only, so tests running in parallel
    /// can neither clear nor inherit each other's mutes.
    pub(crate) struct MuteGuard {
        port: u16,
    }

    pub(crate) fn mute(port: u16) -> MuteGuard {
        PORTS.lock().unwrap().push(port);
        MuteGuard { port }
    }

    impl Drop for MuteGuard {
        fn drop(&mut self) {
            // A port belongs to one live socket, so this removes exactly this guard's mute.
            PORTS.lock().unwrap().retain(|p| *p != self.port);
        }
    }

    pub(super) fn muted(port: u16) -> bool {
        PORTS.lock().unwrap().contains(&port)
    }
}

/// The sans-I/O event loop that drives str0m's state machine.
///
/// Owns the UDP socket and processes commands from the peer layer
/// while emitting events back via the channel.
pub async fn run(
    mut rtc: Rtc,
    socket: UdpSocket,
    local_addr: SocketAddr,
    cmd_rx: &mut mpsc::Receiver<LoopCmd>,
    signal_rx: &mut mpsc::Receiver<Signal>,
    close: &tokio::sync::Notify,
    event_tx: &mpsc::UnboundedSender<LoopEvent>,
    mut pending_offer: Option<SdpPendingOffer>,
    mut channel_id: Option<ChannelId>,
    mut turn_relay: Option<TurnRelay>,
    mut ice_debug: IceDebug,
) {
    let mut buf = vec![0u8; 65_535];
    let mut channel_open = false;
    let mut pending_sends: std::collections::VecDeque<PendingFrame> = std::collections::VecDeque::new();
    let mut closing = false;
    // The signalling queue ends when its sender is dropped; then its arm must stop asking.
    let mut signals_open = true;
    let mut drain_start: Option<Instant> = None;

    loop {
        loop {
            #[cfg(test)]
            if test_mute::muted(local_addr.port()) {
                return;
            }
            // Drain pending sends while SCTP has capacity
            if channel_open && !pending_sends.is_empty() {
                if let Some(id) = channel_id {
                    let mut drained = 0usize;
                    while drained < MAX_DRAIN_PER_CYCLE {
                        let Some(frame) = pending_sends.front() else {
                            break;
                        };
                        if let Some(mut ch) = rtc.channel(id) {
                            let written = ch.write(frame.is_binary(), frame.as_bytes());
                            if let Some(text) = unsendable(&written, frame.as_bytes().len()) {
                                let _ = event_tx.send(LoopEvent::Error(text));
                                return;
                            }
                            match written {
                                Ok(true) => {
                                    #[cfg(test)]
                                    super::dc_tap::record(frame.is_binary(), frame.as_bytes());
                                    pending_sends.pop_front();
                                    drained += 1;
                                }
                                _ => break, // SCTP buffer full or closing, wait for acks or the close
                            }
                        } else {
                            break;
                        }
                    }
                }
            }

            // After closing + all pending data flushed, keep the loop alive
            // so rtc.poll_output() can emit Transmit outputs for the actual
            // UDP packets. Exit after a grace period to ensure delivery.
            if closing && pending_sends.is_empty() {
                if drain_start.is_none() {
                    drain_start = Some(Instant::now());
                }
                if drain_start.unwrap().elapsed() > std::time::Duration::from_secs(3) {
                    return;
                }
            }

            match rtc.poll_output() {
                Ok(Output::Timeout(deadline)) => {
                    // The control arm is the last of a biased select: while packets keep coming it
                    // is not reached, so what is already due is done first.
                    if let Some(ref mut relay) = turn_relay {
                        let now = Instant::now();
                        if relay.control.next_deadline() <= now {
                            let outs = relay.control.tick(now);
                            send_control(outs, &socket, relay.server_addr, &mut ice_debug).await;
                        }
                    }
                    let control_deadline = turn_relay.as_ref().map(|r| r.control.next_deadline());
                    let sleep = {
                        let now = Instant::now();
                        if deadline > now {
                            deadline - now
                        } else {
                            std::time::Duration::ZERO
                        }
                    };
                    tokio::select! {
                        biased;

                        // The peer's answer and candidates come first and are read whatever the data
                        // queue or `MAX_PENDING` say: they are bounded (`MAX_REMOTE_CANDIDATES`), so
                        // they cannot starve the socket or the data for long.
                        signal = signal_rx.recv(), if signals_open => {
                            match signal {
                                Some(signal) => apply_signal(&mut rtc, &mut ice_debug, &mut pending_offer, signal),
                                None => signals_open = false,
                            }
                        }

                        result = socket.recv_from(&mut buf) => {
                            match result {
                                Ok((n, src)) => {
                                    if let Some(ref mut relay) = turn_relay {
                                        if src == relay.server_addr {
                                            // Packet from TURN server — Data indication or control response
                                            if let Some((peer, data)) = indication::parse_data_indication(&buf[..n]) {
                                                ice_debug.note_packet_received(relay.relay_addr, peer, &data);
                                                // Unwrap Data indication → feed str0m as relay traffic
                                                if let Ok(receive) = str0m::net::Receive::new(
                                                    Protocol::Udp, peer, relay.relay_addr, &data,
                                                ) {
                                                    if rtc.handle_input(Input::Receive(Instant::now(), receive)).is_err() {
                                                        return;
                                                    }
                                                }
                                            } else {
                                                // An answer to a CreatePermission or a Refresh: the
                                                // control machine matches it to its request, recovers
                                                // from a 438 and reports what it gives up (403, 437,
                                                // no answer, ...). Successes stay silent.
                                                let outs = relay.control.handle_packet(src, &buf[..n], Instant::now());
                                                send_control(outs, &socket, relay.server_addr, &mut ice_debug).await;
                                            }
                                            break;
                                        }
                                    }
                                    // Direct ICE traffic — feed str0m unchanged
                                    ice_debug.note_packet_received(local_addr, src, &buf[..n]);
                                    if let Ok(receive) = str0m::net::Receive::new(
                                        Protocol::Udp, src, local_addr, &buf[..n],
                                    ) {
                                        if rtc.handle_input(Input::Receive(Instant::now(), receive)).is_err() {
                                            return;
                                        }
                                    }
                                }
                                Err(_) => return,
                            }
                        }

                        // Real backpressure: no command is read while MAX_PENDING frames wait for
                        // SCTP, so the sender's `send().await` blocks and "handed over" means
                        // at most MAX_PENDING frames short of the wire.
                        cmd = cmd_rx.recv(), if !closing && pending_sends.len() < MAX_PENDING => {
                            match cmd {
                                Some(LoopCmd::SendData(frame)) => {
                                    pending_sends.push_back(PendingFrame::Text(frame));
                                    // Only batch more frames if pending_sends still has room
                                    while pending_sends.len() < MAX_PENDING {
                                        match cmd_rx.try_recv() {
                                            Ok(LoopCmd::SendData(f)) => pending_sends.push_back(PendingFrame::Text(f)),
                                            Ok(LoopCmd::SendBinary(b)) => pending_sends.push_back(PendingFrame::Binary(b)),
                                            Err(_) => break,
                                        }
                                    }
                                }
                                Some(LoopCmd::SendBinary(frame)) => {
                                    pending_sends.push_back(PendingFrame::Binary(frame));
                                    // Batch more frames if room
                                    while pending_sends.len() < MAX_PENDING {
                                        match cmd_rx.try_recv() {
                                            Ok(LoopCmd::SendData(f)) => pending_sends.push_back(PendingFrame::Text(f)),
                                            Ok(LoopCmd::SendBinary(b)) => pending_sends.push_back(PendingFrame::Binary(b)),
                                            Err(_) => break,
                                        }
                                    }
                                }
                                None => {
                                    // Every sender of commands is gone: nothing more can be asked
                                    // of this loop; flush what is queued and close.
                                    closing = true;
                                }
                            }
                        }

                        // Close has a signal of its own, not a place in the command queue: with the
                        // queue full (or the loop not reading it) a close behind the frames would
                        // wait for them, or be lost. The frames already queued are still taken
                        // and flushed first.
                        _ = close.notified(), if !closing => {
                            while let Ok(remaining) = cmd_rx.try_recv() {
                                match remaining {
                                    LoopCmd::SendData(f) => pending_sends.push_back(PendingFrame::Text(f)),
                                    LoopCmd::SendBinary(b) => pending_sends.push_back(PendingFrame::Binary(b)),
                                }
                            }
                            closing = true;
                        }

                        _ = tokio::time::sleep(sleep) => {
                            if rtc.handle_input(Input::Timeout(Instant::now())).is_err() {
                                return;
                            }
                        }

                        // The control machine's own deadline: a retransmission, a permission
                        // to ask for again, the allocation refresh.
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(control_deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600)))), if control_deadline.is_some() => {
                            if let Some(ref mut relay) = turn_relay {
                                let outs = relay.control.tick(Instant::now());
                                send_control(outs, &socket, relay.server_addr, &mut ice_debug).await;
                            }
                        }
                    }
                    break;
                }

                Ok(Output::Transmit(t)) => {
                    // Whether the packet left this host: a dropped or refused one names no pair.
                    let mut sent = false;
                    if let Some(ref mut relay) = turn_relay {
                        match route_of(t.source, t.destination, relay.relay_addr) {
                            Route::SkipPrivatePeer => {
                                // A public relay's host cannot reach a private address and
                                // may close the relay for it (task 295): no permission, no
                                // Send. The pair fails as it would have; the relay lives.
                                ice_debug.note_private_peer_skipped(t.destination);
                            }
                            Route::Relay => {
                                // Relay traffic — wrap in Send indication
                                // Ask the relay for this peer's permission when the control
                                // machine says one is due. The Send indication goes out either
                                // way: before the grant the relay may drop it, and ICE resends.
                                let outs = relay.control.want_permission(t.destination, Instant::now());
                                send_control(outs, &socket, relay.server_addr, &mut ice_debug).await;
                                let ind = indication::build_send_indication(&t.destination, &t.contents);
                                match socket.send_to(&ind, relay.server_addr).await {
                                    Ok(_) => sent = true,
                                    Err(e) => ice_debug.note_failure(ice_log::format_send_failure(
                                        &format!("via TURN relay, peer {}", t.destination),
                                        relay.server_addr,
                                        &e,
                                    )),
                                }
                            }
                            Route::Direct => {
                                // Direct send (host/srflx candidate)
                                match socket.send_to(&t.contents, t.destination).await {
                                    Ok(_) => sent = true,
                                    Err(e) => ice_debug.note_failure(ice_log::format_send_failure(
                                        "direct",
                                        t.destination,
                                        &e,
                                    )),
                                }
                            }
                        }
                    } else {
                        match socket.send_to(&t.contents, t.destination).await {
                            Ok(_) => sent = true,
                            Err(e) => ice_debug.note_failure(ice_log::format_send_failure(
                                "direct",
                                t.destination,
                                &e,
                            )),
                        }
                    }
                    if sent {
                        ice_debug.note_packet_sent(t.source, t.destination, &t.contents);
                    }
                }

                Ok(Output::Event(e)) => {
                    match e {
                        Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                            crate::commands::log::event("ICE connection state: disconnected");
                            let _ = event_tx.send(LoopEvent::Error(
                                "ICE disconnected (network change or peer lost)".to_string(),
                            ));
                            return;
                        }
                        Event::IceConnectionStateChange(state) => {
                            crate::commands::log::event(&format!(
                                "ICE connection state: {}",
                                format!("{state:?}").to_lowercase()
                            ));
                        }
                        Event::ChannelOpen(id, _label) => {
                            if channel_id.map_or(true, |cid| cid == id) {
                                channel_open = true;
                                // Capture the channel ID for incoming channels
                                // (receiver passes None initially since it doesn't
                                // know the ID until the remote peer opens it).
                                if channel_id.is_none() {
                                    channel_id = Some(id);
                                }
                                let _ = event_tx.send(LoopEvent::ChannelOpen);
                            }
                        }
                        Event::ChannelData(data) => {
                            if data.binary {
                                let _ = event_tx.send(LoopEvent::BinaryData(data.data));
                            } else if let Ok(s) = std::str::from_utf8(&data.data) {
                                let _ = event_tx.send(LoopEvent::Message(s.to_owned()));
                            }
                        }
                        // `Closed` (str0m 0.21+): the peer's DTLS close_notify or a lost SCTP
                        // association. After it str0m is inert (no events, no wake-ups), so the
                        // loop must end here or `wait_closed()` never returns.
                        Event::ChannelClose(_) | Event::Closed => {
                            let _ = event_tx.send(LoopEvent::Done);
                            return;
                        }
                        _ => {}
                    }
                }

                Err(e) => {
                    let _ = event_tx.send(LoopEvent::Error(e.to_string()));
                    return;
                }
            }
        }
    }
}

// ── TURN control output ───────────────────────────────────────────────────────

/// Carry out what the TURN control machine asked: send each request to the relay, report each
/// request it gave up (verbose only, once per distinct line).
async fn send_control(
    outs: Vec<nullseal_turn::control::Out>,
    socket: &UdpSocket,
    server_addr: SocketAddr,
    ice_debug: &mut IceDebug,
) {
    use nullseal_turn::control::{Out, RequestKind};
    for out in outs {
        match out {
            Out::Send(req) => {
                if let Err(e) = socket.send_to(&req.bytes, server_addr).await {
                    let what = match (req.kind, req.peer) {
                        (RequestKind::CreatePermission, Some(peer)) => format!("TURN CreatePermission for peer {peer}"),
                        _ => "TURN allocation refresh".to_string(),
                    };
                    ice_debug.note_failure(ice_log::format_send_failure(&what, server_addr, &e));
                }
            }
            Out::Failed(failure) => ice_debug.note_failure(ice_log::describe_turn_failure(&failure)),
        }
    }
}

// ── Routing decision helpers (extracted for testability) ──────────────────────

/// Classify an inbound packet from the TURN server.
/// Returns `Some((peer_addr, data))` for Data indications, `None` for control.
#[cfg(test)]
pub(crate) fn classify_inbound_from_turn(buf: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
    indication::parse_data_indication(buf)
}

/// How one outgoing ICE packet leaves, when a TURN relay is in use (task 295).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// Straight from the socket to the destination (host or srflx candidate).
    Direct,
    /// Wrapped in a Send indication to the relay, after asking for a permission.
    Relay,
    /// Dropped: a public relay is not asked to reach a private address.
    SkipPrivatePeer,
}

/// Decide the route of a packet from `source` to `destination`. Only a packet sourced from the
/// relayed candidate can be skipped: if the relay's own address is public and the destination is
/// not, the relay's host would refuse the send and coturn 4.12.0 closes the relay socket for it.
/// A relay on a private or loopback address (the local test stack) is not affected.
pub(crate) fn route_of(source: SocketAddr, destination: SocketAddr, relay_addr: SocketAddr) -> Route {
    if !is_relay_routed(source, relay_addr) {
        Route::Direct
    } else if super::net::is_public_ip(&relay_addr.ip()) && !super::net::is_public_ip(&destination.ip()) {
        Route::SkipPrivatePeer
    } else {
        Route::Relay
    }
}

/// Determine whether an outbound transmit should be routed via TURN relay.
pub(crate) fn is_relay_routed(source: SocketAddr, relay_addr: SocketAddr) -> bool {
    source == relay_addr
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn test_relay_addr() -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 49163)
    }
    fn test_peer_addr() -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 9999)
    }
    fn test_local_addr() -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 5000)
    }

    #[test]
    fn a_repeating_send_failure_is_reported_once_and_capped() {
        // A refused destination fails on every single packet — the diagnostic
        // must name it once, not flood the verbose log. (task 075)
        let mut dbg = IceDebug::new(Vec::new(), Vec::new());
        let line = ice_log::format_send_failure(
            "direct",
            test_peer_addr(),
            &std::io::Error::from_raw_os_error(1),
        );
        assert!(dbg.record_failure(&line), "the first occurrence is reported");
        assert!(!dbg.record_failure(&line), "repeats are suppressed");

        // A different failure is still reported…
        assert!(dbg.record_failure("some other failure"));

        // …until the cap, which bounds memory against endlessly varying errors.
        for i in 0..MAX_LOGGED_FAILURES {
            dbg.record_failure(&format!("failure {i}"));
        }
        assert_eq!(dbg.seen_failures.len(), MAX_LOGGED_FAILURES);
        assert!(!dbg.record_failure("one too many"));
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn route_of_skips_only_a_non_public_destination_behind_a_public_relay() {
        let relay = sa("1.1.1.77:49152");
        assert_eq!(route_of(relay, sa("192.168.7.20:41004"), relay), Route::SkipPrivatePeer);
        assert_eq!(route_of(relay, sa("8.8.8.9:41003"), relay), Route::Relay);
        // The rule is off when the relay itself is not public.
        for private_relay in ["127.0.0.1:49152", "10.1.2.3:49152", "192.0.2.50:49152"] {
            let r = sa(private_relay);
            assert_eq!(route_of(r, sa("192.168.7.20:41004"), r), Route::Relay, "{private_relay}");
        }
    }

    #[test]
    fn route_of_never_skips_a_direct_send_even_to_a_private_address() {
        let relay = sa("1.1.1.77:49152");
        let local = sa("192.168.1.100:5000");
        assert_eq!(route_of(local, sa("192.168.7.20:41004"), relay), Route::Direct);
        assert_eq!(route_of(local, sa("8.8.8.9:41003"), relay), Route::Direct);
    }

    #[test]
    fn a_skipped_peer_is_reported_once_and_a_second_peer_once_more() {
        let _ = crate::commands::log::take_captured();
        let mut dbg = IceDebug::new(Vec::new(), Vec::new());
        for _ in 0..5 {
            dbg.note_private_peer_skipped(sa("192.168.7.20:41004"));
        }
        assert_eq!(crate::commands::log::captured_count("192.168.7.20:41004"), 1);
        dbg.note_private_peer_skipped(sa("192.168.7.21:41004"));
        assert_eq!(crate::commands::log::captured_count("not tried through the relay"), 2);
    }

    #[test]
    fn outbound_relay_source_is_relay_routed() {
        assert!(is_relay_routed(test_relay_addr(), test_relay_addr()));
    }

    #[test]
    fn outbound_direct_source_is_not_relay_routed() {
        assert!(!is_relay_routed(test_local_addr(), test_relay_addr()));
    }

    #[test]
    fn send_indication_round_trips_through_parse() {
        let peer = test_peer_addr();
        let payload = b"hello relay world";
        let indication_bytes = indication::build_send_indication(&peer, payload);
        // Send indications use method 0x0016; Data indications use 0x0017.
        // parse_data_indication only parses Data indications (0x0017).
        // Build a Data indication manually by replacing the method type.
        let mut data_ind = indication_bytes.clone();
        // STUN/TURN header: first 2 bytes = method type
        // Send = 0x0016, Data = 0x0017
        data_ind[1] = 0x17;
        let parsed = classify_inbound_from_turn(&data_ind);
        assert!(parsed.is_some(), "Data indication should parse successfully");
        let (parsed_peer, parsed_data) = parsed.unwrap();
        assert_eq!(parsed_peer, peer);
        assert_eq!(parsed_data, payload);
    }

    #[test]
    fn turn_control_response_is_not_data_indication() {
        // A STUN Binding response (method 0x0101) should NOT be treated as Data
        let stun_response = vec![
            0x01, 0x01, // Binding Success Response
            0x00, 0x00, // Length: 0
            0x21, 0x12, 0xA4, 0x42, // Magic Cookie
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0A, 0x0B, // Transaction ID
        ];
        assert!(classify_inbound_from_turn(&stun_response).is_none());
    }

    #[tokio::test]
    async fn relay_routing_loopback_send_indication_reaches_turn_server() {
        // Simulate: event loop sends a Send indication to TURN server
        // when transmit.source == relay_addr
        let turn_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let turn_addr = turn_socket.local_addr().unwrap();
        let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = test_relay_addr();
        let peer = test_peer_addr();
        let payload = b"data through relay";

        // Simulate what the event loop does for relay-routed transmits:
        // Build Send indication and send to TURN server
        assert!(is_relay_routed(relay_addr, relay_addr));
        let ind = indication::build_send_indication(&peer, payload);
        client_socket.send_to(&ind, turn_addr).await.unwrap();

        // TURN server receives the Send indication
        let mut buf = vec![0u8; 65535];
        let (n, from) = turn_socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, client_socket.local_addr().unwrap());

        // Verify it's a valid Send indication (method 0x0016)
        assert!(n >= 20);
        assert_eq!(buf[1], 0x16, "Expected Send indication method");

        // Build a Data indication (what coturn would relay back)
        // and verify classify_inbound_from_turn can parse it
        let mut data_ind = buf[..n].to_vec();
        data_ind[1] = 0x17; // Convert Send→Data indication
        let parsed = classify_inbound_from_turn(&data_ind);
        assert!(parsed.is_some());
        let (parsed_peer, parsed_data) = parsed.unwrap();
        assert_eq!(parsed_peer, peer);
        assert_eq!(parsed_data, payload);
    }

    /// The text of a loop's error event; any other event has none.
    fn error_text(event: Option<LoopEvent>) -> Option<String> {
        match event {
            Some(LoopEvent::Error(text)) => Some(text),
            _ => None,
        }
    }

    /// A peer that goes silent without closing (its process died, the network changed):
    /// the other side's ICE agent gives up on its own and the loop reports it as an
    /// error and stops (the `Disconnected` arm). Real time: str0m's ICE timeout.
    #[tokio::test]
    async fn a_peer_that_goes_silent_ends_the_other_sides_loop_with_an_ice_error() {
        use crate::webrtc::{ReceiverPeer, SenderPeer, SessionMode};
        let mut sender = SenderPeer::new(vec![], None, SessionMode::Local).await.unwrap();
        let mut receiver = ReceiverPeer::from_offer(sender.offer_sdp_json(), vec![], None, SessionMode::Local).await.unwrap();
        let answer = receiver.answer_sdp_json();
        sender.handle_answer(answer.clone()).await.unwrap();
        let limit = Duration::from_secs(60);
        let (s, r) = tokio::join!(tokio::time::timeout(limit, sender.next_event()), tokio::time::timeout(limit, receiver.next_event()));
        assert_eq!(error_text(s.expect("the sender's channel opens")), None);
        assert_eq!(error_text(r.expect("the receiver's channel opens")), None);

        // The receiver's UDP port is in its candidates: `a=candidate:<f> <c> udp <prio> <ip> <port> typ host`.
        let sdp = answer["sdp"].as_str().unwrap().to_owned();
        let port: u16 = sdp
            .lines()
            .find(|l| l.starts_with("a=candidate:"))
            .and_then(|l| l.split_whitespace().nth(5))
            .and_then(|p| p.parse().ok())
            .expect("a candidate with a port");
        let _muted = test_mute::mute(port);

        // Nothing is sent, so the next event the sender hears is the loop's own error.
        let event = tokio::time::timeout(Duration::from_secs(120), sender.next_event())
            .await
            .expect("the ICE agent gives up within two minutes");
        let ended = error_text(event);
        assert_eq!(ended.as_deref(), Some("ICE disconnected (network change or peer lost)"));
    }

    // ── the signalling queue (task 172) ──

    use futures_util::FutureExt;

    fn candidate(i: usize) -> Value {
        serde_json::json!({"candidate": i})
    }

    /// What a signal carried, as text, so a test can compare a sequence.
    fn described(signal: Signal) -> String {
        match signal {
            Signal::Answer(v) => format!("answer {v}"),
            Signal::Candidate(v) => format!("candidate {}", v["candidate"]),
        }
    }

    /// The burst that lost the transfer: the answer and eight candidates handed over in one go
    /// while nothing reads the queue. Every send is accepted at once and the loop, when it reads,
    /// finds them in the order they arrived.
    #[test]
    fn an_answer_and_eight_candidates_handed_over_in_one_go_are_all_kept_in_arrival_order() {
        let (signals, mut rx) = SignalSender::channel();
        signals.answer(serde_json::json!("sdp")).now_or_never().expect("taken at once").unwrap();
        for i in 0..8 {
            signals.candidate(candidate(i)).now_or_never().expect("taken at once").unwrap();
        }
        let mut got = Vec::new();
        while let Ok(signal) = rx.try_recv() {
            got.push(described(signal));
        }
        let mut expected = vec!["answer \"sdp\"".to_owned()];
        expected.extend((0..8).map(|i| format!("candidate {i}")));
        assert_eq!(got, expected);
    }

    /// The queue holds all the answer and `MAX_REMOTE_CANDIDATES` candidates one attempt may
    /// take, so a flood up to the bound never waits either.
    #[test]
    fn the_queue_holds_everything_one_attempt_may_ever_take() {
        let (signals, mut rx) = SignalSender::channel();
        signals.answer(serde_json::json!("sdp")).now_or_never().expect("taken at once").unwrap();
        for i in 0..MAX_REMOTE_CANDIDATES {
            signals.candidate(candidate(i)).now_or_never().expect("taken at once").unwrap();
        }
        let mut count = 0;
        while rx.try_recv().is_ok() {
            count += 1;
        }
        assert_eq!(count, MAX_REMOTE_CANDIDATES + 1);
    }

    /// A full queue makes a send wait; it never fails it. Capacity one, nothing reading: the second
    /// send is pending (not an error), and once the queue is read every signal arrives, in order.
    #[tokio::test]
    async fn a_full_queue_makes_a_send_wait_instead_of_failing_and_nothing_is_lost() {
        let (signals, mut rx) = SignalSender::with_capacity(1);
        signals.candidate(candidate(0)).now_or_never().expect("room for the first").unwrap();
        assert!(signals.candidate(candidate(1)).now_or_never().is_none(), "full: the send waits, it does not return an error");
        let sending = async {
            for i in 1..9 {
                signals.candidate(candidate(i)).await.unwrap();
            }
        };
        let reading = async {
            let mut got = Vec::new();
            while got.len() < 9 {
                got.push(described(rx.recv().await.expect("the queue stays open")));
            }
            got
        };
        let ((), got) = tokio::join!(sending, reading);
        assert_eq!(got, (0..9).map(|i| format!("candidate {i}")).collect::<Vec<_>>());
    }

    /// The flood: a peer that sends candidates without end. The first `MAX_REMOTE_CANDIDATES` are
    /// taken, in order; the rest are ignored (each send returns Ok at once), and the log says so
    /// once.
    #[tokio::test]
    async fn candidates_beyond_the_bound_are_ignored_and_said_once() {
        let (signals, mut rx) = SignalSender::with_capacity(3);
        let _ = crate::commands::log::take_captured();
        let sending = async {
            for i in 0..MAX_REMOTE_CANDIDATES * 3 {
                signals.candidate(candidate(i)).await.unwrap();
            }
            drop(signals);
        };
        let reading = async {
            let mut got = Vec::new();
            while let Some(signal) = rx.recv().await {
                got.push(described(signal));
            }
            got
        };
        let ((), got) = tokio::join!(sending, reading);
        assert_eq!(got, (0..MAX_REMOTE_CANDIDATES).map(|i| format!("candidate {i}")).collect::<Vec<_>>(), "the first 64, no more");
        let said = crate::commands::log::take_captured().iter().filter(|l| l.contains("ignoring ICE candidates beyond the first 64")).count();
        assert_eq!(said, 1, "said once, not once per candidate");
    }

    /// Only the first answer of a connection is applied.
    #[test]
    fn a_second_answer_is_ignored() {
        let (signals, mut rx) = SignalSender::channel();
        signals.answer(serde_json::json!("first")).now_or_never().unwrap().unwrap();
        signals.answer(serde_json::json!("second")).now_or_never().expect("ignored at once").unwrap();
        assert_eq!(rx.try_recv().map(described).unwrap(), "answer \"first\"");
        assert!(rx.try_recv().is_err(), "nothing else was queued");
    }

    /// The bound is a connection's own: a flood on one connection leaves the next one (a retry's
    /// fresh peer, with its own sender) its full allowance.
    #[test]
    fn the_candidate_bound_is_per_connection() {
        let (first, _rx1) = SignalSender::channel();
        for i in 0..MAX_REMOTE_CANDIDATES + 5 {
            first.candidate(candidate(i)).now_or_never().unwrap().unwrap();
        }
        let (second, mut rx2) = SignalSender::channel();
        second.candidate(candidate(0)).now_or_never().unwrap().unwrap();
        assert_eq!(rx2.try_recv().map(described).unwrap(), "candidate 0", "a new connection takes candidates again");
    }

    /// A candidate that arrives before the answer is applied before it, in arrival order, and the
    /// answer still takes: the offer it answers is no longer pending, and the remote candidates the
    /// diagnostics know are the early one first, then the answer's own.
    #[test]
    fn a_candidate_handed_over_before_the_answer_is_applied_first_and_the_answer_still_takes() {
        use crate::webrtc::{build_rtc, SessionMode};
        let (mut offering, _) = build_rtc("127.0.0.1:41001".parse().unwrap(), SessionMode::Online).unwrap();
        let mut api = offering.sdp_api();
        api.add_channel("nullseal-transfer".to_string());
        let (offer, pending) = api.apply().unwrap();
        let (mut answering, _) = build_rtc("127.0.0.1:41002".parse().unwrap(), SessionMode::Online).unwrap();
        let answer = answering.sdp_api().accept_offer(str0m::change::SdpOffer::from_sdp_string(&offer.to_sdp_string()).unwrap()).unwrap();

        // Arrival order, through the queue the loop reads.
        let (signals, mut rx) = SignalSender::channel();
        let early = serde_json::json!({"candidate": "candidate:9 1 udp 2113937151 192.0.2.9 40009 typ host"});
        signals.candidate(early).now_or_never().unwrap().unwrap();
        signals.answer(serde_json::json!({"sdp": {"sdp": answer.to_sdp_string()}})).now_or_never().unwrap().unwrap();

        let mut ice_debug = IceDebug::new(Vec::new(), Vec::new());
        let mut pending_offer = Some(pending);
        let first = rx.try_recv().unwrap();
        apply_signal(&mut offering, &mut ice_debug, &mut pending_offer, first);
        assert!(pending_offer.is_some(), "a candidate alone does not answer the offer");
        let second = rx.try_recv().unwrap();
        apply_signal(&mut offering, &mut ice_debug, &mut pending_offer, second);
        assert!(pending_offer.is_none(), "the answer was applied to the offer");
        let remote: Vec<String> = ice_debug.remote.iter().map(|c| c.addr.clone()).collect();
        assert_eq!(remote, ["192.0.2.9:40009", "127.0.0.1:41002"], "the early candidate first, then the answer's own");
    }

    // ── TURN control through the loop (task 288) ──

    /// What a fake relay saw of one CreatePermission request.
    struct SeenPermission {
        txn: [u8; 12],
        nonce: String,
        peer: SocketAddr,
        bytes: Vec<u8>,
        at: Instant,
    }

    /// Send indications the fake relay saw, by when they came.
    #[derive(Default)]
    struct SeenSends {
        before_request: usize,
        while_pending: usize,
        after_grant: usize,
    }

    /// What one run of the loop against the fake relay looks like from the relay's side.
    struct RelayRun {
        permissions: Vec<SeenPermission>,
        sends: SeenSends,
        /// Destination of every Send indication, in arrival order.
        send_peers: Vec<SocketAddr>,
        /// Send indications that reached a relay which had already died (see `dies_on_private`).
        sends_after_death: usize,
        /// Set when a relay that dies like coturn 4.12.0 saw its first Send to 192.168.x.x.
        died: bool,
        /// Binding requests seen in Send indications, and so answered (see `answers_checks`).
        checks_seen: usize,
    }

    /// How a run of the fake relay is set up. `Default` is the 438 tests' setup.
    struct FakeRelay {
        /// The relayed candidate's own address (what the loop calls `relay_addr`).
        relay_addr: SocketAddr,
        /// The peers' candidates; the first rides in the answer, the rest are added after it.
        remotes: Vec<SocketAddr>,
        /// Die after the first Send to 192.168.0.0/16, like coturn 4.12.0: keep answering
        /// CreatePermission with success, relay nothing more.
        dies_on_private: bool,
        /// True: only the relayed candidate is local, so every packet goes through the relay.
        /// False: the host candidate on loopback is local too, and packets to the peer's loopback
        /// address go straight out of the socket.
        relay_only: bool,
        /// The run ends only once each of these has had a Send after the grant.
        expect: Vec<SocketAddr>,
        /// Keep listening this long after the end condition first holds.
        settle: Duration,
        /// Stop listening after this long whatever happened.
        limit: Duration,
        /// Answer each Binding request inside a Send indication with a success response, an
        /// error response and a Binding indication, all inside Data indications.
        answers_checks: bool,
    }

    impl FakeRelay {
        fn loop_438_setup() -> Self {
            let remote: SocketAddr = "192.0.2.9:41002".parse().unwrap();
            FakeRelay {
                relay_addr: "192.0.2.50:49152".parse().unwrap(),
                remotes: vec![remote],
                dies_on_private: false,
                relay_only: true,
                expect: vec![remote],
                settle: Duration::ZERO,
                limit: Duration::from_secs(8),
                answers_checks: false,
            }
        }
    }

    /// How the fake relay answers its n-th CreatePermission (counted from 1).
    #[derive(Clone, Copy)]
    enum Reply {
        Silence,
        StaleNonce,
        Success,
    }

    /// The loop on one side (only a relayed candidate, so every packet it sends goes through
    /// the relay), a fake relay on the other. Returns what the relay saw: every
    /// CreatePermission, and how many Send indications came after the grant. Ends when the
    /// relay has granted, has seen a Send after it and has been quiet for 300 ms, or at 8 s.
    async fn run_against_fake_relay(policy: fn(usize) -> Reply) -> (Vec<SeenPermission>, SeenSends, SocketAddr) {
        let setup = FakeRelay::loop_438_setup();
        let remote_addr = setup.remotes[0];
        let run = run_fake_relay(setup, policy).await;
        (run.permissions, run.sends, remote_addr)
    }

    async fn run_fake_relay(setup: FakeRelay, policy: fn(usize) -> Reply) -> RelayRun {
        use crate::webrtc::{build_rtc, build_rtc_relay_only, SessionMode};
        use nullseal_turn::allocate::Credentials;
        use nullseal_turn::attr::{encode_error_code, Attribute};
        use nullseal_turn::control::TurnControl;
        use nullseal_turn::message::{self, Class, MessageBuilder, Method};

        let fake = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = fake.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = socket.local_addr().unwrap();
        let relay_addr = setup.relay_addr;
        let remote_addr = setup.remotes[0];

        let (mut rtc, _) = if setup.relay_only {
            build_rtc_relay_only(local_addr, SessionMode::Online).unwrap()
        } else {
            build_rtc(local_addr, SessionMode::Online).unwrap()
        };
        rtc.add_local_candidate(str0m::Candidate::relayed(relay_addr, local_addr, "udp").unwrap());
        let mut api = rtc.sdp_api();
        api.add_channel("nullseal-transfer".to_string());
        let (offer, pending) = api.apply().unwrap();
        let (mut answering, _) = build_rtc(remote_addr, SessionMode::Online).unwrap();
        let answer = answering
            .sdp_api()
            .accept_offer(str0m::change::SdpOffer::from_sdp_string(&offer.to_sdp_string()).unwrap())
            .unwrap();
        rtc.sdp_api().accept_answer(pending, answer).unwrap();
        for extra in &setup.remotes[1..] {
            rtc.add_remote_candidate(str0m::Candidate::host(*extra, "udp").unwrap());
        }

        let creds = Credentials { username: "user".into(), password: "pass".into() };
        let control = TurnControl::new(creds, server_addr, "realm", "old", 600, Instant::now());
        let relay = TurnRelay::new(server_addr, relay_addr, control);

        let (_cmd_tx, mut cmd_rx) = mpsc::channel::<LoopCmd>(4);
        let (_signal_tx, mut signal_rx) = mpsc::channel::<Signal>(4);
        let close = tokio::sync::Notify::new();
        let (event_tx, _event_rx) = mpsc::unbounded_channel::<LoopEvent>();
        let looping = run(
            rtc,
            socket,
            local_addr,
            &mut cmd_rx,
            &mut signal_rx,
            &close,
            &event_tx,
            None,
            None,
            Some(relay),
            IceDebug::new(Vec::new(), Vec::new()),
        );

        let relay_side = async {
            let mut buf = vec![0u8; 2048];
            let mut permissions: Vec<SeenPermission> = Vec::new();
            let mut sends = SeenSends::default();
            let mut send_peers: Vec<SocketAddr> = Vec::new();
            let mut sends_after_death = 0usize;
            let mut died = false;
            let mut checks_seen = 0usize;
            let mut granted = false;
            let mut done_at: Option<Instant> = None;
            let deadline = tokio::time::Instant::now() + setup.limit;
            while tokio::time::Instant::now() < deadline {
                let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_millis(300), fake.recv_from(&mut buf)).await else {
                    if let Some(at) = done_at {
                        if at.elapsed() >= setup.settle {
                            break; // quiet: nothing more is being asked
                        }
                    }
                    continue;
                };
                let Some(msg) = message::decode(&buf[..n]) else { continue };
                if msg.class == Class::Indication && msg.method == Method::Send.code() {
                    let peer = msg.attrs.iter().find_map(|a| if let Attribute::XorPeerAddress(p) = a { Some(*p) } else { None });
                    if died {
                        sends_after_death += 1;
                        continue;
                    }
                    if setup.answers_checks {
                        // The payload, read the way the loop reads a Data indication.
                        let mut as_data = buf[..n].to_vec();
                        as_data[1] = 0x17;
                        if let Some((to, payload)) = indication::parse_data_indication(&as_data) {
                            if payload.starts_with(&[0x00, 0x01]) {
                                checks_seen += 1;
                                for class in [[0x01, 0x01], [0x01, 0x11], [0x00, 0x11]] {
                                    let mut reply = indication::build_send_indication(&to, &stun(class));
                                    reply[1] = 0x17;
                                    fake.send_to(&reply, from).await.unwrap();
                                }
                            }
                        }
                    }
                    if let Some(p) = peer {
                        send_peers.push(p);
                        if setup.dies_on_private && matches!(p.ip(), std::net::IpAddr::V4(v4) if v4.octets()[..2] == [192, 168]) {
                            died = true;
                        }
                    }
                    if granted {
                        sends.after_grant += 1;
                    } else if permissions.is_empty() {
                        sends.before_request += 1;
                    } else {
                        sends.while_pending += 1;
                    }
                } else if msg.class == Class::Request && msg.method == Method::CreatePermission.code() {
                    let nonce = msg.attrs.iter().find_map(|a| if let Attribute::Nonce(n) = a { Some(n.clone()) } else { None }).unwrap();
                    let peer = msg.attrs.iter().find_map(|a| if let Attribute::XorPeerAddress(p) = a { Some(*p) } else { None }).unwrap();
                    permissions.push(SeenPermission { txn: msg.txn_id, nonce, peer, bytes: buf[..n].to_vec(), at: Instant::now() });
                    let answer = match policy(permissions.len()) {
                        Reply::Silence => continue,
                        Reply::StaleNonce => {
                            let mut b = MessageBuilder::new(Method::CreatePermission, Class::Error, msg.txn_id);
                            b.add_raw_attr(0x0009, &encode_error_code(438, "Stale Nonce"));
                            b.add_realm("realm");
                            b.add_nonce("fresh");
                            b.build_raw()
                        }
                        Reply::Success => {
                            granted = true;
                            MessageBuilder::new(Method::CreatePermission, Class::Success, msg.txn_id).build_raw()
                        }
                    };
                    fake.send_to(&answer, from).await.unwrap();
                }
                if done_at.is_none()
                    && granted
                    && sends.after_grant > 0
                    && setup.expect.iter().all(|e| send_peers.contains(e))
                {
                    done_at = Some(Instant::now());
                }
            }
            RelayRun { permissions, sends, send_peers, sends_after_death, died, checks_seen }
        };

        tokio::select! {
            _ = looping => panic!("the loop ended"),
            seen = relay_side => seen,
        }
    }

    /// The relay answers the first CreatePermission with 438 and a fresh nonce, the second with
    /// success. The loop must ask again with the fresh nonce and a new transaction ID (valid
    /// MESSAGE-INTEGRITY), keep sending through the relay, and not ask a third time.
    #[tokio::test]
    async fn a_438_on_create_permission_is_recovered_by_the_loop_and_the_data_keeps_flowing() {
        let (permissions, sends, remote_addr) = run_against_fake_relay(|n| {
            if n == 1 { Reply::StaleNonce } else { Reply::Success }
        })
        .await;

        assert_eq!(permissions.len(), 2, "one 438, one resend, and no third request");
        assert_eq!(permissions[0].nonce, "old");
        assert_eq!(permissions[1].nonce, "fresh", "the resend carries the nonce from the 438");
        assert_ne!(permissions[0].txn, permissions[1].txn, "a new transaction ID");
        let key = nullseal_turn::auth::long_term_key("user", "realm", "pass");
        let expected = nullseal_turn::allocate::build_create_permission(
            &permissions[1].txn, "user", "realm", "fresh", &key, &permissions[1].peer,
        );
        assert_eq!(permissions[1].bytes, expected, "valid MESSAGE-INTEGRITY for the fresh nonce");
        assert_eq!(permissions[1].peer, remote_addr);
        assert!(sends.after_grant > 0, "data kept flowing through the relay after the grant");
        assert_eq!(sends.before_request, 0, "the permission is asked for before the first Send indication");
        let gap = permissions[1].at.duration_since(permissions[0].at);
        assert!(gap < Duration::from_millis(400), "resent on the 438, not by the 500 ms retransmission: {gap:?}");
    }

    /// A request the relay never answers is sent again by the loop, on the machine's schedule
    /// (about 500 ms, the same bytes), without any packet or timer of str0m's asking for it.
    #[tokio::test]
    async fn a_create_permission_the_relay_ignores_is_retransmitted_by_the_loop_after_about_500_ms() {
        let (permissions, sends, _) = run_against_fake_relay(|n| {
            if n == 1 { Reply::Silence } else { Reply::Success }
        })
        .await;

        assert_eq!(permissions.len(), 2, "the request and its one retransmission");
        assert_eq!(permissions[1].bytes, permissions[0].bytes, "a retransmission is the same request");
        let gap = permissions[1].at.duration_since(permissions[0].at);
        assert!(
            gap >= Duration::from_millis(400) && gap < Duration::from_millis(1500),
            "retransmitted after {gap:?}"
        );
        assert!(sends.after_grant > 0);
        assert!(sends.while_pending > 0, "Sends are not held back while the permission is pending");
    }

    // ── No private peer through a public relay (task 295) ──

    /// Nothing is ever sent to these: the packets go to the fake relay on loopback.
    const PUBLIC_RELAY: &str = "1.1.1.77:49152";
    const PRIVATE_PEER: &str = "192.168.7.20:41004";
    const PUBLIC_PEER: &str = "8.8.8.9:41003";

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn setup(relay: &str, remotes: &[&str]) -> FakeRelay {
        let remotes: Vec<SocketAddr> = remotes.iter().map(|r| addr(r)).collect();
        FakeRelay {
            relay_addr: addr(relay),
            expect: remotes.clone(),
            remotes,
            dies_on_private: false,
            relay_only: true,
            settle: Duration::ZERO,
            limit: Duration::from_secs(8),
            answers_checks: false,
        }
    }

    /// A relay with a public address is never asked to reach a private peer: no CreatePermission,
    /// no Send indication, whatever ICE tries.
    #[tokio::test]
    async fn a_public_relay_is_not_asked_for_a_permission_or_a_send_to_a_private_peer() {
        let mut run = setup(PUBLIC_RELAY, &[PRIVATE_PEER]);
        run.expect = vec![];
        run.limit = Duration::from_secs(3);
        let seen = run_fake_relay(run, |_| Reply::Success).await;

        assert!(seen.permissions.is_empty(), "no CreatePermission for 192.168.x.x: {:?}", seen.permissions.iter().map(|p| p.peer).collect::<Vec<_>>());
        assert!(seen.send_peers.is_empty(), "no Send indication for 192.168.x.x: {:?}", seen.send_peers);
    }

    /// Same run with a second, public peer: it still gets its permission and its packets, and
    /// the private one gets nothing.
    #[tokio::test]
    async fn a_public_peer_next_to_a_private_one_still_gets_its_permission_and_its_packets() {
        let mut run = setup(PUBLIC_RELAY, &[PRIVATE_PEER, PUBLIC_PEER]);
        run.expect = vec![addr(PUBLIC_PEER)];
        run.settle = Duration::from_millis(1500);
        let seen = run_fake_relay(run, |_| Reply::Success).await;

        let permitted: Vec<SocketAddr> = seen.permissions.iter().map(|p| p.peer).collect();
        assert!(permitted.contains(&addr(PUBLIC_PEER)), "the public peer is permitted: {permitted:?}");
        assert!(seen.send_peers.contains(&addr(PUBLIC_PEER)), "the public peer gets Send indications");
        assert!(seen.sends.after_grant > 0);
        assert!(!permitted.contains(&addr(PRIVATE_PEER)), "the private peer is not permitted: {permitted:?}");
        assert!(!seen.send_peers.contains(&addr(PRIVATE_PEER)), "the private peer gets no Send: {:?}", seen.send_peers);
    }

    /// A relay that dies like coturn 4.12.0 after one packet to 192.168.x.x never gets that
    /// packet and keeps taking the public peer's CreatePermission and Send indications. The
    /// fake relay forwards nothing, so nothing connects here (end to end is waived).
    #[tokio::test]
    async fn a_relay_that_dies_on_a_192_168_packet_never_gets_one_and_keeps_taking_the_public_peers_packets() {
        let mut run = setup(PUBLIC_RELAY, &[PRIVATE_PEER, PUBLIC_PEER]);
        run.dies_on_private = true;
        run.expect = vec![addr(PUBLIC_PEER)];
        run.settle = Duration::from_millis(1500);
        let seen = run_fake_relay(run, |_| Reply::Success).await;

        assert!(!seen.died, "the relay was sent a packet for 192.168.x.x and died");
        assert_eq!(seen.sends_after_death, 0);
        assert!(seen.send_peers.contains(&addr(PUBLIC_PEER)), "relay to peer works: {:?}", seen.send_peers);
        assert!(seen.permissions.iter().any(|p| p.peer == addr(PUBLIC_PEER)));
    }

    /// One verbose line names the skipped peer, however many packets for it are dropped.
    #[tokio::test]
    async fn a_skipped_private_peer_is_named_in_one_verbose_line() {
        let _ = crate::commands::log::take_captured();
        let mut run = setup(PUBLIC_RELAY, &[PRIVATE_PEER, PUBLIC_PEER]);
        run.expect = vec![addr(PUBLIC_PEER)];
        run.settle = Duration::from_millis(2500);
        let _ = run_fake_relay(run, |_| Reply::Success).await;

        let lines = crate::commands::log::take_captured();
        let named: Vec<&String> = lines.iter().filter(|l| l.contains("192.168.7.20:41004")).collect();
        assert_eq!(named.len(), 1, "one line for the skipped peer: {named:?}");
        assert!(named[0].contains("not tried through the relay"), "{}", named[0]);
        assert!(
            !lines.iter().any(|l| l.contains("8.8.8.9")),
            "the public peer is not reported as skipped: {lines:?}"
        );
    }

    /// Brief test 6 at loop level: with a public relay in place, a packet from the host
    /// candidate to a private address (here the peer's loopback socket) still goes straight out
    /// of the socket, and the relay is not asked for a permission for it.
    #[tokio::test]
    async fn a_direct_send_to_a_private_peer_still_goes_out_while_a_public_relay_is_in_use() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let mut run = setup(PUBLIC_RELAY, &[]);
        run.remotes = vec![peer_addr];
        run.expect = vec![];
        run.relay_only = false;
        run.limit = Duration::from_secs(3);
        let seen = run_fake_relay(run, |_| Reply::Success).await;

        let mut buf = [0u8; 2048];
        let got = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf)).await;
        assert!(matches!(got, Ok(Ok((n, _))) if n > 0), "the peer socket got a datagram directly: {got:?}");
        assert!(
            !seen.permissions.iter().any(|p| p.peer == peer_addr),
            "the relay is not asked for a permission for a direct send"
        );
        assert!(!seen.send_peers.contains(&peer_addr), "no Send indication for it");
    }

    async fn a_private_peer_is_still_served_through(relay: &str) {
        let seen = run_fake_relay(setup(relay, &[PRIVATE_PEER]), |_| Reply::Success).await;
        let permitted: Vec<SocketAddr> = seen.permissions.iter().map(|p| p.peer).collect();
        assert!(permitted.contains(&addr(PRIVATE_PEER)), "CreatePermission still goes out via {relay}: {permitted:?}");
        assert!(seen.send_peers.contains(&addr(PRIVATE_PEER)), "Send still goes out via {relay}");
    }

    /// The local test stack: a relay on loopback is not public, so the rule is off.
    #[tokio::test]
    async fn a_loopback_relay_still_serves_a_private_peer() {
        a_private_peer_is_still_served_through("127.0.0.1:49152").await;
    }

    /// A relay on a private network is not public either.
    #[tokio::test]
    async fn a_relay_in_10_x_still_serves_a_private_peer() {
        a_private_peer_is_still_served_through("10.1.2.3:49152").await;
    }

    // ── --verbose tells the truth about the path (task 312) ──

    use crate::commands::log::take_captured;

    /// A STUN message with these two type bytes: request 00 01, success 01 01, error 01 11,
    /// indication 00 11.
    fn stun(kind: [u8; 2]) -> Vec<u8> {
        let mut m = vec![kind[0], kind[1], 0, 0, 0x21, 0x12, 0xA4, 0x42];
        m.extend_from_slice(&[7; 12]);
        m
    }

    const REQUEST: [u8; 2] = [0x00, 0x01];
    const SUCCESS: [u8; 2] = [0x01, 0x01];

    /// A DTLS record of application data (content type 23).
    fn dtls_data() -> Vec<u8> {
        vec![23, 0xfe, 0xfd, 0, 1, 0, 0]
    }

    fn tracing_debug() -> IceDebug {
        let _ = take_captured();
        let mut dbg = IceDebug::new(Vec::new(), Vec::new());
        dbg.verbose = true;
        dbg
    }

    fn lines_with(lines: &[String], text: &str) -> Vec<String> {
        lines.iter().filter(|l| l.contains(text)).cloned().collect()
    }

    /// The pair lines, each shortened to its marker and the remote address.
    fn pair_lines(lines: &[String]) -> Vec<String> {
        lines
            .iter()
            .filter(|l| l.contains("ICE selected pair"))
            .map(|l| {
                let kind = if l.contains("pair changed:") { "changed" } else { "first" };
                format!("{kind} {}", l.rsplit(' ').next().unwrap())
            })
            .collect()
    }

    const HERE: &str = "127.0.0.1:41000";
    const A: &str = "127.0.0.1:42001";
    const B: &str = "127.0.0.1:42002";
    const C: &str = "127.0.0.1:42003";

    #[test]
    fn a_check_on_one_pair_then_data_on_another_names_the_datas_pair_once() {
        let mut dbg = tracing_debug();
        dbg.note_packet_sent(addr(HERE), addr(A), &stun(REQUEST));
        dbg.note_packet_sent(addr(HERE), addr(B), &dtls_data());
        dbg.note_packet_sent(addr(HERE), addr(B), &dtls_data());
        dbg.note_packet_sent(addr(HERE), addr(A), &stun(REQUEST));
        dbg.note_packet_sent(addr(HERE), addr(B), &dtls_data());
        assert_eq!(pair_lines(&take_captured()), [format!("first {B}")]);
    }

    #[test]
    fn only_application_data_counts_as_data() {
        let mut dbg = tracing_debug();
        // A handshake record, an alert, a STUN indication, nothing at all.
        for packet in [vec![22u8, 0xfe], vec![21, 0xfe], stun([0x00, 0x11]), Vec::new()] {
            dbg.note_packet_sent(addr(HERE), addr(A), &packet);
        }
        assert_eq!(pair_lines(&take_captured()), Vec::<String>::new());
    }

    #[test]
    fn each_change_of_the_datas_pair_is_said() {
        let mut dbg = tracing_debug();
        for to in [B, B, C, C, B] {
            dbg.note_packet_sent(addr(HERE), addr(to), &dtls_data());
        }
        let lines = take_captured();
        assert_eq!(pair_lines(&lines), [format!("first {B}"), format!("changed {C}"), format!("changed {B}")]);
        assert!(lines[1].contains("ICE selected pair changed: local unknown udp 127.0.0.1:41000 \u{2194} remote unknown udp "), "{}", lines[1]);
    }

    #[test]
    fn at_most_sixteen_changes_are_said() {
        let mut dbg = tracing_debug();
        // One first line, then seventeen changes.
        for i in 0..18 {
            dbg.note_packet_sent(addr(HERE), addr([B, C][i % 2]), &dtls_data());
        }
        let lines = take_captured();
        assert_eq!(lines_with(&lines, "ICE selected pair:").len(), 1);
        assert_eq!(lines_with(&lines, "ICE selected pair changed:").len(), 16);
    }

    #[test]
    fn checks_are_counted_per_pair_and_said_once_data_pairs_first() {
        let mut dbg = tracing_debug();
        dbg.local = vec![ice_log::parse_candidate_line("candidate:1 1 udp 1 127.0.0.1 41000 typ host").unwrap()];
        for _ in 0..5 {
            dbg.note_packet_sent(addr(HERE), addr(A), &stun(REQUEST));
        }
        for _ in 0..3 {
            dbg.note_packet_sent(addr(HERE), addr(B), &stun(REQUEST));
        }
        dbg.note_packet_sent(addr(HERE), addr(C), &stun(REQUEST));
        dbg.note_packet_received(addr(HERE), addr(B), &stun(SUCCESS));
        dbg.note_packet_received(addr(HERE), addr(B), &stun(SUCCESS));
        // None of these is an answer to our check: an error, an indication, a request, data.
        for kind in [[0x01, 0x11], [0x00, 0x11], REQUEST] {
            dbg.note_packet_received(addr(HERE), addr(B), &stun(kind));
        }
        dbg.note_packet_received(addr(HERE), addr(B), &dtls_data());
        // Nor is an answer we send, or an indication we send, a check of ours.
        dbg.note_packet_sent(addr(HERE), addr(A), &stun(SUCCESS));
        dbg.note_packet_sent(addr(HERE), addr(A), &stun([0x00, 0x11]));
        // A request's type without the STUN magic cookie is not a STUN message.
        let mut no_cookie = stun(REQUEST);
        no_cookie[4..8].fill(0);
        dbg.note_packet_sent(addr(HERE), addr(A), &no_cookie);
        // A pair with data but no check has no line.
        dbg.note_packet_sent(addr(HERE), addr("127.0.0.1:42004"), &dtls_data());
        dbg.note_packet_sent(addr(HERE), addr(C), &dtls_data());
        let _ = take_captured();
        drop(dbg);
        let head = "ICE checks: local host udp 127.0.0.1:41000 \u{2194} remote unknown udp ";
        let said = take_captured();
        assert_eq!(
            said.iter().map(|l| l.trim_start_matches([' ', '\u{b7}'])).collect::<Vec<_>>(),
            [
                format!("{head}{C} \u{2014} 1 sent, 0 answered"),
                format!("{head}{A} \u{2014} 5 sent, 0 answered"),
                format!("{head}{B} \u{2014} 3 sent, 2 answered"),
            ]
        );
    }

    /// A print that panics while the thread is already unwinding aborts the process, so the drop
    /// says nothing then.
    #[test]
    fn no_checks_line_is_printed_while_the_thread_unwinds() {
        let mut dbg = tracing_debug();
        dbg.note_packet_sent(addr(HERE), addr(A), &stun(REQUEST));
        assert_eq!(dbg.checks.len(), 1);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _owned = dbg;
            panic!("a panic in the loop");
        }));
        assert!(unwound.is_err());
        assert_eq!(lines_with(&take_captured(), "ICE checks:"), Vec::<String>::new());
    }

    #[test]
    fn sixty_four_pairs_are_kept_and_sixteen_lines_said() {
        let mut dbg = tracing_debug();
        for port in 0..80u16 {
            dbg.note_packet_sent(addr(HERE), SocketAddr::from(([127, 0, 0, 1], 43000 + port)), &stun(REQUEST));
        }
        assert_eq!(dbg.checks.len(), 64);
        drop(dbg);
        assert_eq!(lines_with(&take_captured(), "ICE checks:").len(), 16);
    }

    #[test]
    fn nothing_is_counted_or_said_without_verbose() {
        let _ = take_captured();
        let mut dbg = IceDebug::new(Vec::new(), Vec::new());
        assert!(!dbg.verbose);
        dbg.note_packet_sent(addr(HERE), addr(A), &stun(REQUEST));
        dbg.note_packet_sent(addr(HERE), addr(A), &dtls_data());
        assert!(dbg.checks.is_empty());
        drop(dbg);
        assert_eq!(take_captured(), Vec::<String>::new());
    }

    /// Through the loop and the relay: the checks in Send indications are counted as sent, the
    /// success responses in Data indications as answered, the error and the indication as neither.
    #[tokio::test]
    async fn checks_through_the_relay_are_counted_from_both_indications() {
        let _trace = test_trace::on();
        let _ = take_captured();
        let mut run = setup("127.0.0.1:49152", &[PUBLIC_PEER]);
        run.answers_checks = true;
        run.expect = vec![];
        run.limit = Duration::from_secs(3);
        let seen = run_fake_relay(run, |_| Reply::Success).await;
        let said = lines_with(&take_captured(), "ICE checks:");
        assert!(seen.checks_seen > 0);
        assert_eq!(said.len(), 1, "{said:?}");
        let n = seen.checks_seen;
        assert!(said[0].ends_with(&format!("127.0.0.1:49152 \u{2194} remote unknown udp {PUBLIC_PEER} \u{2014} {n} sent, {n} answered")), "{said:?} for {n}");
    }

    #[tokio::test]
    async fn a_skipped_private_peer_has_no_checks_line() {
        let _trace = test_trace::on();
        let _ = take_captured();
        let mut run = setup(PUBLIC_RELAY, &[PRIVATE_PEER, PUBLIC_PEER]);
        run.expect = vec![addr(PUBLIC_PEER)];
        run.settle = Duration::from_millis(1000);
        let _ = run_fake_relay(run, |_| Reply::Success).await;
        let said = lines_with(&take_captured(), "ICE checks:");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains(PUBLIC_PEER), "{said:?}");
    }

    // ── real peers on 127.0.0.1 (task 312) ──

    use crate::webrtc::{ReceiverPeer, SenderPeer, SessionMode};

    const WAIT: Duration = Duration::from_secs(20);
    const LOOPBACK: Option<std::net::IpAddr> = Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));

    /// A sender and a receiver with their channel open. `answer_edit` changes the SDP answer on
    /// its way to the sender.
    async fn open_pair(answer_edit: fn(String) -> String) -> (SenderPeer, ReceiverPeer, Value) {
        let mut sender = SenderPeer::new(vec![], LOOPBACK, SessionMode::Local).await.unwrap();
        let offer = sender.offer_sdp_json();
        let mut receiver = ReceiverPeer::from_offer(offer.clone(), vec![], LOOPBACK, SessionMode::Local).await.unwrap();
        let mut answer = receiver.answer_sdp_json();
        answer["sdp"] = Value::String(answer_edit(answer["sdp"].as_str().unwrap().to_owned()));
        sender.handle_answer(answer).await.unwrap();
        assert!(matches!(tokio::time::timeout(WAIT, sender.next_event()).await, Ok(Some(LoopEvent::ChannelOpen))));
        assert!(matches!(tokio::time::timeout(WAIT, receiver.next_event()).await, Ok(Some(LoopEvent::ChannelOpen))));
        (sender, receiver, offer)
    }

    /// `count` frames of exactly `len` bytes each, sealed by the real sealing code (one key
    /// derivation for all of them).
    fn sealed_frames(count: usize, len: usize) -> Vec<crate::crypto::Sealed> {
        let mut cipher = crate::crypto::StreamCipher::new("a test password", (count * len) as u64);
        let plain = vec![7u8; len - 16];
        (0..count)
            .map(|_| {
                let frame = cipher.encrypt_chunk(&plain).unwrap().into_sealed_frame(&[]);
                assert_eq!(frame.as_bytes().len(), len);
                frame
            })
            .collect()
    }

    fn sealed_frame(len: usize) -> crate::crypto::Sealed {
        sealed_frames(1, len).remove(0)
    }

    /// How a bare str0m peer ends things. It pumps for 200 ms after its channel opened (so the
    /// sender sees it open too), then reads nothing for half a second, so the sender's frames are
    /// still queued when the end arrives.
    #[derive(Clone, Copy)]
    enum PeerEnd {
        Connection,
        Channel,
    }

    fn bare_peer(offer: &Value, end: PeerEnd) -> (Value, std::thread::JoinHandle<()>) {
        use str0m::net::Receive;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        let (mut rtc, _) = crate::webrtc::build_rtc(local, SessionMode::Local).unwrap();
        let offer = str0m::change::SdpOffer::from_sdp_string(offer["sdp"].as_str().unwrap()).unwrap();
        let answer = rtc.sdp_api().accept_offer(offer).unwrap();
        let answer = serde_json::json!({ "type": "answer", "sdp": answer.to_sdp_string() });
        let handle = std::thread::spawn(move || {
            let started = Instant::now();
            let mut opened: Option<(Instant, ChannelId)> = None;
            let mut ended: Option<Instant> = None;
            let mut buf = vec![0u8; 2000];
            while started.elapsed() < WAIT && ended.is_none_or(|t| t.elapsed() < Duration::from_secs(2)) {
                if let (None, Some((_, id))) = (ended, opened.filter(|(at, _)| at.elapsed() > Duration::from_millis(200))) {
                    std::thread::sleep(Duration::from_millis(500));
                    match end {
                        PeerEnd::Connection => {
                            let _ = rtc.close();
                        }
                        PeerEnd::Channel => rtc.direct_api().close_data_channel(id),
                    }
                    ended = Some(Instant::now());
                }
                let wait = match rtc.poll_output() {
                    Ok(Output::Timeout(t)) => t.saturating_duration_since(Instant::now()),
                    Ok(Output::Transmit(t)) => {
                        let _ = socket.send_to(&t.contents, t.destination);
                        continue;
                    }
                    Ok(Output::Event(Event::ChannelOpen(id, _))) => {
                        opened = Some((Instant::now(), id));
                        continue;
                    }
                    Ok(Output::Event(_)) => continue,
                    Err(_) => return,
                };
                socket.set_read_timeout(Some(wait.clamp(Duration::from_millis(1), Duration::from_millis(50)))).unwrap();
                match socket.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        if let Ok(r) = Receive::new(Protocol::Udp, src, local, &buf[..n]) {
                            if rtc.handle_input(Input::Receive(Instant::now(), r)).is_err() {
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        let _ = rtc.handle_input(Input::Timeout(Instant::now()));
                    }
                }
            }
        });
        (answer, handle)
    }

    /// The sender with far more queued than a buffer holds; the peer then ends.
    async fn queued_frames_when_the_peer_ends(end: PeerEnd, len: usize) -> (SenderPeer, Value) {
        let mut sender = SenderPeer::new(vec![], LOOPBACK, SessionMode::Local).await.unwrap();
        let offer = sender.offer_sdp_json();
        // Sealed before the peers talk: the key derivation blocks this thread.
        let frames = sealed_frames(24, len);
        let (answer, _peer) = bare_peer(&offer, end);
        sender.handle_answer(answer).await.unwrap();
        assert!(matches!(tokio::time::timeout(WAIT, sender.next_event()).await, Ok(Some(LoopEvent::ChannelOpen))));
        for frame in frames {
            sender.send_binary(frame).await.unwrap();
        }
        let event = tokio::time::timeout(WAIT, sender.next_event()).await.expect("the end is reported");
        match event {
            Some(LoopEvent::Done) => {}
            Some(LoopEvent::Error(text)) => panic!("a normal end reported as an error: {text}"),
            _ => panic!("expected Done"),
        }
        (sender, offer)
    }

    /// The sender's next event after it was asked to send one frame, within five seconds.
    async fn after_sending(sender: &mut SenderPeer, len: usize) -> Option<LoopEvent> {
        sender.send_binary(sealed_frame(len)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), sender.next_event())
            .await
            .expect("an error within five seconds, not a silent hang")
    }

    #[tokio::test]
    async fn a_frame_larger_than_the_buffer_ends_the_transfer_with_an_error_naming_the_size() {
        let (mut sender, _receiver, _) = open_pair(|sdp| sdp).await;
        let event = after_sending(&mut sender, 131_073).await;
        assert_eq!(
            error_text(event).as_deref(),
            Some("a message of 131073 bytes is too large for this connection (at most 131072 bytes)")
        );
        tokio::time::timeout(WAIT, sender.wait_closed()).await.expect("the loop has ended");
    }

    /// str0m's buffer limit, pinned: an upgrade that moves it fails here.
    #[tokio::test]
    async fn a_frame_of_exactly_131072_bytes_is_delivered() {
        let (sender, mut receiver, _) = open_pair(|sdp| sdp).await;
        sender.send_binary(sealed_frame(131_072)).await.unwrap();
        match tokio::time::timeout(WAIT, receiver.next_event()).await.expect("it arrives") {
            Some(LoopEvent::BinaryData(data)) => assert_eq!(data.len(), 131_072),
            _ => panic!("expected the frame"),
        }
    }

    #[tokio::test]
    async fn a_frame_over_the_peers_announced_limit_ends_the_transfer_with_an_error() {
        let (mut sender, _receiver, _) = open_pair(|sdp| {
            assert!(sdp.contains("a=max-message-size:262144"), "{sdp}");
            sdp.replace("a=max-message-size:262144", "a=max-message-size:1000")
        })
        .await;
        let event = after_sending(&mut sender, 2_000).await;
        assert_eq!(error_text(event).as_deref(), Some("a message of 2000 bytes is too large for this connection"));
    }

    #[test]
    fn only_a_write_that_can_never_succeed_is_fatal() {
        use str0m::error::SctpError;
        use str0m::RtcError;
        let full = 131_072;
        assert_eq!(unsendable(&Ok(true), full + 1), None);
        assert_eq!(unsendable(&Ok(false), 16_384), None, "a full buffer: wait");
        assert_eq!(unsendable(&Ok(false), full), None, "it fits an empty buffer: wait");
        assert!(unsendable(&Ok(false), full + 1).is_some());
        let closing = Err(RtcError::Sctp(SctpError::WriteBeforeEstablished));
        assert_eq!(unsendable(&closing, 16_384), None, "a normal end: wait for the close event");
        // The other errors the same str0m wrapper carries.
        let proto = |e: sctp_proto::Error| Err(RtcError::Sctp(SctpError::Proto(e)));
        assert_eq!(unsendable(&proto(sctp_proto::Error::ErrStreamClosed), 16_384), None);
        assert_eq!(unsendable(&proto(sctp_proto::Error::ErrPayloadDataStateNotExist), 16_384), None);
        assert!(unsendable(&proto(sctp_proto::Error::ErrOutboundPacketTooLarge), 16_384).is_some());
    }

    #[tokio::test]
    async fn a_buffer_that_is_only_full_drains_and_everything_arrives() {
        let (sender, mut receiver, _) = open_pair(|sdp| sdp).await;
        let frames = 200;
        let sending = async {
            for frame in sealed_frames(frames, 16_384) {
                sender.send_binary(frame).await.unwrap();
            }
        };
        let receiving = async {
            let mut got = 0;
            while got < frames {
                match tokio::time::timeout(WAIT, receiver.next_event()).await.expect("the frames arrive") {
                    Some(LoopEvent::BinaryData(d)) => {
                        assert_eq!(d.len(), 16_384);
                        got += 1;
                    }
                    _ => panic!("only data is expected"),
                }
            }
        };
        tokio::join!(sending, receiving);
    }

    #[tokio::test]
    async fn frames_still_queued_when_the_peer_closes_the_connection_give_done() {
        queued_frames_when_the_peer_ends(PeerEnd::Connection, 16_384).await;
    }

    #[tokio::test]
    async fn frames_still_queued_when_the_peer_closes_the_channel_give_done() {
        for len in [10_000, 16_384, 60_000] {
            queued_frames_when_the_peer_ends(PeerEnd::Channel, len).await;
        }
    }

    // ── the lines, from real peers ──

    /// The host port a description carries.
    fn port_in(description: &Value) -> String {
        let sdp = description["sdp"].as_str().unwrap();
        let line = sdp.lines().find(|l| l.starts_with("a=candidate:")).unwrap();
        format!("127.0.0.1:{}", line.split_whitespace().nth(5).unwrap())
    }

    /// The checks lines of the loop whose own address is `local`.
    fn checks_of(local: &str) -> Vec<String> {
        lines_with(&take_captured(), &format!("ICE checks: local host udp {local} "))
    }

    fn one_answered_line(said: &[String]) {
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains(" sent, ") && !said[0].ends_with(" 0 answered"), "{said:?}");
    }

    #[tokio::test]
    async fn closed_by_us_one_pair_line_for_the_data_and_the_checks_once() {
        let _trace = test_trace::on();
        let _ = take_captured();
        let (sender, mut receiver, offer) = open_pair(|sdp| sdp).await;
        for _ in 0..5 {
            sender.send_binary(sealed_frame(1_000)).await.unwrap();
            assert!(matches!(tokio::time::timeout(WAIT, receiver.next_event()).await, Ok(Some(LoopEvent::BinaryData(_)))));
        }
        sender.close();
        tokio::time::timeout(WAIT, sender.wait_closed()).await.expect("the loop ends");
        let lines = take_captured();
        let us = port_in(&offer);
        let ours = lines_with(&lines, &format!("ICE selected pair: local host udp {us} "));
        assert_eq!(ours.len(), 1, "{lines:?}");
        assert!(lines_with(&lines, "ICE selected pair changed").is_empty(), "{lines:?}");
        one_answered_line(&lines_with(&lines, &format!("ICE checks: local host udp {us} ")));
    }

    #[tokio::test]
    async fn closed_by_the_peer_the_checks_are_said_once() {
        let _trace = test_trace::on();
        let _ = take_captured();
        let (_sender, offer) = queued_frames_when_the_peer_ends(PeerEnd::Connection, 16_384).await;
        one_answered_line(&checks_of(&port_in(&offer)));
    }

    #[tokio::test]
    async fn ice_disconnected_the_checks_are_said_once() {
        let _trace = test_trace::on();
        let _ = take_captured();
        let (mut sender, receiver, offer) = open_pair(|sdp| sdp).await;
        let their_port: u16 = port_in(&receiver.answer_sdp_json()).rsplit(':').next().unwrap().parse().unwrap();
        let _muted = test_mute::mute(their_port);
        let event = tokio::time::timeout(Duration::from_secs(120), sender.next_event()).await.expect("ICE gives up");
        assert_eq!(error_text(event).as_deref(), Some("ICE disconnected (network change or peer lost)"));
        tokio::time::timeout(WAIT, sender.wait_closed()).await.expect("the loop ends");
        one_answered_line(&checks_of(&port_in(&offer)));
    }

    /// "event loop closed" is said when the loop is gone, and only then.
    #[test]
    fn a_send_to_a_gone_loop_says_so() {
        let (signals, rx) = SignalSender::channel();
        drop(rx);
        let answer = signals.answer(serde_json::json!("sdp")).now_or_never().unwrap().unwrap_err();
        assert_eq!(answer.to_string(), "event loop closed");
        let candidate = signals.candidate(candidate(0)).now_or_never().unwrap().unwrap_err();
        assert_eq!(candidate.to_string(), "event loop closed");
    }
}
