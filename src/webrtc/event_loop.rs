use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde_json::Value;
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::channel::ChannelId;
use str0m::net::Protocol;
use str0m::{Event, IceConnectionState, Input, Output, Rtc};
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
    /// Set when ICE reports Connected; the next outbound transmit reveals the
    /// nominated pair, which we then log exactly once.
    pending_pair_log: bool,
    /// Failure lines already emitted. A refused destination fails on *every*
    /// packet, so without this one bad candidate would bury the log.
    seen_failures: std::collections::HashSet<String>,
}

/// Cap on distinct failure lines kept for de-duplication. Far above the number of
/// candidates any real session has; it only bounds memory if something pathological
/// produces endlessly varying errors.
const MAX_LOGGED_FAILURES: usize = 32;

impl IceDebug {
    pub fn new(local: Vec<CandidateInfo>, remote: Vec<CandidateInfo>) -> Self {
        IceDebug {
            local,
            remote,
            pending_pair_log: false,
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

    /// ICE reached Connected/Completed — arm the one-shot selected-pair log.
    fn arm_pair_log(&mut self) {
        self.pending_pair_log = true;
    }

    /// Log the nominated pair once, on the first transmit after ICE connected.
    fn note_transmit(&mut self, source: SocketAddr, destination: SocketAddr) {
        if !self.pending_pair_log {
            return;
        }
        self.pending_pair_log = false;
        crate::commands::log::event(&ice_log::format_selected_pair(
            &self.local,
            &self.remote,
            source,
            destination,
        ));
    }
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
                            match ch.write(frame.is_binary(), frame.as_bytes()) {
                                Ok(true) => {
                                    #[cfg(test)]
                                    super::dc_tap::record(frame.is_binary(), frame.as_bytes());
                                    pending_sends.pop_front();
                                    drained += 1;
                                }
                                _ => break, // SCTP buffer full or error, wait for acks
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
                    // The first transmit after ICE reports Connected rides the
                    // nominated pair — that is our selected-pair line.
                    ice_debug.note_transmit(t.source, t.destination);
                    if let Some(ref mut relay) = turn_relay {
                        if t.source == relay.relay_addr {
                            // Relay traffic — wrap in Send indication
                            // Ask the relay for this peer's permission when the control
                            // machine says one is due. The Send indication goes out either
                            // way: before the grant the relay may drop it, and ICE resends.
                            let outs = relay.control.want_permission(t.destination, Instant::now());
                            send_control(outs, &socket, relay.server_addr, &mut ice_debug).await;
                            let ind = indication::build_send_indication(&t.destination, &t.contents);
                            if let Err(e) = socket.send_to(&ind, relay.server_addr).await {
                                ice_debug.note_failure(ice_log::format_send_failure(
                                    &format!("via TURN relay, peer {}", t.destination),
                                    relay.server_addr,
                                    &e,
                                ));
                            }
                        } else {
                            // Direct send (host/srflx candidate)
                            if let Err(e) = socket.send_to(&t.contents, t.destination).await {
                                ice_debug.note_failure(ice_log::format_send_failure(
                                    "direct",
                                    t.destination,
                                    &e,
                                ));
                            }
                        }
                    } else if let Err(e) = socket.send_to(&t.contents, t.destination).await {
                        ice_debug.note_failure(ice_log::format_send_failure(
                            "direct",
                            t.destination,
                            &e,
                        ));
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
                            if matches!(
                                state,
                                IceConnectionState::Connected | IceConnectionState::Completed
                            ) {
                                ice_debug.arm_pair_log();
                            }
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

/// Determine whether an outbound transmit should be routed via TURN relay.
#[cfg(test)]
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
        use crate::webrtc::{build_rtc, build_rtc_relay_only, SessionMode};
        use nullseal_turn::allocate::Credentials;
        use nullseal_turn::attr::{encode_error_code, Attribute};
        use nullseal_turn::control::TurnControl;
        use nullseal_turn::message::{self, Class, MessageBuilder, Method};

        let fake = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = fake.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = socket.local_addr().unwrap();
        let relay_addr: SocketAddr = "192.0.2.50:49152".parse().unwrap();
        let remote_addr: SocketAddr = "192.0.2.9:41002".parse().unwrap();

        let (mut rtc, _) = build_rtc_relay_only(local_addr, SessionMode::Online).unwrap();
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
            let mut granted = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            while tokio::time::Instant::now() < deadline {
                let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_millis(300), fake.recv_from(&mut buf)).await else {
                    if granted && sends.after_grant > 0 {
                        break; // quiet: nothing more is being asked
                    }
                    continue;
                };
                let Some(msg) = message::decode(&buf[..n]) else { continue };
                if msg.class == Class::Indication && msg.method == Method::Send.code() {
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
            }
            (permissions, sends)
        };

        let (permissions, sends) = tokio::select! {
            _ = looping => panic!("the loop ended"),
            seen = relay_side => seen,
        };
        (permissions, sends, remote_addr)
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
