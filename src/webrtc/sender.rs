use anyhow::Result;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::api::IceServer as ApiIceServer;

use super::event_loop::{self, IceDebug, SignalSender};
use super::ice_log;
use super::net::bind_udp;
use super::{build_rtc, setup_turn, LoopCmd, LoopEvent, SessionMode};

/// Bounded data channel capacity — kept small so the sender's progress display
/// closely tracks what the event loop has actually consumed.  Together with
/// MAX_PENDING in event_loop.rs the sender can be at most ~28 frames
/// (~448 KB) ahead of SCTP writes.
const CMD_CHANNEL_CAPACITY: usize = 4;

pub struct SenderPeer {
    cmd_tx: mpsc::Sender<LoopCmd>,
    /// The answer and the peer's candidates: their own queue, never the data queue above.
    signals: SignalSender,
    /// The loop's close signal (its own, not a place in the command queue).
    close: std::sync::Arc<tokio::sync::Notify>,
    event_rx: mpsc::UnboundedReceiver<LoopEvent>,
    offer_sdp: String,
    loop_handle: tokio::task::JoinHandle<()>,
}

impl SenderPeer {
    /// `mode` decides whether a `127.0.0.1` host candidate is advertised —
    /// [`SessionMode::Online`] for the server-signalled `--p2p` path (the only
    /// mode the product uses; `--local` has no WebRTC since task 128).
    /// See [`SessionMode`].
    pub async fn new(
        ice_servers: Vec<ApiIceServer>,
        bind_ip: Option<std::net::IpAddr>,
        mode: SessionMode,
    ) -> Result<Self> {
        Self::new_inner(ice_servers, bind_ip, false, mode).await
    }

    /// Create a sender peer in relay-only mode (only relay candidate, no host/srflx).
    pub async fn new_relay_only(
        ice_servers: Vec<ApiIceServer>,
        bind_ip: Option<std::net::IpAddr>,
        mode: SessionMode,
    ) -> Result<Self> {
        Self::new_inner(ice_servers, bind_ip, true, mode).await
    }

    async fn new_inner(
        ice_servers: Vec<ApiIceServer>,
        bind_ip: Option<std::net::IpAddr>,
        relay_only: bool,
        mode: SessionMode,
    ) -> Result<Self> {
        let (socket, local_addr) = bind_udp(bind_ip).await?;
        let (mut rtc, mut gathered) = if relay_only {
            super::build_rtc_relay_only(local_addr, mode)?
        } else {
            build_rtc(local_addr, mode)?
        };

        // Attempt TURN allocation (no-op if no TURN server configured)
        let turn_relay =
            setup_turn(&socket, local_addr, &ice_servers, &mut rtc, &mut gathered, relay_only).await;

        // Gathering is finished here — the CLI does not trickle, so whatever is
        // in `gathered` now is everything the peer will ever hear about.
        ice_log::log_gathered(&gathered);

        let mut api = rtc.sdp_api();
        let channel_id = api.add_channel("nullseal-transfer".to_string());
        let (offer, pending) = api
            .apply()
            .ok_or_else(|| anyhow::anyhow!("no SDP changes to apply"))?;
        let offer_sdp = offer.to_sdp_string();

        // What actually rides out to the peer inside the offer.
        ice_log::log_sent_in_sdp(&offer_sdp, "offer");

        let (cmd_tx, mut cmd_rx) = mpsc::channel(CMD_CHANNEL_CAPACITY);
        let (signals, mut signal_rx) = SignalSender::channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let close = std::sync::Arc::new(tokio::sync::Notify::new());
        let close_for_loop = close.clone();

        let loop_handle = tokio::spawn(async move {
            event_loop::run(
                rtc,
                socket,
                local_addr,
                &mut cmd_rx,
                &mut signal_rx,
                &close_for_loop,
                &event_tx,
                Some(pending),
                Some(channel_id),
                turn_relay,
                // The sender learns the peer's candidates from the answer SDP,
                // which arrives later via `SignalSender::answer`.
                IceDebug::new(gathered, Vec::new()),
            )
            .await;
        });

        Ok(SenderPeer {
            cmd_tx,
            signals,
            close,
            event_rx,
            offer_sdp,
            loop_handle,
        })
    }

    pub fn offer_sdp_json(&self) -> Value {
        json!({ "type": "offer", "sdp": self.offer_sdp })
    }

    /// Hand the loop the peer's answer (task 172: on the signalling queue, never refused for want
    /// of room; the only error is "event loop closed", said only when the loop is gone).
    pub async fn handle_answer(&self, sdp: Value) -> Result<()> {
        self.signals.answer(sdp).await
    }

    /// Hand the loop one of the peer's ICE candidates (see `SignalSender` for the bound).
    pub async fn add_ice_candidate(&self, payload: Value) -> Result<()> {
        self.signals.candidate(payload).await
    }

    pub async fn next_event(&mut self) -> Option<LoopEvent> {
        self.event_rx.recv().await
    }

    pub async fn send_frame(&self, frame: String) -> Result<()> {
        self.cmd_tx
            .send(LoopCmd::SendData(frame))
            .await
            .map_err(|_| anyhow::anyhow!("event loop closed"))
    }

    /// Put a binary frame on the DataChannel.
    ///
    /// Takes [`crate::crypto::Sealed`] — a type that can only be built by the
    /// sealing path in `crate::crypto` — so handing this API plaintext is a
    /// compile error, not a review miss. (Encryption invariant, CLAUDE.md.)
    pub async fn send_binary(&self, data: crate::crypto::Sealed) -> Result<()> {
        self.cmd_tx
            .send(LoopCmd::SendBinary(data))
            .await
            .map_err(|_| anyhow::anyhow!("event loop closed"))
    }

    pub fn close(&self) {
        self.close.notify_one();
    }

    /// Give this connection up: end its event loop now and drop its socket, with nothing to flush
    /// (a round whose channel never opened). `close` would keep the loop answering the peer's ICE
    /// checks for its 3 s grace, so a peer would still see a channel open on a connection we left.
    pub fn abandon(&self) {
        #[cfg(test)]
        test_abandoned::record();
        self.loop_handle.abort();
    }

    /// Send Close and wait for the event loop to finish flushing all queued data.
    pub async fn close_and_flush(&self) {
        // The close signal is the loop's own, not a place in the command queue: a full queue
        // can neither delay nor lose it.
        self.close.notify_one();
    }

    pub async fn wait_closed(self) {
        let _ = self.loop_handle.await;
    }
}

/// Test seam (task 172, compiled in tests only): how many peers this thread has abandoned.
#[cfg(test)]
pub(crate) mod test_abandoned {
    thread_local! {
        static COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn record() {
        COUNT.with(|c| c.set(c.get() + 1));
    }

    /// Take (and reset) the count.
    pub(crate) fn take() -> usize {
        COUNT.with(|c| c.replace(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full command queue neither delays nor loses a close (task 163): the loop reads no command
    /// while `MAX_PENDING` frames wait for SCTP, so a close queued behind the frames would wait for
    /// them. A real loop with no channel open: 24 frames wait in `pending_sends`, 4 more fill the
    /// queue, and the next send blocks (real backpressure). `close_and_flush` and `close` return at
    /// once, and the frames already queued are still taken.
    #[tokio::test]
    async fn a_close_with_a_full_command_queue_returns_at_once_and_the_queue_is_bounded() {
        let peer = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        // 24 pending + 4 queued: the loop takes frames one at a time up to MAX_PENDING.
        for i in 0..28 {
            tokio::time::timeout(std::time::Duration::from_secs(5), peer.send_frame(format!("frame-{i}")))
                .await
                .expect("the first 28 frames fit")
                .unwrap();
        }
        let blocked = tokio::time::timeout(std::time::Duration::from_millis(500), peer.send_frame("one too many".to_owned())).await;
        assert!(blocked.is_err(), "the 29th frame waits: the loop reads no more commands while 24 wait for SCTP");
        tokio::time::timeout(std::time::Duration::from_secs(2), peer.close_and_flush())
            .await
            .expect("a close does not wait behind the full queue");
        peer.close();
    }

    /// While its loop runs the peer takes the answer and the peer's candidates (a stand-in value:
    /// the loop ignores what it cannot apply and stays up).
    #[tokio::test]
    async fn a_running_peer_takes_an_answer_and_a_candidate() {
        let peer = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        peer.add_ice_candidate(json!({"candidate": "not a candidate"})).await.unwrap();
        peer.handle_answer(json!("not an answer")).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!peer.loop_handle.is_finished(), "the loop stays up");
    }

    fn has_opened(event: Option<LoopEvent>) -> bool {
        match event {
            Some(LoopEvent::ChannelOpen) => true,
            _ => false,
        }
    }

    fn message_text(event: Option<LoopEvent>) -> Option<String> {
        match event {
            Some(LoopEvent::Message(text)) => Some(text),
            _ => None,
        }
    }

    #[test]
    fn only_an_open_event_is_an_open_channel_and_only_a_message_has_text() {
        assert_eq!(has_opened(Some(LoopEvent::ChannelOpen)), true);
        assert_eq!(has_opened(Some(LoopEvent::Done)), false);
        assert_eq!(message_text(Some(LoopEvent::Message("hi".into()))).as_deref(), Some("hi"));
        assert_eq!(message_text(Some(LoopEvent::Done)), None);
        assert_eq!(message_text(None), None);
    }

    /// Two real peers over loopback, channel open on both sides (as the loop's own ICE test does).
    async fn connected_pair() -> (SenderPeer, crate::webrtc::ReceiverPeer) {
        use crate::webrtc::ReceiverPeer;
        let mut sender = SenderPeer::new(vec![], None, SessionMode::Local).await.unwrap();
        let mut receiver = ReceiverPeer::from_offer(sender.offer_sdp_json(), vec![], None, SessionMode::Local).await.unwrap();
        sender.handle_answer(receiver.answer_sdp_json()).await.unwrap();
        let limit = std::time::Duration::from_secs(60);
        let (s, r) = tokio::join!(tokio::time::timeout(limit, sender.next_event()), tokio::time::timeout(limit, receiver.next_event()));
        assert_eq!(has_opened(s.expect("the sender's channel opens")), true);
        assert_eq!(has_opened(r.expect("the receiver's channel opens")), true);
        (sender, receiver)
    }

    /// The close signal ends the loop (task 163): with a live peer and nothing queued, `close()` then
    /// `wait_closed()` return within the loop's 3 s grace. Real time, a little over 3 s. (A loop with
    /// no peer at all has nothing to wake it, so it only notices the grace when something does.)
    #[tokio::test]
    async fn a_close_with_nothing_queued_ends_the_loop_within_its_grace() {
        let (sender, _receiver) = connected_pair().await;
        sender.close();
        tokio::time::timeout(std::time::Duration::from_secs(15), sender.wait_closed())
            .await
            .expect("the loop ends on the close signal");
    }

    /// A bare str0m peer, driven by hand on its own thread: it answers the sender's offer, and once
    /// its channel is open it calls `Rtc::close()` (DTLS close_notify, which is `Event::Closed` on the
    /// sender's side in str0m 0.26) and keeps pumping so the packets leave. Returns the join handle.
    fn bare_peer_that_closes_once_open(offer: Value) -> (Value, std::thread::JoinHandle<()>) {
        use std::time::{Duration, Instant};
        use str0m::change::SdpOffer;
        use str0m::net::{Protocol, Receive};
        use str0m::{Event, Input, Output};
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let (mut rtc, _) = build_rtc(addr, SessionMode::Local).unwrap();
        let offer = SdpOffer::from_sdp_string(offer["sdp"].as_str().unwrap()).unwrap();
        let answer = rtc.sdp_api().accept_offer(offer).unwrap();
        let answer_json = json!({ "type": "answer", "sdp": answer.to_sdp_string() });
        let handle = std::thread::spawn(move || {
            let started = Instant::now();
            let mut opened_at: Option<Instant> = None;
            let mut closed_at: Option<Instant> = None;
            let mut buf = vec![0u8; 2000];
            while started.elapsed() < Duration::from_secs(20) && closed_at.map_or(true, |t| t.elapsed() < Duration::from_secs(2)) {
                // Half a second after its channel opened (so the sender has seen it open too), close.
                if closed_at.is_none() && opened_at.map_or(false, |t| t.elapsed() > Duration::from_millis(500)) {
                    let _ = rtc.close();
                    closed_at = Some(Instant::now());
                }
                let wait = match rtc.poll_output() {
                    Ok(Output::Timeout(t)) => t.saturating_duration_since(Instant::now()),
                    Ok(Output::Transmit(t)) => {
                        let _ = socket.send_to(&t.contents, t.destination);
                        continue;
                    }
                    Ok(Output::Event(Event::ChannelOpen(..))) => {
                        opened_at = Some(Instant::now());
                        continue;
                    }
                    Ok(Output::Event(_)) => continue,
                    Err(_) => return,
                };
                socket.set_read_timeout(Some(wait.clamp(Duration::from_millis(1), Duration::from_millis(50)))).unwrap();
                match socket.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        if let Ok(r) = Receive::new(Protocol::Udp, src, addr, &buf[..n]) {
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
        (answer_json, handle)
    }

    /// str0m 0.26 reports a peer's close (DTLS close_notify, or a lost SCTP association) as
    /// `Event::Closed` and then goes inert: no ICE `Disconnected`, no wake-ups. The loop must end on
    /// it like on `ChannelClose`: `Done` reaches the caller and `close()` + `wait_closed()` return.
    /// (Task 243 fix pass 1; without the arm `wait_closed` blocks forever.)
    #[tokio::test]
    async fn a_peer_that_closes_ends_the_loop_with_done_and_wait_closed_returns() {
        let mut sender = SenderPeer::new(vec![], None, SessionMode::Local).await.unwrap();
        let (answer, peer) = bare_peer_that_closes_once_open(sender.offer_sdp_json());
        sender.handle_answer(answer).await.unwrap();
        let limit = std::time::Duration::from_secs(10);
        let opened = tokio::time::timeout(limit, sender.next_event()).await.expect("the channel opens");
        assert_eq!(has_opened(opened), true);
        let mut done = false;
        for _ in 0..50 {
            match tokio::time::timeout(limit, sender.next_event()).await.expect("the peer's close is reported") {
                Some(LoopEvent::Done) => {
                    done = true;
                    break;
                }
                Some(_) => continue,
                None => break,
            }
        }
        assert!(done, "the peer's close ends the loop with Done");
        sender.close();
        tokio::time::timeout(std::time::Duration::from_secs(5), sender.wait_closed())
            .await
            .expect("wait_closed returns after the peer closed");
        peer.join().unwrap();
    }

    /// With a live peer the frames queued before the close reach it, in order, and the loop then
    /// ends: `close_and_flush` is the close signal after queued data.
    #[tokio::test]
    async fn frames_queued_before_a_close_reach_a_live_peer_and_the_loop_then_ends() {
        let (sender, mut receiver) = connected_pair().await;
        for i in 0..3 {
            sender.send_frame(format!("frame-{i}")).await.unwrap();
        }
        sender.close_and_flush().await;
        let mut got = Vec::new();
        // Bounded, so a channel that closed (an endless run of `None`) fails instead of spinning.
        for _ in 0..1000 {
            let event = tokio::time::timeout(std::time::Duration::from_secs(20), receiver.next_event()).await.expect("the frames arrive");
            got.extend(message_text(event));
            if got.len() == 3 {
                break;
            }
        }
        assert_eq!(got, vec!["frame-0", "frame-1", "frame-2"]);
        tokio::time::timeout(std::time::Duration::from_secs(15), sender.wait_closed())
            .await
            .expect("the loop ends after its frames are flushed");
    }

    /// The event loop's command batching: text frames queued back to back (and a
    /// text frame behind a binary one) are taken in one pass. A real loop, no peer:
    /// with no channel the frames stay queued, so the loop must stay up (it exits
    /// only after a close with nothing pending) and must keep taking commands.
    /// (Two text frames in a row were queued only by the unsealed proof frame ahead of
    /// `metadata`, which task 153 removed; the loop still takes them in one pass.)
    #[tokio::test]
    async fn the_event_loop_batches_text_frames_queued_back_to_back_and_one_behind_a_binary_frame() {
        let peer = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        for i in 0..8 {
            peer.send_frame(format!("text-{i}")).await.unwrap();
        }
        peer.send_binary(crate::p2p::codec::encode_end(0)).await.unwrap();
        for i in 8..16 {
            peer.send_frame(format!("text-{i}")).await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!peer.loop_handle.is_finished(), "the loop must stay up with frames queued and no channel");
        peer.send_frame("after".to_owned()).await.expect("the loop still takes commands");
    }

    // ── the answer and the candidates have their own queue (task 172) ──

    /// The bug itself: on a runtime where the loop's task does not run until the test yields, an
    /// answer and eight candidates are handed over in one go. Before, the fifth was refused with
    /// "event loop closed" (the data queue holds four). Now every one is taken at once.
    #[tokio::test(flavor = "current_thread")]
    async fn an_answer_and_eight_candidates_in_one_go_are_all_taken_while_the_loop_has_not_run() {
        use futures_util::FutureExt;
        let peer = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        peer.handle_answer(json!("not an answer")).now_or_never().expect("taken at once").unwrap();
        for i in 0..8 {
            peer.add_ice_candidate(json!({"candidate": format!("not a candidate {i}")})).now_or_never().expect("taken at once").unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!peer.loop_handle.is_finished(), "the loop took them all and stayed up");
        peer.abandon();
    }

    /// The signalling does not wait behind data: with the data queue full and the loop reading no
    /// command (24 frames wait for SCTP, four more fill the queue), an answer and candidates are
    /// still taken at once and the loop reads them.
    #[tokio::test]
    async fn the_answer_and_candidates_are_taken_while_the_data_queue_is_full() {
        let peer = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        for i in 0..28 {
            tokio::time::timeout(std::time::Duration::from_secs(5), peer.send_frame(format!("frame-{i}"))).await.expect("the first 28 frames fit").unwrap();
        }
        let blocked = tokio::time::timeout(std::time::Duration::from_millis(300), peer.send_frame("one too many".to_owned())).await;
        assert!(blocked.is_err(), "the data queue is full: back-pressure is unchanged");
        let signalling = async {
            peer.handle_answer(json!("not an answer")).await.unwrap();
            for i in 0..8 {
                peer.add_ice_candidate(json!({"candidate": format!("not a candidate {i}")})).await.unwrap();
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), signalling).await.expect("the signalling does not wait behind the data");
        peer.abandon();
    }

    /// Dropping the signalling end while the loop is alive does not end the loop or make it spin: it
    /// stops asking that queue and goes on taking data commands. Twelve frames, each within a
    /// bound: a loop that kept asking the closed queue would be ready on it every turn and never
    /// read the data queue at all.
    #[tokio::test]
    async fn a_loop_whose_signalling_end_is_gone_stays_up_and_keeps_reading_data() {
        let SenderPeer { cmd_tx, signals, close: _close, event_rx: _event_rx, offer_sdp: _offer, loop_handle } =
            SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        drop(signals);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!loop_handle.is_finished(), "the loop stays up");
        for i in 0..12 {
            tokio::time::timeout(std::time::Duration::from_secs(3), cmd_tx.send(LoopCmd::SendData(format!("frame-{i}"))))
                .await
                .expect("the loop keeps reading the data queue")
                .unwrap();
        }
        loop_handle.abort();
    }

    /// An abandoned connection ends at once; closing one with no peer on it would only be noticed
    /// at the loop's next wake, after its 3 s grace.
    #[tokio::test]
    async fn an_abandoned_peer_ends_its_loop_at_once() {
        let _ = super::test_abandoned::take();
        let peer = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        peer.abandon();
        tokio::time::timeout(std::time::Duration::from_millis(500), peer.wait_closed()).await.expect("ended at once");
        assert_eq!(super::test_abandoned::take(), 1);
    }

    /// With the loop gone, the answer and the candidates say "event loop closed".
    #[tokio::test]
    async fn an_answer_or_candidate_for_a_gone_loop_says_the_event_loop_is_closed() {
        let peer = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        peer.abandon();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(peer.handle_answer(json!("sdp")).await.unwrap_err().to_string(), "event loop closed");
        assert_eq!(peer.add_ice_candidate(json!({})).await.unwrap_err().to_string(), "event loop closed");
    }
}
