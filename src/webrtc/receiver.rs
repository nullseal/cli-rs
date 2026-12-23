use anyhow::Result;
use serde_json::{json, Value};
use str0m::change::SdpOffer;
use tokio::sync::mpsc;

use crate::api::IceServer as ApiIceServer;

use super::event_loop::{self, IceDebug, SignalSender};
use super::ice_log;
use super::net::bind_udp;
use super::{build_rtc, setup_turn, LoopCmd, LoopEvent, SessionMode};

pub struct ReceiverPeer {
    cmd_tx: mpsc::Sender<LoopCmd>,
    /// The sender's candidates: their own queue, never the data queue above.
    signals: SignalSender,
    /// The loop's close signal (its own, not a place in the command queue).
    close: std::sync::Arc<tokio::sync::Notify>,
    event_rx: mpsc::UnboundedReceiver<LoopEvent>,
    answer_sdp: String,
    loop_handle: tokio::task::JoinHandle<()>,
}

impl ReceiverPeer {
    /// `mode` decides whether a `127.0.0.1` host candidate is advertised —
    /// [`SessionMode::Online`] for the server-signalled `--p2p` path (the only
    /// mode the product uses; `--local` has no WebRTC since task 128).
    /// See [`SessionMode`].
    pub async fn from_offer(
        offer_payload: Value,
        ice_servers: Vec<ApiIceServer>,
        bind_ip: Option<std::net::IpAddr>,
        mode: SessionMode,
    ) -> Result<Self> {
        Self::from_offer_inner(offer_payload, ice_servers, bind_ip, false, mode).await
    }

    /// Accept an offer in relay-only mode (only relay candidate, no host/srflx).
    pub async fn from_offer_relay_only(
        offer_payload: Value,
        ice_servers: Vec<ApiIceServer>,
        bind_ip: Option<std::net::IpAddr>,
        mode: SessionMode,
    ) -> Result<Self> {
        Self::from_offer_inner(offer_payload, ice_servers, bind_ip, true, mode).await
    }

    async fn from_offer_inner(
        offer_payload: Value,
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
        // in `gathered` now is everything the sender will ever hear about.
        ice_log::log_gathered(&gathered);

        let offer_sdp_str = offer_payload["sdp"]["sdp"]
            .as_str()
            .or_else(|| offer_payload["sdp"].as_str())
            .ok_or_else(|| anyhow::anyhow!("missing sdp in offer"))?;

        // The sender's candidates ride in the offer (no trickle) — record them so
        // the selected-pair line can name the remote candidate's type.
        let remote_candidates = ice_log::parse_sdp_candidates(offer_sdp_str);
        crate::commands::log::event(&format!(
            "ICE remote candidates in offer: {}",
            remote_candidates.len()
        ));

        let offer = SdpOffer::from_sdp_string(offer_sdp_str)
            .map_err(|e| anyhow::anyhow!("invalid SDP offer: {e}"))?;
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| anyhow::anyhow!("failed to accept offer: {e}"))?;
        let answer_sdp = answer.to_sdp_string();

        // What actually rides back to the sender inside the answer.
        ice_log::log_sent_in_sdp(&answer_sdp, "answer");

        let (cmd_tx, mut cmd_rx) = mpsc::channel(256);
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
                None,
                None,
                turn_relay,
                IceDebug::new(gathered, remote_candidates),
            )
            .await;
        });

        Ok(ReceiverPeer {
            cmd_tx,
            signals,
            close,
            event_rx,
            answer_sdp,
            loop_handle,
        })
    }

    pub fn answer_sdp_json(&self) -> Value {
        json!({ "type": "answer", "sdp": self.answer_sdp })
    }

    /// Hand the loop one of the sender's ICE candidates (task 172: on the signalling queue, the
    /// same rule and bound as the sender's; see `SignalSender`).
    pub async fn add_ice_candidate(&self, payload: Value) -> Result<()> {
        self.signals.candidate(payload).await
    }

    pub async fn next_event(&mut self) -> Option<LoopEvent> {
        self.event_rx.recv().await
    }

    /// Send a text frame back to the sender (the sync handshake's `syncMeta`).
    pub async fn send_frame(&self, frame: String) -> Result<()> {
        self.cmd_tx
            .send(LoopCmd::SendData(frame))
            .await
            .map_err(|_| anyhow::anyhow!("event loop closed"))
    }

    /// Send a binary frame back to the sender over the same DataChannel.
    ///
    /// The v2 single-payload flow is one-directional (its ACKs ride the
    /// signaling channel), but the direct multi-file transfer (task 058) needs a
    /// real answer channel — manifest acks, per-file ok/fail. The event loop
    /// captures the incoming channel's id on `ChannelOpen`, so writing back needs
    /// no extra setup.
    ///
    /// Takes [`crate::crypto::Sealed`] — see `SenderPeer::send_binary`.
    pub async fn send_binary(&self, data: crate::crypto::Sealed) -> Result<()> {
        self.cmd_tx
            .send(LoopCmd::SendBinary(data))
            .await
            .map_err(|_| anyhow::anyhow!("event loop closed"))
    }

    pub fn close(&self) {
        #[cfg(test)]
        test_closed::record();
        self.close.notify_one();
    }

    /// Give this connection up: end its event loop now and drop its socket, with nothing to flush
    /// (a round whose channel never opened; mirrors `SenderPeer::abandon`). `close` would keep the
    /// loop answering the sender's ICE checks for its 3 s grace, so the sender's page would still
    /// see a channel open on a connection we left.
    pub fn abandon(&self) {
        #[cfg(test)]
        test_abandoned::record();
        self.loop_handle.abort();
    }

    /// Close and wait for the event loop to drain (mirrors `SenderPeer`), so the
    /// last frames we wrote actually reach the wire before the process exits.
    pub async fn close_and_flush(&self) {
        self.close.notify_one();
    }
}

/// Test seam (task 172, compiled in tests only): how many receiver peers this thread has abandoned.
#[cfg(test)]
pub(crate) mod test_abandoned {
    thread_local! {
        static COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn record() {
        COUNT.with(|c| c.set(c.get() + 1));
    }

    /// The count so far.
    pub(crate) fn count() -> usize {
        COUNT.with(|c| c.get())
    }

    /// Take (and reset) the count.
    pub(crate) fn take() -> usize {
        COUNT.with(|c| c.replace(0))
    }
}

/// Test seam (task 185, compiled in tests only): how many times this thread has called `close` on a
/// receiver peer (the single-payload recipient closes its peer when core ends the session).
#[cfg(test)]
pub(crate) mod test_closed {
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
    use crate::webrtc::SenderPeer;

    /// An abandoned receiver peer ends its loop at once and a candidate for it then says so.
    #[tokio::test]
    async fn an_abandoned_receiver_peer_ends_its_loop_at_once() {
        let _ = test_abandoned::take();
        let sender = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        let receiver = ReceiverPeer::from_offer(sender.offer_sdp_json(), vec![], None, SessionMode::Online).await.unwrap();
        receiver.abandon();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !receiver.loop_handle.is_finished() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the loop ended at once");
        assert_eq!(test_abandoned::take(), 1);
        assert_eq!(receiver.add_ice_candidate(json!({})).await.unwrap_err().to_string(), "event loop closed");
        sender.abandon();
    }

    /// The receiver's candidates travel on the signalling queue too (task 172): a burst handed over
    /// while its loop has not run is taken at once and none is refused, however many.
    #[tokio::test(flavor = "current_thread")]
    async fn a_burst_of_candidates_is_taken_while_the_loop_has_not_run() {
        use futures_util::FutureExt;
        let sender = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        let receiver = ReceiverPeer::from_offer(sender.offer_sdp_json(), vec![], None, SessionMode::Online).await.unwrap();
        for i in 0..40 {
            receiver
                .add_ice_candidate(json!({"candidate": format!("not a candidate {i}")}))
                .now_or_never()
                .expect("taken at once")
                .unwrap();
        }
        receiver.close();
        sender.abandon();
    }
}
