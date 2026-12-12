//! P2PControl — typed emit API + event receivers.

use anyhow::Result;
use serde_json::{json, Value};

use crate::events::P2PEvents;
use crate::transport::ControlTransport;

// ── Role ──────────────────────────────────────────────────────────────────────

/// Which side of a transfer is speaking, as `p2p:complete` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Sender,
    Recipient,
}

impl Role {
    /// The wire spelling core and the web use.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Sender => "sender",
            Role::Recipient => "recipient",
        }
    }
}

// ── P2PControl ────────────────────────────────────────────────────────────────

/// High-level P2P control handle.
///
/// Wraps a `ControlTransport` with a typed emit API and holds the inbound
/// event receivers.
pub struct P2PControl<T: ControlTransport> {
    transport: T,
    pub events: P2PEvents,
}

impl<T: ControlTransport> P2PControl<T> {
    pub fn new(transport: T, events: P2PEvents) -> Self {
        Self { transport, events }
    }

    // ── Emit API ──────────────────────────────────────────────────────────────

    /// Join a session room. `proof` is the password proof a gated session
    /// requires from both roles (task 095); it is put in the payload only when
    /// given, so a `--local` join and a legacy session carry exactly the
    /// original two fields.
    pub fn join(&self, session_id: &str, role: &str, proof: Option<&str>) -> Result<()> {
        let mut payload = json!({
            "sessionId": session_id,
            "role": role,
        });
        if let Some(proof) = proof {
            payload["proof"] = json!(proof);
        }
        self.transport.emit("p2p:join", &payload)
    }

    pub fn offer(&self, sdp: &Value) -> Result<()> {
        self.transport.emit("p2p:offer", &json!({ "sdp": sdp }))
    }

    pub fn answer(&self, sdp: &Value) -> Result<()> {
        self.transport.emit("p2p:answer", &json!({ "sdp": sdp }))
    }

    pub fn ice(&self, candidate: &Value) -> Result<()> {
        self.transport.emit("p2p:ice", candidate)
    }

    pub fn metadata(&self, metadata: &Value) -> Result<()> {
        self.transport.emit("p2p:metadata", metadata)
    }

    /// Tell core data is still arriving, so its stall timer stays alive and a
    /// session moves from negotiating to transferring (task 153). The payload is
    /// `{role}` and nothing else, as the web recipient sends it (task 102): core
    /// uses the event's arrival, no reader needs a count, and a total would give
    /// the content size. `Role` and the absence of any other parameter keep it so.
    pub fn progress(&self, role: Role) -> Result<()> {
        self.transport.emit("p2p:progress", &json!({
            "role": role.as_str(),
        }))
    }

    /// Tell the peer this side is done. The payload is `{role}` and nothing
    /// else: `Role` has two variants, so unlike a `&str` it cannot carry a
    /// digest or a size, and the method has no other parameter (task 103).
    /// This holds for `complete` only; `offer`, `answer`, `ice`, `metadata`
    /// and the raw transport accept any value. Core is untrusted and anything
    /// derived from the content would leak it; integrity is checked locally by
    /// the recipient.
    pub fn complete(&self, role: Role) -> Result<()> {
        self.transport.emit("p2p:complete", &json!({
            "role": role.as_str(),
        }))
    }

    pub fn ack(&self, through: u64) -> Result<()> {
        self.transport.emit("p2p:ack", &json!({
            "through": through,
        }))
    }

    pub fn request(&self, from: u64) -> Result<()> {
        self.transport.emit("p2p:request", &json!({
            "from": from,
        }))
    }

    pub fn dc_status(&self, connected: bool) -> Result<()> {
        self.transport.emit("p2p:dc-status", &json!({
            "connected": connected,
        }))
    }

    pub fn delete(&self) -> Result<()> {
        self.transport.emit("p2p:delete", &json!({}))
    }

    pub fn is_alive(&self) -> bool {
        self.transport.is_alive()
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use crate::events;

    struct MockTransport {
        calls: Arc<Mutex<Vec<(String, Value)>>>,
        alive: bool,
    }

    impl MockTransport {
        fn new() -> (Self, Arc<Mutex<Vec<(String, Value)>>>) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            (Self { calls: calls.clone(), alive: true }, calls)
        }
    }

    impl ControlTransport for MockTransport {
        fn emit(&self, event: &str, payload: &Value) -> Result<()> {
            self.calls.lock().unwrap().push((event.to_owned(), payload.clone()));
            Ok(())
        }

        fn is_alive(&self) -> bool {
            self.alive
        }
    }

    #[test]
    fn join_emits_correct_payload() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        ctrl.join("sess1", "sender", None).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, "p2p:join");
        assert_eq!(recorded[0].1["sessionId"], "sess1");
        assert_eq!(recorded[0].1["role"], "sender");
        // Without a proof (a `--local` join) the key is absent, not null.
        assert!(recorded[0].1.as_object().unwrap().get("proof").is_none());
    }

    #[test]
    fn join_with_a_proof_puts_it_in_the_payload() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        ctrl.join("k7m9xq", "recipient", Some("abc123proof")).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:join");
        assert_eq!(recorded[0].1["sessionId"], "k7m9xq");
        assert_eq!(recorded[0].1["role"], "recipient");
        assert_eq!(recorded[0].1["proof"], "abc123proof");
    }

    #[test]
    fn offer_emits_correct_payload() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        let sdp = json!({"type": "offer", "sdp": "v=0..."});
        ctrl.offer(&sdp).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:offer");
        assert_eq!(recorded[0].1["sdp"], sdp);
    }

    #[test]
    fn answer_emits_correct_payload() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        let sdp = json!({"type": "answer", "sdp": "v=0..."});
        ctrl.answer(&sdp).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:answer");
        assert_eq!(recorded[0].1["sdp"], sdp);
    }

    #[test]
    fn ack_emits_through() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        ctrl.ack(42).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:ack");
        assert_eq!(recorded[0].1["through"], 42);
    }

    #[test]
    fn request_emits_from() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        ctrl.request(10).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:request");
        assert_eq!(recorded[0].1["from"], 10);
    }

    #[test]
    fn progress_emits_the_role_and_nothing_else() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        ctrl.progress(Role::Recipient).unwrap();
        ctrl.progress(Role::Sender).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0], ("p2p:progress".to_owned(), json!({"role": "recipient"})));
        assert_eq!(recorded[1], ("p2p:progress".to_owned(), json!({"role": "sender"})));
    }

    #[test]
    fn complete_emits_the_role_and_nothing_else() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        ctrl.complete(Role::Sender).unwrap();
        ctrl.complete(Role::Recipient).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2, "exactly one emit per call");
        assert_eq!(recorded[0].0, "p2p:complete");
        assert_eq!(recorded[0].1, json!({"role": "sender"}));
        assert_eq!(recorded[1].0, "p2p:complete");
        assert_eq!(recorded[1].1, json!({"role": "recipient"}));
    }

    #[test]
    fn dc_status_emits_connected() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        ctrl.dc_status(true).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:dc-status");
        assert_eq!(recorded[0].1["connected"], true);
    }

    #[test]
    fn delete_emits_empty_payload() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        ctrl.delete().unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:delete");
        assert_eq!(recorded[0].1, json!({}));
    }

    #[test]
    fn is_alive_delegates_to_transport() {
        let (mock, _calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);
        assert!(ctrl.is_alive());
    }

    #[test]
    fn ice_emits_candidate_directly() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        let candidate = json!({"candidate": "candidate:...", "sdpMLineIndex": 0});
        ctrl.ice(&candidate).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:ice");
        assert_eq!(recorded[0].1, candidate);
    }

    #[test]
    fn metadata_emits_value_directly() {
        let (mock, calls) = MockTransport::new();
        let (_senders, events) = events::create_channels();
        let ctrl = P2PControl::new(mock, events);

        let meta = json!({"contentType": "file", "fileName": "test.txt"});
        ctrl.metadata(&meta).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "p2p:metadata");
        assert_eq!(recorded[0].1, meta);
    }
}
