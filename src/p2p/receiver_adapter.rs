//! P2P v2 receiver data-plane adapter — thin I/O around `ReceiverEngine` + `codec`.
//!
//! Decodes binary DataChannel frames, drives the ReceiverEngine, decrypts each
//! delivered chunk (injected decryptor), and emits `p2p:ack` / `p2p:request` via
//! the injected transport. Contains NO protocol decisions — those live in
#![allow(dead_code)] // library/adapter surface — exercised by #[cfg(test)]
//! `ReceiverEngine`.
//!
//! Mirrors the web `user/src/lib/p2p/receiver-adapter.ts`.

use anyhow::Result;

use super::codec;
use super::receiver_engine::{ReceiverAction, ReceiverEngine};

// ── Traits (injected I/O — unit-testable with fakes) ─────────────────────────

pub trait ReceiverTransport {
    fn emit_ack(&mut self, through: u64);
    fn emit_request(&mut self, from: u64);
}

pub trait ReceiverDecryptorT {
    fn decrypt_chunk_at(&mut self, ciphertext: &[u8], index: u64) -> Result<Vec<u8>>;
}

// ── Adapter outputs (returned to caller for flexible handling) ───────────────

#[derive(Debug)]
pub enum AdapterOutput {
    Deliver { index: u64, plaintext: Vec<u8> },
    /// The chunk's GCM tag did not verify: the sender sealed it under another
    /// password (or the bytes were altered, which DTLS rules out). The caller
    /// decides what ends; nothing is delivered for this index.
    DecryptFailed { index: u64 },
    Complete,
    Ack { through: u64 },
    Request { from: u64 },
}

// ── ReceiverAdapter ──────────────────────────────────────────────────────────

pub struct ReceiverAdapter<T: ReceiverTransport, D: ReceiverDecryptorT> {
    engine: ReceiverEngine,
    decryptor: D,
    transport: T,
    finished: bool,
}

impl<T: ReceiverTransport, D: ReceiverDecryptorT> ReceiverAdapter<T, D> {
    pub fn new(engine: ReceiverEngine, decryptor: D, transport: T) -> Self {
        ReceiverAdapter {
            engine,
            decryptor,
            transport,
            finished: false,
        }
    }

    /// Feed one raw binary frame (chunk/end) from the DataChannel.
    /// Returns adapter outputs for the caller to handle (deliver plaintext, complete).
    pub fn on_frame(&mut self, frame: &[u8], now: u64) -> Vec<AdapterOutput> {
        if self.finished {
            return vec![];
        }
        let decoded = match codec::decode(frame) {
            Ok(f) => f,
            Err(_) => return vec![],
        };
        // The sender is talking, delivered or not: the engine's stall counts from here.
        self.engine.heard(now);
        match decoded {
            codec::Frame::Chunk { index, payload } => {
                let actions = self.engine.chunk(index, now);
                self.apply_all(actions, Some(payload))
            }
            codec::Frame::End { total_chunks } => {
                let actions = self.engine.end(total_chunks);
                self.apply_all(actions, None)
            }
        }
    }

    /// Timer pulse — periodic ACK and stall-driven resend requests.
    pub fn tick(&mut self, now: u64) -> Vec<AdapterOutput> {
        if self.finished {
            return vec![];
        }
        let actions = self.engine.tick(now);
        self.apply_all(actions, None)
    }

    /// The adapter starts receiving at `now` (ms): stall detection counts from here.
    pub fn started(&mut self, now: u64) {
        self.engine.started(now);
    }

    /// Note control-plane traffic (feeds stall detection).
    pub fn control_activity(&mut self, now: u64) {
        self.engine.control_activity(now);
    }

    pub fn is_complete(&self) -> bool {
        self.finished
    }

    /// Access pending acks (for loopback test pumping).
    pub fn pending_acks(&self) -> &[u64] {
        &[]
    }

    /// Access pending requests (for loopback test pumping).
    pub fn pending_requests(&self) -> &[u64] {
        &[]
    }

    /// Mutable access to transport (for loopback test pumping).
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    // ── internals ────────────────────────────────────────────────────────────

    fn apply_all(
        &mut self,
        actions: Vec<ReceiverAction>,
        payload: Option<&[u8]>,
    ) -> Vec<AdapterOutput> {
        let mut outputs = Vec::new();
        for action in actions {
            if let Some(out) = self.apply(action, payload) {
                outputs.push(out);
            }
        }
        outputs
    }

    fn apply(&mut self, action: ReceiverAction, payload: Option<&[u8]>) -> Option<AdapterOutput> {
        match action {
            ReceiverAction::Deliver { index } => {
                let ciphertext = payload?;
                match self.decryptor.decrypt_chunk_at(ciphertext, index) {
                    Ok(plaintext) => Some(AdapterOutput::Deliver { index, plaintext }),
                    Err(_) => Some(AdapterOutput::DecryptFailed { index }),
                }
            }
            ReceiverAction::Ack { through } => {
                self.transport.emit_ack(through);
                Some(AdapterOutput::Ack { through })
            }
            ReceiverAction::Request { from } => {
                self.transport.emit_request(from);
                Some(AdapterOutput::Request { from })
            }
            ReceiverAction::Complete => {
                self.finished = true;
                Some(AdapterOutput::Complete)
            }
            ReceiverAction::Ignore => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Identity decryptor; a chunk whose first byte is 0xFF fails to authenticate
    /// (stands in for a tampered tag).
    struct FakeDecryptor;
    impl ReceiverDecryptorT for FakeDecryptor {
        fn decrypt_chunk_at(&mut self, ciphertext: &[u8], _index: u64) -> Result<Vec<u8>> {
            anyhow::ensure!(ciphertext.first() != Some(&0xFF), "authentication failed");
            Ok(ciphertext.to_vec())
        }
    }

    #[derive(Default)]
    struct MemTransport {
        pub acks: Vec<u64>,
        pub requests: Vec<u64>,
    }
    impl ReceiverTransport for MemTransport {
        fn emit_ack(&mut self, through: u64) {
            self.acks.push(through);
        }
        fn emit_request(&mut self, from: u64) {
            self.requests.push(from);
        }
    }

    #[test]
    fn in_order_chunks_deliver_and_ack_on_batch() {
        let engine = ReceiverEngine::new(4, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());

        let data = vec![0xaa, 0xbb, 0xcc];
        for i in 0..4u64 {
            let frame = codec::encode_chunk(i, &data);
            let outputs = adapter.on_frame(&frame, 0);
            // Each chunk delivers
            assert!(outputs.iter().any(|o| matches!(o, AdapterOutput::Deliver { index, .. } if *index == i)));
        }
        // After 4th chunk (batch boundary), should have emitted ack
        assert_eq!(adapter.transport_mut().acks, vec![3]);
    }

    #[test]
    fn gap_triggers_request() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());

        // Send chunk 0
        let frame0 = codec::encode_chunk(0, &[0x01]);
        adapter.on_frame(&frame0, 0);

        // Skip chunk 1, send chunk 5 → should request from 1
        let frame5 = codec::encode_chunk(5, &[0x05]);
        let outputs = adapter.on_frame(&frame5, 0);
        assert!(outputs.iter().any(|o| matches!(o, AdapterOutput::Request { from: 1 })));
        assert_eq!(adapter.transport_mut().requests, vec![1]);
    }

    #[test]
    fn end_completes_when_contiguous() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());

        for i in 0..3u64 {
            let frame = codec::encode_chunk(i, &[i as u8]);
            adapter.on_frame(&frame, 0);
        }
        let end_frame = codec::encode_end(3).into_bytes();
        let outputs = adapter.on_frame(&end_frame, 0);
        assert!(outputs.iter().any(|o| matches!(o, AdapterOutput::Complete)));
        assert!(adapter.is_complete());
    }

    #[test]
    fn end_with_gap_requests_missing() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());

        // Only deliver chunk 0
        let frame0 = codec::encode_chunk(0, &[0x00]);
        adapter.on_frame(&frame0, 0);

        // End says total=3 but we only have 0
        let end_frame = codec::encode_end(3).into_bytes();
        let outputs = adapter.on_frame(&end_frame, 0);
        assert!(outputs.iter().any(|o| matches!(o, AdapterOutput::Request { from: 1 })));
        assert!(!adapter.is_complete());
    }

    // ── Task 140: refusals, timers, the decryptor contract ───────────────────

    /// Records every `(index, ciphertext)` it is asked to decrypt and echoes the
    /// ciphertext back reversed, so a test can see the exact bytes that flowed.
    #[derive(Default)]
    struct RecordingDecryptor {
        calls: Vec<(u64, Vec<u8>)>,
    }
    impl ReceiverDecryptorT for RecordingDecryptor {
        fn decrypt_chunk_at(&mut self, ciphertext: &[u8], index: u64) -> Result<Vec<u8>> {
            self.calls.push((index, ciphertext.to_vec()));
            Ok(ciphertext.iter().rev().copied().collect())
        }
    }

    fn debug_of(outputs: &[AdapterOutput]) -> Vec<String> {
        outputs.iter().map(|o| format!("{o:?}")).collect()
    }

    #[test]
    fn the_decryptor_gets_the_exact_ciphertext_and_the_chunk_index_the_frame_carried() {
        let engine = ReceiverEngine::new(64, 250, 5000, 7);
        let mut adapter =
            ReceiverAdapter::new(engine, RecordingDecryptor::default(), MemTransport::default());
        let out = adapter.on_frame(&codec::encode_chunk(7, &[1, 2, 3]), 0);
        assert_eq!(debug_of(&out), vec!["Deliver { index: 7, plaintext: [3, 2, 1] }"]);
        assert_eq!(adapter.decryptor.calls, vec![(7, vec![1, 2, 3])]);
    }

    #[test]
    fn a_batch_boundary_outputs_the_delivery_then_the_ack_and_tells_the_transport() {
        let engine = ReceiverEngine::new(2, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        adapter.on_frame(&codec::encode_chunk(0, &[0]), 0);
        let out = adapter.on_frame(&codec::encode_chunk(1, &[9]), 0);
        assert_eq!(debug_of(&out), vec!["Deliver { index: 1, plaintext: [9] }", "Ack { through: 1 }"]);
        assert_eq!(adapter.transport_mut().acks, vec![1]);
        assert!(adapter.transport_mut().requests.is_empty());
    }

    #[test]
    fn a_duplicate_chunk_outputs_nothing_and_is_not_decrypted_again() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let mut adapter =
            ReceiverAdapter::new(engine, RecordingDecryptor::default(), MemTransport::default());
        adapter.on_frame(&codec::encode_chunk(0, &[1]), 0);
        let out = adapter.on_frame(&codec::encode_chunk(0, &[1]), 0);
        assert!(out.is_empty());
        assert_eq!(adapter.decryptor.calls.len(), 1);
    }

    #[test]
    fn a_frame_that_does_not_decode_is_dropped_without_touching_the_engine_or_transport() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        for bad in [&[][..], &[codec::FRAME_CHUNK, 0, 0][..], &[codec::FRAME_END][..], &[0x09, 0, 0, 0, 0, 0, 0, 0, 0][..], &b"{\"type\":\"metadata\"}"[..]] {
            assert!(adapter.on_frame(bad, 0).is_empty(), "{bad:?}");
        }
        assert_eq!(adapter.engine.expected_index(), 0);
        assert!(adapter.transport_mut().acks.is_empty() && adapter.transport_mut().requests.is_empty());
        assert!(!adapter.is_complete());
    }

    #[test]
    fn once_complete_the_adapter_ignores_frames_and_timer_pulses() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        adapter.on_frame(&codec::encode_chunk(0, &[1]), 0);
        let end = codec::encode_end(1).into_bytes();
        assert_eq!(debug_of(&adapter.on_frame(&end, 0)), vec!["Complete"]);
        assert!(adapter.is_complete());
        assert!(adapter.on_frame(&codec::encode_chunk(1, &[2]), 0).is_empty());
        assert!(adapter.on_frame(&end, 0).is_empty());
        assert!(adapter.tick(1_000_000).is_empty());
        assert!(adapter.transport_mut().acks.is_empty(), "nothing acked after completion");
    }

    #[test]
    fn the_timer_pulse_acks_new_data_and_requests_a_resend_after_a_stall() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        adapter.on_frame(&codec::encode_chunk(0, &[1]), 0);
        // A gap is asked for at once: only a request outstanding can stall (task 260).
        assert_eq!(debug_of(&adapter.on_frame(&codec::encode_chunk(5, &[1]), 0)), vec!["Request { from: 1 }"]);
        assert!(adapter.tick(100).is_empty(), "inside the ack interval");
        assert_eq!(debug_of(&adapter.tick(250)), vec!["Ack { through: 0 }"]);
        assert_eq!(adapter.transport_mut().acks, vec![0]);
        // Control traffic after the data, then silence for the stall timeout.
        adapter.control_activity(2000);
        assert!(adapter.tick(4999).is_empty());
        assert_eq!(debug_of(&adapter.tick(5000)), vec!["Request { from: 1 }"]);
        assert_eq!(adapter.transport_mut().requests, vec![1, 1], "the gap's request, then the stall's repeat");
    }

    /// `started` puts the stall clock at the adapter's start, not at the epoch (task 163). Since task 266 it
    /// no longer decides when a stall fires (every request follows a frame, which moves the clock),
    /// so this test pins the repeat of a request outstanding, not the start.
    #[test]
    fn a_started_adapter_counts_its_stall_from_its_start() {
        let engine = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        adapter.started(100_000);
        // A frame behind a gap asks for chunk 0 at once: only a request outstanding can stall (task 260).
        assert_eq!(debug_of(&adapter.on_frame(&codec::encode_chunk(3, &[1]), 100_000)), vec!["Request { from: 0 }"]);
        adapter.control_activity(100_001);
        assert!(adapter.tick(104_999).is_empty(), "nothing asked for yet");
        assert_eq!(debug_of(&adapter.tick(105_000)), vec!["Request { from: 0 }"]);
        assert_eq!(adapter.transport_mut().requests, vec![0, 0], "the gap's request, then the stall's repeat");
    }

    /// Frames behind a gap that was asked for are still the sender talking: the stall does not
    /// re-ask while they arrive, only after the timeout with no frame at all.
    #[test]
    fn frames_that_still_arrive_behind_a_gap_do_not_let_the_stall_ask_again() {
        let engine = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        adapter.started(0);
        assert_eq!(debug_of(&adapter.on_frame(&codec::encode_chunk(3, &[1]), 1000)), vec!["Request { from: 0 }"]);
        for second in 2..12u64 {
            assert!(adapter.on_frame(&codec::encode_chunk(3 + second, &[1]), second * 1000).is_empty());
            adapter.control_activity(second * 1000);
            assert!(adapter.tick(second * 1000).is_empty(), "{second} s");
        }
        adapter.control_activity(16_000);
        assert_eq!(debug_of(&adapter.tick(16_000)), vec!["Request { from: 0 }"]);
        assert_eq!(adapter.transport_mut().requests, vec![0, 0]);
    }

    #[test]
    fn a_deliver_action_without_a_payload_produces_no_output() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        assert!(adapter.apply(ReceiverAction::Deliver { index: 0 }, None).is_none());
        assert!(adapter.apply(ReceiverAction::Ignore, Some(&[1])).is_none());
    }

    #[test]
    fn a_chunk_that_fails_to_decrypt_is_reported_and_never_delivered() {
        // The engine advances before the decryptor runs, so the index moves on and a
        // later batch ack still counts it; but the failure is an output the caller
        // sees (a wrong password), not a chunk lost without a word.
        let engine = ReceiverEngine::new(2, 250, 5000, 0);
        let mut adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        let first = adapter.on_frame(&codec::encode_chunk(0, &[0xFF]), 0);
        assert_eq!(debug_of(&first), vec!["DecryptFailed { index: 0 }"]);
        let second = adapter.on_frame(&codec::encode_chunk(1, &[2]), 0);
        assert_eq!(debug_of(&second), vec!["Deliver { index: 1, plaintext: [2] }", "Ack { through: 1 }"]);
        assert_eq!(adapter.engine.expected_index(), 2);
        assert_eq!(adapter.transport_mut().acks, vec![1]);
    }

    #[test]
    fn the_loopback_stubs_report_nothing_pending() {
        let engine = ReceiverEngine::new(64, 250, 5000, 0);
        let adapter = ReceiverAdapter::new(engine, FakeDecryptor, MemTransport::default());
        assert!(adapter.pending_acks().is_empty());
        assert!(adapter.pending_requests().is_empty());
    }
}
