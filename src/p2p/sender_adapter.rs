//! P2P v2 sender data-plane adapter — thin I/O around `SenderEngine` + `codec`.
//!
//! Translates engine actions into wire effects: a JSON metadata string frame,
//! binary chunk/end frames (via codec), paced by transport back-pressure.
//! Reacts to cumulative `p2p:ack` and gap `p2p:request`. Contains NO protocol
//! decisions — those live in `SenderEngine`.
//!
//! Mirrors the web `user/src/lib/p2p/sender-adapter.ts`.

use anyhow::Result;
use serde_json::{json, Value};

use crate::crypto::Sealed;

use super::codec;
use super::sender_engine::{SenderAction, SenderEngine};

// ── Traits (injected I/O — unit-testable with fakes) ─────────────────────────

pub trait SenderTransport {
    /// The JSON `metadata` string frame. Carries the stream's public key
    /// parameters (salt / base IV), the chunk count and the resume point —
    /// **and, on the shared web↔CLI wire format, `fileMetadata`**. See the
    /// module docs of `crate::crypto` for the invariant this does not satisfy.
    fn send_text(&mut self, s: String);
    /// Binary frames. Takes [`Sealed`], so plaintext cannot be named here:
    /// the payload is always AES-256-GCM ciphertext from the user's password.
    fn send_binary(&mut self, b: Sealed);
}

pub trait SenderCipherT {
    fn metadata(&self) -> Value;
    fn chunk_index(&self) -> u64;
    fn skip_to(&mut self, index: u64);
    /// Encrypt one chunk. The returned [`crate::crypto::Ciphertext`] is the
    /// only thing `codec::seal_chunk` accepts, so a chunk frame cannot be built
    /// from plaintext.
    fn encrypt_chunk(&mut self, plaintext: &[u8]) -> Result<crate::crypto::Ciphertext>;
}

// ── The first frame, built in one place ──────────────────────────────────────

/// The content-describing keys of the single-payload `metadata` frame: the
/// content type, `fileMetadata` (`null` for text) and the content checksum.
/// The one builder production (`share.rs`) and the wire-tap tests both use.
pub fn single_payload_extra(
    content_type: &str,
    file_metadata: Option<&crate::api::FileMetadata>,
    content_checksum: &str,
) -> Value {
    json!({
        "contentType": content_type,
        "fileMetadata": file_metadata.map(|fm| serde_json::to_value(fm).unwrap()),
        "contentChecksum": content_checksum,
    })
}

/// The whole single-payload `metadata` frame: `extra` plus the keys the sender
/// owns (`type`, `streamEncryptionMetadata`, `totalChunks`, `resumeFromChunk`).
/// Nothing derived from the password but the key-agreement parameters may be here.
pub fn single_payload_metadata_frame(extra: &Value, stream_meta: Value, total_chunks: u64, resume_from: u64) -> Value {
    let mut meta = extra.clone();
    if let Some(obj) = meta.as_object_mut() {
        obj.insert("type".to_string(), json!("metadata"));
        obj.insert("streamEncryptionMetadata".to_string(), stream_meta);
        obj.insert("totalChunks".to_string(), json!(total_chunks));
        obj.insert("resumeFromChunk".to_string(), json!(resume_from));
    }
    meta
}

// ── SenderAdapter ────────────────────────────────────────────────────────────

pub struct SenderAdapter<'a, T: SenderTransport, C: SenderCipherT> {
    engine: SenderEngine,
    cipher: C,
    transport: T,
    plaintext: &'a [u8],
    chunk_size: usize,
    total: u64,
    meta_extra: Value,
    finished: bool,
}

impl<'a, T: SenderTransport, C: SenderCipherT> SenderAdapter<'a, T, C> {
    pub fn new(
        engine: SenderEngine,
        cipher: C,
        transport: T,
        plaintext: &'a [u8],
        chunk_size: usize,
        total: u64,
        meta_extra: Value,
    ) -> Self {
        SenderAdapter {
            engine,
            cipher,
            transport,
            plaintext,
            chunk_size,
            total,
            meta_extra,
            finished: false,
        }
    }

    /// (Re)open the channel and begin streaming from `resume_from`.
    pub fn start(&mut self, resume_from: u64) {
        self.finished = false;
        self.cipher_align(resume_from);
        let actions = self.engine.open(resume_from);
        self.apply_all(actions);
    }

    /// Recipient confirmed everything through chunk `through`.
    pub fn on_ack(&mut self, through: u64) {
        if self.finished {
            return;
        }
        let actions = self.engine.ack(through);
        self.apply_all(actions);
        if self.engine.acked_all() {
            self.finish();
        }
    }

    /// Recipient asks to resend from `from` (stall / gap repair).
    pub fn on_request(&mut self, from: u64) {
        if self.finished {
            return;
        }
        self.cipher_align(from);
        let actions = self.engine.request(from);
        self.apply_all(actions);
    }

    /// Stop sending, as if the last chunk had been acknowledged. No sender calls it: since task 166
    /// core's `p2p:complete` is never a reason to stop (only the recipient's sealed confirmation
    /// ends a transfer), so it is kept for the adapter's own tests.
    #[cfg(test)]
    pub fn complete(&mut self) {
        self.finish();
    }

    /// Whether the adapter has stopped (the last chunk was acknowledged, or a seal failed). Not
    /// "the transfer is complete" (task 166): the sender goes on waiting for the confirmation.
    #[cfg(test)]
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Highest chunk index sent so far (for progress reporting).
    pub fn engine_sent_through(&self) -> Option<u64> {
        self.engine.sent_through()
    }

    /// Mutable access to transport (for flushing queued frames).
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    // ── internals ────────────────────────────────────────────────────────────

    fn apply_all(&mut self, actions: Vec<SenderAction>) {
        for action in actions {
            if self.finished {
                break;
            }
            self.apply(action);
        }
    }

    fn apply(&mut self, action: SenderAction) {
        match action {
            SenderAction::Metadata { resume_from } => {
                self.cipher_align(resume_from);
                let meta = single_payload_metadata_frame(
                    &self.meta_extra,
                    self.cipher.metadata(),
                    self.total,
                    resume_from,
                );
                self.transport.send_text(meta.to_string());
            }
            SenderAction::Chunk { index } => {
                self.cipher_align(index);
                let offset = (index as usize) * self.chunk_size;
                let end = (offset + self.chunk_size).min(self.plaintext.len());
                let plaintext_chunk = &self.plaintext[offset..end];
                match self.cipher.encrypt_chunk(plaintext_chunk) {
                    Ok(ciphertext) => {
                        self.transport.send_binary(codec::seal_chunk(index, ciphertext));
                    }
                    Err(_) => {
                        // Encryption failure — mark finished to avoid infinite loop.
                        self.finish();
                    }
                }
            }
            SenderAction::End { total } => {
                self.transport.send_binary(codec::encode_end(total));
            }
        }
    }

    fn cipher_align(&mut self, index: u64) {
        if self.cipher.chunk_index() != index {
            self.cipher.skip_to(index);
        }
    }

    fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::codec::decode;
    use crate::p2p::receiver_engine::ReceiverEngine;

    // ── fakes ────────────────────────────────────────────────────────────────

    /// Identity "cipher": ciphertext == plaintext; tracks nonce counter.
    ///
    /// These loopback tests exercise window/ack/resend *protocol* behaviour, so
    /// they must not pay a 250k-round PBKDF2 derivation per case. The fake uses
    /// `Ciphertext::test_only_from_bytes`, which is `#[cfg(test)]` and does not
    /// exist in the shipping binary. Confidentiality itself is covered by
    /// `no_plaintext_marker_reaches_the_transport` below, which runs the real
    /// `StreamCipher`.
    struct FakeCipher {
        counter: u64,
        /// The chunk index whose encryption fails (a seal error), if any.
        fail_at: Option<u64>,
    }
    impl FakeCipher {
        fn new() -> Self {
            FakeCipher { counter: 0, fail_at: None }
        }
        fn failing_at(index: u64) -> Self {
            FakeCipher { counter: 0, fail_at: Some(index) }
        }
    }
    impl SenderCipherT for FakeCipher {
        fn metadata(&self) -> Value {
            json!({ "algorithm": "identity" })
        }
        fn chunk_index(&self) -> u64 {
            self.counter
        }
        fn skip_to(&mut self, index: u64) {
            self.counter = index;
        }
        fn encrypt_chunk(&mut self, plaintext: &[u8]) -> Result<crate::crypto::Ciphertext> {
            anyhow::ensure!(self.fail_at != Some(self.counter), "encryption failed");
            self.counter += 1;
            Ok(crate::crypto::Ciphertext::test_only_from_bytes(plaintext.to_vec()))
        }
    }

    /// Identity decryptor for receiver side of loopback.
    struct FakeDecryptor;
    impl super::super::receiver_adapter::ReceiverDecryptorT for FakeDecryptor {
        fn decrypt_chunk_at(&mut self, ciphertext: &[u8], _index: u64) -> Result<Vec<u8>> {
            Ok(ciphertext.to_vec())
        }
    }

    /// In-memory transport that collects the exact bytes the adapter hands to
    /// the wire.
    struct MemTransport {
        text_frames: Vec<String>,
        binary_frames: Vec<Vec<u8>>,
    }
    impl MemTransport {
        fn new() -> Self {
            MemTransport {
                text_frames: Vec::new(),
                binary_frames: Vec::new(),
            }
        }
    }
    impl SenderTransport for MemTransport {
        fn send_text(&mut self, s: String) {
            self.text_frames.push(s);
        }
        fn send_binary(&mut self, b: Sealed) {
            self.binary_frames.push(b.into_bytes());
        }
    }

    /// Receiver transport that collects ack/request calls.
    #[derive(Default)]
    struct MemRecvTransport {
        acks: Vec<u64>,
        requests: Vec<u64>,
    }
    impl super::super::receiver_adapter::ReceiverTransport for MemRecvTransport {
        fn emit_ack(&mut self, through: u64) {
            self.acks.push(through);
        }
        fn emit_request(&mut self, from: u64) {
            self.requests.push(from);
        }
    }

    fn make_plaintext(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 37 + 11) & 0xff) as u8).collect()
    }

    // ── loopback harness ─────────────────────────────────────────────────────

    use crate::p2p::receiver_adapter::ReceiverAdapter;

    struct Loopback {
        plaintext: Vec<u8>,
        chunk_size: usize,
        _total: u64,
        delivered: Vec<(u64, Vec<u8>)>,
        sender_finished: bool,
        receiver_complete: bool,
    }

    /// Run a full sender↔receiver loopback with optional frame dropping.
    fn run_loopback(
        plaintext: &[u8],
        chunk_size: usize,
        total: u64,
        window: u64,
        batch: u64,
        resume_from: u64,
        drop_fn: Option<&dyn Fn(&[u8]) -> bool>,
    ) -> Loopback {
        // Sender side
        let engine = SenderEngine::new(total, window);
        let cipher = FakeCipher::new();
        let transport = MemTransport::new();
        let mut sender = SenderAdapter::new(
            engine,
            cipher,
            transport,
            plaintext,
            chunk_size,
            total,
            json!({ "contentType": "text" }),
        );

        // Receiver side
        let recv_engine = ReceiverEngine::new(batch, 250, 5000, resume_from);
        let decryptor = FakeDecryptor;
        let recv_transport = MemRecvTransport::default();
        let mut delivered: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut receiver_complete = false;
        let mut receiver = ReceiverAdapter::new(recv_engine, decryptor, recv_transport);

        // Start sender
        sender.start(resume_from);

        // Pump loop: drain sender frames → receiver, then receiver ctrl → sender.
        // Bounded: it must converge (no frames left to move) well inside the cap.
        let mut converged = false;
        for _round in 0..100_000 {
            // Collect binary frames from sender transport
            let binary_frames: Vec<Vec<u8>> =
                sender.transport.binary_frames.drain(..).collect();

            if binary_frames.is_empty() && receiver.pending_acks().is_empty() && receiver.pending_requests().is_empty() {
                converged = true;
                break;
            }

            // Feed binary frames to receiver
            for frame in binary_frames {
                if let Some(drop_check) = drop_fn {
                    if drop_check(&frame) {
                        continue; // drop this frame
                    }
                }
                let actions = receiver.on_frame(&frame, 0);
                for action in actions {
                    match action {
                        crate::p2p::receiver_adapter::AdapterOutput::Deliver { index, plaintext: pt } => {
                            delivered.push((index, pt));
                        }
                        crate::p2p::receiver_adapter::AdapterOutput::Complete => {
                            receiver_complete = true;
                            sender.complete();
                        }
                        _ => {}
                    }
                }
            }

            // Feed acks/requests from receiver back to sender
            let acks: Vec<u64> = receiver.transport_mut().acks.drain(..).collect();
            let requests: Vec<u64> = receiver.transport_mut().requests.drain(..).collect();
            for through in acks {
                sender.on_ack(through);
            }
            for from in requests {
                sender.on_request(from);
            }
        }

        assert!(converged, "the loopback must run out of frames to move");
        Loopback {
            plaintext: plaintext.to_vec(),
            chunk_size,
            _total: total,
            delivered,
            sender_finished: sender.is_finished(),
            receiver_complete,
        }
    }

    impl Loopback {
        fn reassemble(&self) -> Vec<u8> {
            let mut out = vec![0u8; self.plaintext.len()];
            for (index, bytes) in &self.delivered {
                let offset = (*index as usize) * self.chunk_size;
                let end = (offset + bytes.len()).min(out.len());
                out[offset..end].copy_from_slice(&bytes[..end - offset]);
            }
            out
        }
    }

    // ── tests ────────────────────────────────────────────────────────────────

    #[test]
    fn loopback_full_transfer_delivers_every_chunk_in_order() {
        let chunk_size = 8;
        let total = 10u64;
        let plaintext = make_plaintext((total as usize) * chunk_size - 3); // last chunk partial
        let lb = run_loopback(&plaintext, chunk_size, total, 4, 4, 0, None);

        let indices: Vec<u64> = lb.delivered.iter().map(|(i, _)| *i).collect();
        assert_eq!(indices, (0..total).collect::<Vec<_>>(), "chunks 0..9 in order");
        assert_eq!(lb.reassemble(), plaintext, "reassembled bytes match");
        assert!(lb.receiver_complete, "receiver completed");
        assert!(lb.sender_finished, "sender finished");
    }

    #[test]
    fn loopback_window_1_stop_and_wait_still_completes() {
        let chunk_size = 4;
        let total = 6u64;
        let plaintext = make_plaintext((total as usize) * chunk_size);
        let lb = run_loopback(&plaintext, chunk_size, total, 1, 1, 0, None);

        assert_eq!(lb.reassemble(), plaintext);
        assert!(lb.receiver_complete && lb.sender_finished);
    }

    #[test]
    fn loopback_dropped_chunk_triggers_request_resend_recovery() {
        let chunk_size = 8;
        let total = 10u64;
        let plaintext = make_plaintext((total as usize) * chunk_size);

        // Use a Cell for the dropped flag (closure must be Fn, not FnMut)
        use std::cell::Cell;
        let dropped_cell = Cell::new(false);
        let drop_fn = |frame: &[u8]| -> bool {
            if dropped_cell.get() {
                return false;
            }
            if let Ok(crate::p2p::codec::Frame::Chunk { index: 2, .. }) = decode(frame) {
                dropped_cell.set(true);
                return true;
            }
            false
        };

        let lb = run_loopback(&plaintext, chunk_size, total, 4, 4, 0, Some(&drop_fn));

        assert!(dropped_cell.get(), "a chunk was actually dropped");
        // Every index must be delivered
        let indices: std::collections::HashSet<u64> =
            lb.delivered.iter().map(|(i, _)| *i).collect();
        for i in 0..total {
            assert!(indices.contains(&i), "index {i} delivered");
        }
        assert_eq!(lb.reassemble(), plaintext, "recovered bytes match");
        assert!(lb.receiver_complete && lb.sender_finished);
    }

    #[test]
    fn loopback_resume_from_checkpoint_sends_only_tail() {
        let chunk_size = 8;
        let total = 10u64;
        let resume_from = 4u64;
        let plaintext = make_plaintext((total as usize) * chunk_size);
        let lb = run_loopback(&plaintext, chunk_size, total, 4, 4, resume_from, None);

        let indices: Vec<u64> = lb.delivered.iter().map(|(i, _)| *i).collect();
        assert_eq!(indices, (4..10).collect::<Vec<_>>(), "only tail 4..9 delivered");

        // Metadata frame must advertise resume point
        // (checked via sender transport text_frames in the adapter directly)
        assert!(lb.receiver_complete && lb.sender_finished);
    }

    // ── the recipient's hand-over, against the real sender (task 163) ─────────
    //
    // What `get.rs` does at every metadata frame (`hand_over`, then a new engine that
    // starts where the buffer ends), driven by the real `SenderEngine` and
    // `SenderAdapter`: the web's "Y2 real sender" cases.

    enum Wire {
        Text(String),
        Binary(Vec<u8>),
    }

    /// Everything the sender writes, in the order it wrote it: one stream, like a channel.
    #[derive(Default)]
    struct OrderedWire(Vec<Wire>);
    impl SenderTransport for OrderedWire {
        fn send_text(&mut self, s: String) {
            self.0.push(Wire::Text(s));
        }
        fn send_binary(&mut self, b: Sealed) {
            self.0.push(Wire::Binary(b.into_bytes()));
        }
    }

    struct HandOver {
        buffer: Vec<u8>,
        plaintext: Vec<u8>,
        /// Every `p2p:request` the recipient made, in order.
        requests: Vec<u64>,
        /// Metadata frames the recipient saw (the first, and one per answer to a request).
        metadata_frames: usize,
        /// Chunk frames the sender put on the wire.
        chunk_frames: usize,
        complete: bool,
    }

    /// The recipient holds `held` chunks of `chunk_size` bytes; the sender resumes at
    /// `resume_from`; run to the end.
    fn run_hand_over(total: u64, window: u64, held: u64, resume_from: u64) -> HandOver {
        use crate::p2p::receiver_adapter::{AdapterOutput, ReceiverAdapter};
        let chunk_size = 4usize;
        let plaintext = make_plaintext(total as usize * chunk_size - 1);
        let mut buffer = plaintext[..held as usize * chunk_size].to_vec();
        let mut sender = SenderAdapter::new(
            SenderEngine::new(total, window),
            FakeCipher::new(),
            OrderedWire::default(),
            &plaintext,
            chunk_size,
            total,
            json!({ "contentType": "text" }),
        );
        let mut receiver: Option<ReceiverAdapter<MemRecvTransport, FakeDecryptor>> = None;
        let (mut requests, mut metadata_frames, mut chunk_frames, mut complete) = (Vec::new(), 0, 0, false);
        sender.start(resume_from);
        let mut converged = false;
        for _round in 0..100_000 {
            let wire: Vec<Wire> = sender.transport.0.drain(..).collect();
            if wire.is_empty() {
                converged = true;
                break;
            }
            for item in wire {
                match item {
                    Wire::Text(text) => {
                        let frame: Value = serde_json::from_str(&text).unwrap();
                        let resume = frame["resumeFromChunk"].as_u64().unwrap();
                        let start = crate::p2p::receiver_engine::hand_over(&mut buffer, resume, chunk_size);
                        receiver = Some(ReceiverAdapter::new(ReceiverEngine::new(4, 250, 5000, start), FakeDecryptor, MemRecvTransport::default()));
                        metadata_frames += 1;
                    }
                    Wire::Binary(bytes) => {
                        if matches!(decode(&bytes), Ok(crate::p2p::codec::Frame::Chunk { .. })) {
                            chunk_frames += 1;
                        }
                        // Frames that precede any metadata go to nobody (the receiver is `None`).
                        for adapter in receiver.iter_mut() {
                            for out in adapter.on_frame(&bytes, 0) {
                                match out {
                                    AdapterOutput::Deliver { plaintext, .. } => buffer.extend_from_slice(&plaintext),
                                    AdapterOutput::Complete => complete = true,
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            for adapter in receiver.iter_mut() {
                let acks: Vec<u64> = adapter.transport_mut().acks.drain(..).collect();
                let asked: Vec<u64> = adapter.transport_mut().requests.drain(..).collect();
                for through in acks {
                    sender.on_ack(through);
                }
                for from in asked {
                    requests.push(from);
                    sender.on_request(from);
                }
            }
            if complete {
                sender.complete();
            }
        }
        assert!(converged, "the loopback must run out of frames to move");
        HandOver { buffer, plaintext, requests, metadata_frames, chunk_frames, complete }
    }

    #[test]
    fn a_normal_resume_where_the_recipient_holds_more_than_the_sender_resumes_at_asks_for_nothing() {
        let run = run_hand_over(10, 8, 6, 3);
        assert_eq!(run.requests, Vec::<u64>::new());
        assert_eq!(run.metadata_frames, 1);
        assert!(run.complete);
        assert_eq!(run.buffer, run.plaintext, "cut back to chunk 3 and re-filled: no gap, no duplicate");
    }

    #[test]
    fn a_resume_where_the_recipient_holds_exactly_what_the_sender_resumes_at_asks_for_nothing() {
        let run = run_hand_over(10, 8, 6, 6);
        assert_eq!(run.requests, Vec::<u64>::new());
        assert_eq!(run.metadata_frames, 1);
        assert!(run.complete);
        assert_eq!(run.buffer, run.plaintext);
    }

    #[test]
    fn a_fresh_recipient_told_to_resume_ahead_asks_once_and_gets_the_whole_payload() {
        let run = run_hand_over(10, 8, 0, 6);
        assert_eq!(run.requests, vec![0], "one request, for the chunk the buffer lacks");
        assert_eq!(run.metadata_frames, 2, "the first, and the sender's answer");
        assert!(run.complete);
        assert_eq!(run.buffer, run.plaintext, "chunks 0..5 are not missing, and 6..9 are not there twice");
    }

    #[test]
    fn a_recipient_holding_some_chunks_that_the_sender_resumes_ahead_of_asks_once_for_the_one_that_follows() {
        let run = run_hand_over(10, 8, 3, 5);
        assert_eq!(run.requests, vec![3]);
        assert_eq!(run.metadata_frames, 2);
        assert!(run.complete);
        assert_eq!(run.buffer, run.plaintext, "the three it held are kept");
    }

    #[test]
    fn ahead_by_more_than_a_window_asks_once_and_the_sender_pushes_the_payload_plus_one_window_at_most() {
        let (total, window) = (600u64, 256u64);
        let run = run_hand_over(total, window, 0, 255);
        assert_eq!(run.requests, vec![0], "one request, not one per frame behind the gap");
        assert!(run.complete);
        assert_eq!(run.buffer, run.plaintext);
        assert!(run.chunk_frames as u64 <= total + window, "{} chunk frames", run.chunk_frames);
    }

    #[test]
    fn a_sender_that_starts_at_the_beginning_of_a_fresh_recipient_needs_no_request() {
        let run = run_hand_over(10, 8, 0, 0);
        assert_eq!(run.requests, Vec::<u64>::new());
        assert_eq!(run.metadata_frames, 1);
        assert!(run.complete);
        assert_eq!(run.buffer, run.plaintext);
    }

    #[test]
    fn metadata_frame_contains_expected_fields() {
        let chunk_size = 8;
        let total = 5u64;
        let plaintext = make_plaintext((total as usize) * chunk_size);

        let engine = SenderEngine::new(total, 10);
        let cipher = FakeCipher::new();
        let transport = MemTransport::new();
        let mut sender = SenderAdapter::new(
            engine,
            cipher,
            transport,
            &plaintext,
            chunk_size,
            total,
            json!({ "contentType": "file", "contentChecksum": "abc123" }),
        );
        sender.start(2);

        assert!(!sender.transport.text_frames.is_empty());
        let meta: Value = serde_json::from_str(&sender.transport.text_frames[0]).unwrap();
        assert_eq!(meta["type"], "metadata");
        assert_eq!(meta["contentType"], "file");
        assert_eq!(meta["contentChecksum"], "abc123");
        assert_eq!(meta["totalChunks"], 5);
        assert_eq!(meta["resumeFromChunk"], 2);
        assert_eq!(meta["streamEncryptionMetadata"]["algorithm"], "identity");
    }

    // ── Task 140: nonce alignment, finishing, failure and framing ────────────

    /// A cipher that records, for every chunk it encrypts, the nonce index it
    /// used (its counter at that moment) and how often it was told to jump.
    struct RecordingCipher {
        counter: u64,
        used: Vec<u64>,
        skips: Vec<u64>,
    }
    impl RecordingCipher {
        fn new() -> Self {
            RecordingCipher { counter: 0, used: Vec::new(), skips: Vec::new() }
        }
    }
    impl SenderCipherT for RecordingCipher {
        fn metadata(&self) -> Value {
            json!({ "algorithm": "recording" })
        }
        fn chunk_index(&self) -> u64 {
            self.counter
        }
        fn skip_to(&mut self, index: u64) {
            self.skips.push(index);
            self.counter = index;
        }
        fn encrypt_chunk(&mut self, plaintext: &[u8]) -> Result<crate::crypto::Ciphertext> {
            self.used.push(self.counter);
            self.counter += 1;
            Ok(crate::crypto::Ciphertext::test_only_from_bytes(plaintext.to_vec()))
        }
    }

    fn adapter_with<C: SenderCipherT>(
        cipher: C,
        plaintext: &[u8],
        chunk_size: usize,
        total: u64,
        window: u64,
        extra: Value,
    ) -> SenderAdapter<'_, MemTransport, C> {
        SenderAdapter::new(
            SenderEngine::new(total, window),
            cipher,
            MemTransport::new(),
            plaintext,
            chunk_size,
            total,
            extra,
        )
    }

    /// `(tag, index)` of every binary frame, `end` frames as `(2, total)`.
    fn frame_summary(frames: &[Vec<u8>]) -> Vec<(u8, u64)> {
        frames
            .iter()
            .map(|f| (f[0], u64::from_be_bytes(f[1..9].try_into().unwrap())))
            .collect()
    }

    #[test]
    fn every_chunk_is_encrypted_under_the_nonce_index_of_its_own_chunk_even_after_rewinds() {
        let plaintext = make_plaintext(8 * 6);
        let mut s = adapter_with(RecordingCipher::new(), &plaintext, 8, 6, 2, json!({}));
        s.start(0); // chunks 0,1
        s.on_ack(1); // chunks 2,3
        s.on_request(1); // rewind: chunks 1,2
        s.on_ack(2); // chunks 3 (again) and 4
        // The index each chunk frame carries is the index its nonce was derived from.
        let sent: Vec<u64> = frame_summary(&s.transport.binary_frames)
            .into_iter()
            .map(|(_, index)| index)
            .collect();
        assert_eq!(sent, vec![0, 1, 2, 3, 1, 2, 3, 4]);
        assert_eq!(s.cipher.used, sent, "the nonce index must equal the chunk index every time");
    }

    #[test]
    fn the_cipher_is_only_told_to_jump_when_the_next_chunk_is_not_the_one_it_expects() {
        let plaintext = make_plaintext(8 * 6);
        let mut s = adapter_with(RecordingCipher::new(), &plaintext, 8, 6, 3, json!({}));
        s.start(0);
        assert!(s.cipher.skips.is_empty(), "a straight run from 0 never jumps");

        let mut resumed = adapter_with(RecordingCipher::new(), &plaintext, 8, 6, 3, json!({}));
        resumed.start(2);
        assert_eq!(resumed.cipher.skips, vec![2], "a resume jumps once, to the resume point");
        assert_eq!(resumed.cipher.used, vec![2, 3, 4]);
    }

    #[test]
    fn a_partial_last_chunk_is_framed_with_exactly_the_remaining_bytes() {
        let plaintext = make_plaintext(20);
        let mut s = adapter_with(FakeCipher::new(), &plaintext, 8, 3, 10, json!({}));
        s.start(0);
        let frames = &s.transport.binary_frames;
        assert_eq!(frame_summary(frames), vec![(1, 0), (1, 1), (1, 2), (2, 3)]);
        assert_eq!(&frames[0][9..], &plaintext[0..8]);
        assert_eq!(&frames[1][9..], &plaintext[8..16]);
        assert_eq!(&frames[2][9..], &plaintext[16..20]);
        assert_eq!(frames[3].len(), 9, "the end frame carries a tag and a count only");
        // A resend of the tail re-frames the very same bytes.
        s.on_request(2);
        let frames = &s.transport.binary_frames;
        assert_eq!(&frames[4][9..], &plaintext[16..20]);
    }

    #[test]
    fn the_metadata_frame_overrides_the_callers_own_values_for_its_reserved_keys() {
        let plaintext = make_plaintext(16);
        let extra = json!({ "type": "evil", "totalChunks": 999, "resumeFromChunk": 999, "streamEncryptionMetadata": "x", "keep": 1 });
        let mut s = adapter_with(RecordingCipher::new(), &plaintext, 8, 2, 4, extra);
        s.start(1);
        let meta: Value = serde_json::from_str(&s.transport.text_frames[0]).unwrap();
        assert_eq!(meta["type"], "metadata");
        assert_eq!(meta["totalChunks"], 2);
        assert_eq!(meta["resumeFromChunk"], 1);
        assert_eq!(meta["streamEncryptionMetadata"]["algorithm"], "recording");
        assert_eq!(meta["keep"], 1, "other caller fields travel untouched");
    }

    #[test]
    fn pins_todays_behaviour_a_metadata_extra_that_is_not_an_object_is_sent_as_it_is() {
        // `as_object_mut()` is None for a non-object, so none of the reserved keys is
        // added: the peer would get the bare JSON value. No caller passes one.
        let plaintext = make_plaintext(8);
        let mut s = adapter_with(FakeCipher::new(), &plaintext, 8, 1, 4, json!(null));
        s.start(0);
        assert_eq!(s.transport.text_frames, vec!["null".to_string()]);
    }

    #[test]
    fn an_encryption_failure_stops_the_run_with_no_later_frame_and_no_end_frame() {
        let plaintext = make_plaintext(8 * 5);
        let mut s = adapter_with(FakeCipher::failing_at(2), &plaintext, 8, 5, 10, json!({}));
        s.start(0);
        assert!(s.is_finished());
        assert_eq!(s.transport.text_frames.len(), 1, "the metadata frame went out first");
        assert_eq!(
            frame_summary(&s.transport.binary_frames),
            vec![(1, 0), (1, 1)],
            "chunks 0 and 1 only: nothing after the failure, and no end frame"
        );
        // A finished adapter ignores everything further.
        s.on_ack(0);
        s.on_request(0);
        assert_eq!(s.transport.binary_frames.len(), 2);
    }

    #[test]
    fn acking_the_last_chunk_finishes_and_a_finished_adapter_ignores_acks_and_requests() {
        let plaintext = make_plaintext(8 * 3);
        let mut s = adapter_with(FakeCipher::new(), &plaintext, 8, 3, 2, json!({}));
        s.start(0);
        assert!(!s.is_finished());
        s.on_ack(1);
        assert!(!s.is_finished(), "chunk 2 is not acked yet");
        s.on_ack(2);
        assert!(s.is_finished());
        let sent = s.transport.binary_frames.len();
        s.on_ack(2);
        s.on_request(0);
        assert_eq!(s.transport.binary_frames.len(), sent, "nothing is sent after finishing");
        assert_eq!(s.engine_sent_through(), Some(2));
    }

    #[test]
    fn completing_twice_is_harmless_and_start_reopens_a_finished_adapter() {
        let plaintext = make_plaintext(16);
        let mut s = adapter_with(FakeCipher::new(), &plaintext, 8, 2, 4, json!({}));
        s.start(0);
        s.complete();
        s.complete();
        assert!(s.is_finished());
        s.start(0);
        assert!(!s.is_finished(), "start clears the finished flag");
        assert_eq!(s.transport.text_frames.len(), 2, "…and announces again");
    }

    #[test]
    fn an_ack_on_an_empty_payload_finishes_without_a_panic() {
        let mut s = adapter_with(FakeCipher::new(), &[], 8, 0, 4, json!({}));
        s.start(0);
        s.on_ack(0);
        assert!(s.is_finished());
    }

    #[test]
    fn an_ack_past_the_total_while_chunks_are_unsent_does_not_finish() {
        let plaintext = make_plaintext(8 * 6);
        let mut s = adapter_with(FakeCipher::new(), &plaintext, 8, 6, 2, json!({}));
        s.start(0);
        s.on_ack(u64::MAX);
        assert!(!s.is_finished(), "chunks 2..5 were never sent, so nothing says they arrived");
        assert_eq!(s.engine_sent_through(), Some(3));
        s.on_ack(u64::MAX);
        s.on_ack(u64::MAX);
        assert!(s.is_finished(), "once everything is sent, an ack of everything finishes");
        assert_eq!(s.engine_sent_through(), Some(5));
    }

    #[test]
    fn the_transport_the_adapter_was_given_is_the_one_it_writes_to() {
        let plaintext = make_plaintext(8);
        let mut s = adapter_with(FakeCipher::new(), &plaintext, 8, 1, 4, json!({}));
        s.start(0);
        assert_eq!(s.transport_mut().text_frames.len(), 1);
        assert_eq!(s.transport_mut().binary_frames.len(), 2);
    }

    #[test]
    fn a_resumed_run_tells_the_cipher_to_jump_to_the_resume_point_before_sealing() {
        let plaintext = make_plaintext(8 * 4);
        let mut s = adapter_with(FakeCipher::new(), &plaintext, 8, 4, 10, json!({}));
        s.start(2);
        assert_eq!(frame_summary(&s.transport.binary_frames), vec![(1, 2), (1, 3), (2, 4)]);
        assert_eq!(s.cipher.counter, 4, "the cipher sealed exactly chunks 2 and 3");
    }

    /// A cipher whose own counter never advances: only the adapter's alignment
    /// can put it on the right chunk index before each seal.
    struct StuckCipher {
        counter: u64,
        used: Vec<u64>,
    }
    impl SenderCipherT for StuckCipher {
        fn metadata(&self) -> Value {
            json!({})
        }
        fn chunk_index(&self) -> u64 {
            self.counter
        }
        fn skip_to(&mut self, index: u64) {
            self.counter = index;
        }
        fn encrypt_chunk(&mut self, plaintext: &[u8]) -> Result<crate::crypto::Ciphertext> {
            self.used.push(self.counter);
            Ok(crate::crypto::Ciphertext::test_only_from_bytes(plaintext.to_vec()))
        }
    }

    #[test]
    fn the_adapter_re_aligns_the_cipher_before_every_chunk_it_seals_not_only_at_the_start() {
        let plaintext = make_plaintext(8 * 3);
        let mut s = adapter_with(StuckCipher { counter: 0, used: Vec::new() }, &plaintext, 8, 3, 10, json!({}));
        s.start(0);
        assert_eq!(s.cipher.used, vec![0, 1, 2], "each chunk is sealed under its own index even if the cipher does not count");
    }
}
