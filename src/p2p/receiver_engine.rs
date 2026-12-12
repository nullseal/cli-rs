//! P2P v2 receiver protocol engine — pure, sans-I/O.
//!
//! Tracks contiguous progress, decides when to ACK (batch boundary + timer),
//! when to request a resend (gap / stall), and when complete. Deals only in
//! chunk indices and an injected `now` (ms). Mirrors the web
#![allow(dead_code)] // library surface — mirrors web, exercised by #[cfg(test)]
//! `lib/p2p/receiver-engine.ts`.
//!
//! A gap is asked for **once** (task 163, the web's task 105): every frame the
//! sender had already put on the wire behind the first one arrives behind it, and
//! asking again for each would make the sender re-send a window per frame.

#[derive(Debug, PartialEq, Eq)]
pub enum ReceiverAction {
    Deliver { index: u64 },
    Ack { through: u64 },
    Request { from: u64 },
    Complete,
    Ignore,
}

pub struct ReceiverEngine {
    expected: u64,
    acked_through: i64, // -1 if none
    last_data_at: u64,
    last_control_at: u64,
    last_ack_at: u64,
    /// The position last asked for, until a chunk is delivered past it: one request per gap.
    requested_at: Option<u64>,
    done: bool,
    batch: u64,
    ack_interval_ms: u64,
    stall_timeout_ms: u64,
}

impl ReceiverEngine {
    pub fn new(batch: u64, ack_interval_ms: u64, stall_timeout_ms: u64, resume_from: u64) -> Self {
        ReceiverEngine {
            expected: resume_from,
            acked_through: resume_from as i64 - 1,
            last_data_at: 0,
            last_control_at: 0,
            last_ack_at: 0,
            requested_at: None,
            done: false,
            batch,
            ack_interval_ms,
            stall_timeout_ms,
        }
    }

    /// A chunk arrived (in arrival order).
    pub fn chunk(&mut self, index: u64, now: u64) -> Vec<ReceiverAction> {
        if self.done {
            return vec![];
        }
        if index < self.expected {
            return vec![ReceiverAction::Ignore]; // duplicate (e.g. resend)
        }
        if index > self.expected {
            return self.ask_once(); // gap
        }
        let mut actions = vec![ReceiverAction::Deliver { index }];
        self.expected += 1;
        self.last_data_at = now;
        if self.expected % self.batch == 0 {
            actions.push(self.ack(now));
        }
        actions
    }

    /// The engine starts receiving at `now` (ms): nothing has arrived yet, so a stall is
    /// measured from here, not from the epoch (task 163: the CLI ticks the engine).
    pub fn started(&mut self, now: u64) {
        self.last_data_at = now;
        self.last_control_at = now;
    }

    /// A frame of any kind arrived at `now` (ms), whether or not it was delivered: the sender
    /// is still talking, so the stall is measured from here. A gap that was asked for is
    /// re-asked (by `tick`) only after the stall timeout with no frame at all, not while the
    /// frames behind the gap are still arriving (task 163, fix pass 2).
    pub fn heard(&mut self, now: u64) {
        self.last_data_at = now;
    }

    /// Control-plane traffic seen — feeds stall detection.
    pub fn control_activity(&mut self, now: u64) {
        self.last_control_at = now;
    }

    /// Timer pulse. Emits a periodic ACK and/or a stall resend-request.
    pub fn tick(&mut self, now: u64) -> Vec<ReceiverAction> {
        if self.done {
            return vec![];
        }
        let mut actions = Vec::new();
        if (self.expected as i64 - 1) > self.acked_through
            && now.saturating_sub(self.last_ack_at) >= self.ack_interval_ms
        {
            actions.push(self.ack(now));
        }
        // Only a request can be lost: it travels through core. The channel is reliable and
        // ordered, so a silence with no gap asked for is the transport still delivering (an
        // SCTP retransmission after a lost datagram, task 260): a rewind there would only
        // re-send what is already on its way. The stall repeats the request it is waiting on.
        if self.requested_at == Some(self.expected)
            && self.last_control_at > 0
            && self.last_control_at >= self.last_data_at
            && now.saturating_sub(self.last_data_at) >= self.stall_timeout_ms
        {
            actions.push(self.ask_again());
            self.last_data_at = now; // debounce
        }
        actions
    }

    /// `end` frame. Complete iff contiguous through `total`, else request the gap.
    pub fn end(&mut self, total: u64) -> Vec<ReceiverAction> {
        if self.done {
            return vec![];
        }
        if self.expected == total {
            self.done = true;
            vec![ReceiverAction::Complete]
        } else {
            self.ask_once()
        }
    }

    /// Ask the sender to rewind to `expected`, once per gap; the next chunk that lands
    /// at `expected` moves it on, and a later gap is a new one. A request that was lost
    /// is asked again by `tick` (a stall) or by the next hand-over's new engine.
    fn ask_once(&mut self) -> Vec<ReceiverAction> {
        if self.requested_at == Some(self.expected) {
            return vec![ReceiverAction::Ignore];
        }
        vec![self.ask_again()]
    }

    fn ask_again(&mut self) -> ReceiverAction {
        self.requested_at = Some(self.expected);
        ReceiverAction::Request { from: self.expected }
    }

    fn ack(&mut self, now: u64) -> ReceiverAction {
        self.acked_through = self.expected as i64 - 1;
        self.last_ack_at = now;
        ReceiverAction::Ack { through: self.expected - 1 }
    }

    pub fn expected_index(&self) -> u64 {
        self.expected
    }
    pub fn is_complete(&self) -> bool {
        self.done
    }
}

/// What a metadata frame leaves of the receive buffer, and where the engine for the
/// new connection starts (the web's `resumeKeep`; task 163). The recipient's own
/// buffer is the truth: if the sender's resume point is behind what it holds, the
/// buffer is cut back to it (the sender re-sends from there); if it is equal, nothing
/// is cut; if it is ahead, the buffer is kept and the engine, which starts where the
/// buffer ends, asks the sender once for the chunks in between. The buffer never has
/// a gap and never a duplicate. Returns the chunk index the engine (and the decryptor)
/// start at.
pub fn hand_over(buffer: &mut Vec<u8>, resume_from: u64, chunk_size: usize) -> u64 {
    let held = (buffer.len() / chunk_size) as u64;
    let keep = resume_from.min(held);
    buffer.truncate((keep as usize).saturating_mul(chunk_size));
    keep
}

#[cfg(test)]
mod tests {
    use super::ReceiverAction::*;
    use super::*;

    // (batch, ack_interval, stall_timeout, resume_from)
    fn eng(batch: u64) -> ReceiverEngine {
        ReceiverEngine::new(batch, 250, 5000, 0)
    }

    #[test]
    fn in_order_delivers_and_advances() {
        let mut e = eng(64);
        assert_eq!(e.chunk(0, 0), vec![Deliver { index: 0 }]);
        assert_eq!(e.chunk(1, 0), vec![Deliver { index: 1 }]);
        assert_eq!(e.expected_index(), 2);
    }

    #[test]
    fn acks_on_batch_boundary() {
        let mut e = eng(4);
        e.chunk(0, 0);
        e.chunk(1, 0);
        e.chunk(2, 0);
        assert_eq!(e.chunk(3, 0), vec![Deliver { index: 3 }, Ack { through: 3 }]);
    }

    #[test]
    fn duplicate_is_ignored() {
        let mut e = eng(64);
        e.chunk(0, 0);
        e.chunk(1, 0);
        assert_eq!(e.chunk(0, 0), vec![Ignore]);
        assert_eq!(e.expected_index(), 2);
    }

    #[test]
    fn gap_requests_missing() {
        let mut e = eng(64);
        e.chunk(0, 0);
        assert_eq!(e.chunk(5, 0), vec![Request { from: 1 }]);
    }

    #[test]
    fn periodic_ack_via_tick_once_per_new_data() {
        let mut e = eng(64);
        e.chunk(0, 0);
        e.chunk(1, 10);
        assert_eq!(e.tick(100), vec![]);
        assert_eq!(e.tick(300), vec![Ack { through: 1 }]);
        assert_eq!(e.tick(600), vec![]);
    }

    #[test]
    fn stall_requests_then_debounces() {
        let mut e = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        e.chunk(0, 1000);
        assert_eq!(e.chunk(5, 1000), vec![Request { from: 1 }], "a gap is asked for: the stall repeats this request");
        e.control_activity(2000);
        assert_eq!(e.tick(3000), vec![]);
        assert_eq!(e.tick(6001), vec![Request { from: 1 }]);
        assert_eq!(e.tick(6500), vec![]);
    }

    /// With no gap asked for, nothing can have been lost: the channel is reliable and ordered, so
    /// a silence is the transport still delivering (an SCTP retransmission, task 260). The stall
    /// pulse asks for no rewind then, and repeats a request only while one is outstanding.
    #[test]
    fn a_stall_with_no_gap_asked_for_asks_for_no_rewind() {
        let mut e = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        for i in 0..9 {
            assert_eq!(e.chunk(i, 1000), vec![Deliver { index: i }]);
        }
        e.control_activity(2000);
        for now in (2000..=19_000).step_by(1000) {
            assert_eq!(e.tick(now), vec![], "no rewind at {now} ms: no gap was asked for");
        }
        assert_eq!(e.chunk(9, 19_500), vec![Deliver { index: 9 }]);
        assert_eq!(e.end(10), vec![Complete]);
        // A request outstanding and unanswered is repeated, as before.
        let mut e = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        e.chunk(0, 1000);
        assert_eq!(e.chunk(5, 1000), vec![Request { from: 1 }]);
        e.control_activity(2000);
        assert_eq!(e.tick(6001), vec![Request { from: 1 }]);
    }

    #[test]
    fn no_spurious_stall_before_control() {
        let mut e = eng(64);
        assert_eq!(e.tick(10_000), vec![]);
    }

    #[test]
    fn end_completes_when_contiguous() {
        let mut e = eng(64);
        e.chunk(0, 0);
        e.chunk(1, 0);
        e.chunk(2, 0);
        assert_eq!(e.end(3), vec![Complete]);
        assert!(e.is_complete());
        assert_eq!(e.chunk(3, 0), vec![]);
    }

    #[test]
    fn end_with_missing_tail_requests() {
        let mut e = eng(64);
        e.chunk(0, 0);
        e.chunk(1, 0);
        assert_eq!(e.end(5), vec![Request { from: 2 }]);
        assert!(!e.is_complete());
    }

    #[test]
    fn resume_from_starts_at_checkpoint() {
        let mut e = ReceiverEngine::new(64, 250, 5000, 50);
        assert_eq!(e.expected_index(), 50);
        assert_eq!(e.chunk(50, 0), vec![Deliver { index: 50 }]);
        assert_eq!(e.chunk(49, 0), vec![Ignore]);
    }

    // ── Task 140: every branch, the boundaries, and the refusals ─────────────

    #[test]
    fn a_finished_engine_answers_every_event_with_nothing() {
        let mut e = eng(64);
        e.chunk(0, 0);
        assert_eq!(e.end(1), vec![Complete]);
        assert!(e.is_complete());
        assert_eq!(e.chunk(1, 10), vec![]);
        assert_eq!(e.chunk(0, 10), vec![], "a duplicate after completion is not even an Ignore");
        assert_eq!(e.tick(1_000_000), vec![]);
        assert_eq!(e.end(1), vec![], "a second end frame must not complete twice");
        assert_eq!(e.end(99), vec![], "…nor ask for a gap once complete");
        e.control_activity(5);
        assert_eq!(e.expected_index(), 1);
    }

    #[test]
    fn a_gap_chunk_is_never_delivered_and_does_not_move_the_expected_index() {
        let mut e = eng(64);
        e.chunk(0, 0);
        for (n, index) in [2u64, 3, 100, u64::MAX].into_iter().enumerate() {
            // The first frame past the gap asks; the rest are the same gap (task 163).
            let expect = if n == 0 { vec![Request { from: 1 }] } else { vec![Ignore] };
            assert_eq!(e.chunk(index, 0), expect, "{index}");
            assert_eq!(e.expected_index(), 1, "{index}");
        }
        // The missing chunk then arrives and is the next one delivered.
        assert_eq!(e.chunk(1, 0), vec![Deliver { index: 1 }]);
        assert_eq!(e.expected_index(), 2);
    }

    #[test]
    fn a_resume_point_gap_requests_the_resume_point_itself() {
        let mut e = ReceiverEngine::new(64, 250, 5000, 50);
        assert_eq!(e.chunk(51, 0), vec![Request { from: 50 }]);
        assert_eq!(e.chunk(0, 0), vec![Ignore], "anything before the resume point is already held");
        assert_eq!(e.end(50), vec![Complete], "nothing left to receive: the end frame completes at once");
    }

    #[test]
    fn the_batch_boundary_acks_through_the_chunk_just_delivered_and_repeats_every_batch() {
        let mut e = eng(3);
        let mut acks = Vec::new();
        for i in 0..9u64 {
            for a in e.chunk(i, 0) {
                if let Ack { through } = a {
                    acks.push(through);
                }
            }
        }
        assert_eq!(acks, vec![2, 5, 8]);
    }

    #[test]
    fn the_batch_boundary_counts_from_zero_not_from_the_resume_point() {
        // expected % batch == 0 — a resume at 50 with batch 64 acks at 64 (after 14
        // chunks), not 64 chunks after the resume.
        let mut e = ReceiverEngine::new(64, 250, 5000, 50);
        let mut first_ack = None;
        for i in 50..70u64 {
            for a in e.chunk(i, 0) {
                if let Ack { through } = a {
                    first_ack.get_or_insert(through);
                }
            }
        }
        assert_eq!(first_ack, Some(63));
    }

    #[test]
    fn acks_never_move_backwards_across_duplicates_gaps_and_ticks() {
        let mut e = eng(2);
        let mut seen: Vec<u64> = Vec::new();
        let mut take = |actions: Vec<ReceiverAction>| {
            for a in actions {
                if let Ack { through } = a {
                    seen.push(through);
                }
            }
        };
        take(e.chunk(0, 0));
        take(e.chunk(1, 1)); // batch boundary: ack through 1
        take(e.chunk(0, 2)); // a resend of old data
        take(e.chunk(9, 3)); // a gap
        take(e.chunk(2, 4));
        take(e.tick(1_000)); // a periodic ack for chunk 2
        take(e.chunk(3, 1_001)); // batch boundary: ack through 3
        assert_eq!(seen, vec![1, 2, 3]);
    }

    #[test]
    fn the_periodic_ack_waits_for_the_interval_exactly_and_for_new_data() {
        let mut e = eng(64);
        // Nothing received yet: nothing to ack, however long it has been.
        assert_eq!(e.tick(10_000), vec![]);
        e.chunk(0, 0);
        assert_eq!(e.tick(249), vec![], "one millisecond short of the interval");
        assert_eq!(e.tick(250), vec![Ack { through: 0 }], "the interval is inclusive");
        assert_eq!(e.tick(400), vec![], "no new data since the last ack");
        e.chunk(1, 401);
        assert_eq!(e.tick(499), vec![], "the interval runs from the last ack, at 250");
        assert_eq!(e.tick(500), vec![Ack { through: 1 }]);
    }

    #[test]
    fn a_resumed_engine_has_nothing_to_ack_until_it_receives_something() {
        let mut e = ReceiverEngine::new(64, 250, 5000, 50);
        assert_eq!(e.tick(10_000), vec![], "acked_through starts at resume_from - 1");
        e.chunk(50, 10_000);
        assert_eq!(e.tick(10_250), vec![Ack { through: 50 }]);
    }

    #[test]
    fn pins_todays_behaviour_a_stall_needs_control_traffic_newer_than_the_last_data_and_the_full_timeout() {
        let mut e = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        e.chunk(0, 1000);
        assert_eq!(e.chunk(5, 1000), vec![Request { from: 1 }], "a gap is asked for: only a request outstanding can stall");
        // No control traffic at all: no stall however long the silence.
        assert_eq!(e.tick(100_000), vec![]);
        // Control traffic OLDER than the last data does not count (data is newer).
        e.control_activity(900);
        assert_eq!(e.tick(100_000), vec![]);
        // Control traffic at the same instant as the data does count.
        e.control_activity(1000);
        assert_eq!(e.tick(5999), vec![], "one millisecond before the timeout");
        assert_eq!(e.tick(6000), vec![Request { from: 1 }], "the timeout is inclusive");
        assert_eq!(e.tick(10_999), vec![], "debounced for another full timeout");
        assert_eq!(e.tick(11_000), vec![], "…and the debounce needs fresh control traffic to lift");
        e.control_activity(11_000);
        assert_eq!(e.tick(11_000), vec![Request { from: 1 }]);
    }

    #[test]
    fn a_tick_can_ack_and_request_in_one_pulse_ack_first() {
        let mut e = ReceiverEngine::new(64, 250, 5000, 0);
        e.chunk(0, 1000);
        assert_eq!(e.chunk(5, 1000), vec![Request { from: 1 }], "a gap is asked for: the stall repeats this request");
        e.control_activity(2000);
        assert_eq!(e.tick(6000), vec![Ack { through: 0 }, Request { from: 1 }]);
    }

    #[test]
    fn pins_todays_behaviour_the_end_frame_completes_only_at_exactly_the_expected_total() {
        let mut e = eng(64);
        e.chunk(0, 0);
        e.chunk(1, 0);
        assert_eq!(e.end(1), vec![Request { from: 2 }], "a total below what we hold is not complete");
        assert!(!e.is_complete());
        assert_eq!(e.end(3), vec![Ignore], "a total above what we hold is not complete, and the gap was asked for");
        assert!(!e.is_complete());
        assert_eq!(e.end(2), vec![Complete]);
        assert!(e.is_complete());
    }

    #[test]
    fn an_empty_transfer_completes_on_the_end_frame_alone() {
        let mut e = eng(64);
        assert_eq!(e.end(0), vec![Complete]);
    }

    #[test]
    fn pins_todays_behaviour_a_zero_batch_divides_by_zero_on_the_first_in_order_chunk() {
        // `self.expected % self.batch` has no guard: batch 0 panics. No caller passes 0
        // (the CLI uses a fixed batch), so this is recorded, not fixed.
        let mut e = ReceiverEngine::new(0, 250, 5000, 0);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.chunk(0, 0)));
        assert!(outcome.is_err());
    }

    // Recorded for the leader: `resumeFromChunk` comes from the sender's metadata frame, a
    // peer-controlled u64, and goes straight into `ReceiverEngine::new`. In a debug build a
    // resume point of 2^63 overflows `resume_from as i64 - 1`, and a resume point of u64::MAX
    // overflows `self.expected += 1` when its chunk arrives; a release build wraps instead.
    // Not fixed here.
    #[cfg(debug_assertions)]
    #[test]
    fn pins_todays_behaviour_a_resume_point_of_two_to_the_63_overflows_the_acked_through_counter() {
        let outcome = std::panic::catch_unwind(|| ReceiverEngine::new(64, 250, 5000, 1u64 << 63).expected_index());
        assert!(outcome.is_err());
        // One below it is fine.
        assert_eq!(ReceiverEngine::new(64, 250, 5000, (1u64 << 63) - 1).expected_index(), (1u64 << 63) - 1);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn pins_todays_behaviour_a_resume_point_of_u64_max_overflows_the_expected_counter_on_its_chunk() {
        let mut e = ReceiverEngine::new(64, 250, 5000, u64::MAX);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.chunk(u64::MAX, 0)));
        assert!(outcome.is_err());
    }
    // ── one request per gap, and the hand-over rule (task 163) ───────────────

    #[test]
    fn a_gap_is_asked_for_once_whatever_arrives_behind_it() {
        let mut e = eng(64);
        e.chunk(0, 0);
        assert_eq!(e.chunk(5, 0), vec![Request { from: 1 }]);
        assert_eq!(e.chunk(6, 0), vec![Ignore]);
        assert_eq!(e.end(10), vec![Ignore], "the end frame behind the same gap asks nothing either");
        assert_eq!(e.chunk(7, 0), vec![Ignore]);
        assert_eq!(e.expected_index(), 1);
    }

    #[test]
    fn a_chunk_that_lands_at_the_requested_position_ends_the_gap_and_a_later_gap_asks_again() {
        let mut e = eng(64);
        e.chunk(0, 0);
        assert_eq!(e.chunk(5, 0), vec![Request { from: 1 }]);
        assert_eq!(e.chunk(1, 0), vec![Deliver { index: 1 }]);
        assert_eq!(e.chunk(9, 0), vec![Request { from: 2 }], "a new gap, a new request");
        assert_eq!(e.chunk(10, 0), vec![Ignore]);
    }

    #[test]
    fn a_stall_asks_again_even_for_a_gap_already_asked_for() {
        // A lost request is repeated by the stall pulse; the end frame and chunks are not.
        let mut e = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        e.chunk(0, 1000);
        assert_eq!(e.chunk(5, 1000), vec![Request { from: 1 }]);
        e.control_activity(2000);
        assert_eq!(e.tick(6001), vec![Request { from: 1 }]);
        assert_eq!(e.chunk(6, 6002), vec![Ignore]);
    }

    #[test]
    fn the_hand_over_cuts_a_buffer_that_is_behind_the_resume_point_and_starts_there() {
        // The recipient holds 5 chunks of 4 bytes; the sender resumes at 3: the usual case.
        let mut buf: Vec<u8> = (0..20).collect();
        assert_eq!(hand_over(&mut buf, 3, 4), 3);
        assert_eq!(buf, (0..12).collect::<Vec<u8>>(), "cut back to the resume point");
        assert_eq!(hand_over(&mut buf, 0, 4), 0);
        assert!(buf.is_empty(), "a sender that starts over empties the buffer");
    }

    #[test]
    fn the_hand_over_keeps_an_equal_buffer_whole() {
        let mut buf: Vec<u8> = (0..20).collect();
        assert_eq!(hand_over(&mut buf, 5, 4), 5);
        assert_eq!(buf, (0..20).collect::<Vec<u8>>());
    }

    #[test]
    fn the_hand_over_keeps_a_buffer_the_resume_point_is_ahead_of_and_starts_where_it_ends() {
        let mut buf: Vec<u8> = (0..8).collect();
        assert_eq!(hand_over(&mut buf, 6, 4), 2, "the engine starts at the chunk the buffer lacks, not at the sender's point");
        assert_eq!(buf, (0..8).collect::<Vec<u8>>(), "nothing is thrown away");
        let mut fresh: Vec<u8> = Vec::new();
        assert_eq!(hand_over(&mut fresh, 6, 4), 0);
        assert!(fresh.is_empty());
        // The engine started there asks once for the gap, and for no more.
        let mut e = ReceiverEngine::new(64, 250, 5000, 0);
        assert_eq!(e.chunk(6, 0), vec![Request { from: 0 }]);
        assert_eq!(e.chunk(7, 0), vec![Ignore]);
    }

    #[test]
    fn the_hand_over_drops_a_partial_tail_it_cannot_resume_from() {
        // Only whole chunks count as held: a buffer is never resumed mid-chunk.
        let mut buf: Vec<u8> = (0..10).collect();
        assert_eq!(hand_over(&mut buf, 9, 4), 2);
        assert_eq!(buf, (0..8).collect::<Vec<u8>>());
    }

    #[test]
    fn a_started_engine_measures_a_stall_from_its_start_and_asks_again_for_a_lost_request() {
        let mut e = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        e.started(100_000);
        e.control_activity(100_500);
        assert_eq!(e.tick(104_999), vec![], "nothing asked for yet");
        assert_eq!(e.tick(105_000), vec![], "a transfer that never began has asked for nothing: nothing to repeat");
        // A frame behind a gap asks once; a request that was lost is repeated by the stall.
        assert_eq!(e.chunk(3, 105_100), vec![Request { from: 0 }]);
        e.control_activity(110_100);
        assert_eq!(e.tick(110_100), vec![Request { from: 0 }], "the first request was lost: the stall asks again");
    }

    #[test]
    fn frames_behind_a_gap_keep_the_stall_from_firing_and_silence_lets_it() {
        let mut e = ReceiverEngine::new(64, 1_000_000, 5000, 0);
        e.started(0);
        assert_eq!(e.chunk(6, 1000), vec![Request { from: 0 }]);
        // Ten seconds of frames behind the gap, one a second: nothing is asked again.
        for second in 2..12u64 {
            e.heard(second * 1000);
            assert_eq!(e.chunk(6 + second, second * 1000), vec![Ignore]);
            e.control_activity(second * 1000);
            assert_eq!(e.tick(second * 1000), vec![], "frames are still arriving at {second} s");
        }
        // Silence: 5 s after the last frame the request is repeated, once.
        e.control_activity(16_000);
        assert_eq!(e.tick(16_000), vec![Request { from: 0 }]);
        assert_eq!(e.tick(16_001), vec![]);
    }
}
