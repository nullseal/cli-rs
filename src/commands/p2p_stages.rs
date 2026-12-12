//! Extracted P2P stage helpers shared by sender and receiver flows.
//!
//! Each function represents one stage of the P2P connection lifecycle,
//! making the retry loops in `share.rs` and `get.rs` more readable.

use anyhow::{bail, Result};
use serde_json::Value;

use crate::retry;
use nullseal_p2p_control::control::{P2PControl, Role};
use nullseal_p2p_control::events::P2PEvents;
use nullseal_p2p_control::transport::ControlTransport;
use crate::p2p::connection::ConnAction;
use crate::webrtc::{LoopEvent, ReceiverPeer, SenderPeer};

/// Extract the backoff delay (ms) from a `ConnectionMachine` action list, i.e. the
/// `ArmRetryTimer { delay_ms }` the machine emitted when it scheduled a retry.
/// Returns 0 if none (e.g. the action was `Stopped`/`Expired`).
pub fn retry_delay_ms(acts: &[ConnAction]) -> u64 {
    acts.iter()
        .find_map(|a| match a {
            ConnAction::ArmRetryTimer { delay_ms } => Some(*delay_ms),
            _ => None,
        })
        .unwrap_or(0)
}

/// How often a recipient tells core data is still arriving (the web recipient
/// throttles the same event to about once a second).
pub const PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// Throttle for a recipient's `p2p:progress` (task 153): the first call is due
/// at once (the channel just opened), then one per [`PROGRESS_EVERY`]. The clock
/// is passed in, so the pacing is tested without sleeping.
#[derive(Default)]
pub struct ProgressPacer {
    last: Option<std::time::Instant>,
}

impl ProgressPacer {
    /// True when an emit is due at `now`, and records it.
    pub fn due(&mut self, now: std::time::Instant) -> bool {
        let due = self.last.is_none_or(|last| now.duration_since(last) >= PROGRESS_EVERY);
        if due {
            self.last = Some(now);
        }
        due
    }
}

/// What a recipient's `p2p:progress` is for, in one place (task 153 fix pass 2):
/// [`opened`](RecipientProgress::opened) once when a channel opens (a re-join's
/// channel too: core's state machine is back in `NEGOTIATING` after a drop), then
/// [`data`](RecipientProgress::data) for every chunk (or sync frame) delivered,
/// which emits at most once a [`PROGRESS_EVERY`]. `emit` is the one place the
/// event is built (`{role: "recipient"}`, the web recipient's payload). The clock
/// is passed in, so the pacing is tested without sleeping, and `get.rs` has no
/// ad-hoc `control.progress(..)` call.
pub struct RecipientProgress<T: ControlTransport> {
    pacer: ProgressPacer,
    emit: fn(&P2PControl<T>),
}

impl<T: ControlTransport> RecipientProgress<T> {
    pub fn new() -> Self {
        RecipientProgress { pacer: ProgressPacer::default(), emit: emit_recipient_progress::<T> }
    }

    /// The channel just opened: say so now, whatever was emitted before.
    pub fn opened(&mut self, now: std::time::Instant, control: &P2PControl<T>) {
        #[cfg(test)]
        calls::count_opened();
        self.pacer = ProgressPacer::default();
        self.tick(now, control);
    }

    /// A chunk (or a sync frame) arrived.
    pub fn data(&mut self, now: std::time::Instant, control: &P2PControl<T>) {
        #[cfg(test)]
        calls::count_data();
        self.tick(now, control);
    }

    fn tick(&mut self, now: std::time::Instant, control: &P2PControl<T>) {
        if self.pacer.due(now) {
            (self.emit)(control);
        }
    }
}

/// Run `work` (a recipient's save, and extraction of a folder, which can take long) off the async
/// thread, calling `pulse` once every `period` until it is done, and return its result (task 166).
/// A CLI recipient confirms only after the content is saved, and core ends a `TRANSFERRING`
/// session as `transfer_stalled` after 60 s without an ACK or a `p2p:progress`: `pulse` is the
/// recipient's [`RecipientProgress::data`], so core hears that the recipient is still working, at
/// the event's existing cadence. `pulse` is given the instant its tick was due. A panic in `work` is
/// raised again here.
pub async fn while_working<T: Send + 'static>(
    period: std::time::Duration,
    work: impl FnOnce() -> T + Send + 'static,
    mut pulse: impl FnMut(std::time::Instant),
) -> T {
    let task = tokio::task::spawn_blocking(work);
    tokio::pin!(task);
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            // (A task that was cancelled has no result to give: `into_panic` says so by panicking.)
            done = &mut task => return done.unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic())),
            // The instant the tick was due, not the one it was handled at: two pulses are then at
            // least `period` apart, which the pacer of `RecipientProgress` needs to let each one
            // through.
            due = ticks.tick() => pulse(due.into_std()),
        }
    }
}

/// A recipient that confirmed keeps its DataChannel open until the sender closes it (its sign that
/// the confirmation arrived: the channel's `Done`, or the end of its events), until core says the
/// session is deleted (the sender is done; a CLI sender's close is not seen from the other side
/// before its ICE timeout, so its deletion is what ends a CLI to CLI hold), or until `until`
/// (task 166). Returns whether it was core's deletion that ended it.
pub async fn hold_until_the_sender_is_done<C: ChannelEvents>(
    channel: &mut C,
    deleted: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
    until: tokio::time::Instant,
) -> bool {
    let mut was_deleted = false;
    let _ = tokio::time::timeout_at(until, async {
        loop {
            tokio::select! {
                event = channel.next_event() => {
                    if !matches!(event, Some(LoopEvent::ChannelOpen | LoopEvent::Message(_) | LoopEvent::BinaryData(_) | LoopEvent::Error(_))) {
                        break;
                    }
                }
                Some(_) = deleted.recv() => {
                    was_deleted = true;
                    break;
                }
            }
        }
    })
    .await;
    was_deleted
}

fn emit_recipient_progress<T: ControlTransport>(control: &P2PControl<T>) {
    #[cfg(test)]
    calls::count_emitted();
    let _ = control.progress(Role::Recipient);
}

/// Test-only call counters of [`RecipientProgress`] on this thread, so a flow
/// test can pin that each wiring site in `get.rs` really calls it (the control
/// plane tap alone cannot tell a missing call from a throttled one).
#[cfg(test)]
pub(crate) mod calls {
    use std::cell::Cell;

    /// How often each method ran on this thread since [`take`].
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    pub(crate) struct Counts {
        pub opened: usize,
        pub data: usize,
        pub emitted: usize,
    }

    thread_local! {
        static COUNTS: Cell<Counts> = const { Cell::new(Counts { opened: 0, data: 0, emitted: 0 }) };
    }

    pub(crate) fn count_opened() {
        COUNTS.with(|c| c.set(Counts { opened: c.get().opened + 1, ..c.get() }));
    }
    pub(crate) fn count_data() {
        COUNTS.with(|c| c.set(Counts { data: c.get().data + 1, ..c.get() }));
    }
    pub(crate) fn count_emitted() {
        COUNTS.with(|c| c.set(Counts { emitted: c.get().emitted + 1, ..c.get() }));
    }

    /// The counts so far; they restart from zero.
    pub(crate) fn take() -> Counts {
        COUNTS.with(|c| c.replace(Counts::default()))
    }
}

/// Drain all currently-buffered messages from an unbounded receiver, returning
/// how many were discarded. Used on retry to clear **stale** signaling left over
/// from a previous negotiation round so the next stage acts only on fresh
/// events. In particular, a leftover `both_ready` must not make the sender fire
/// an offer against a stale state → the server rejects it with `invalid_state`.
pub fn drain<T>(rx: &mut tokio::sync::mpsc::UnboundedReceiver<T>) -> usize {
    let mut count = 0;
    while rx.try_recv().is_ok() {
        count += 1;
    }
    count
}

/// Discard the sender's stale signaling of the previous round before a re-join (a failure of
/// the WebRTC channel alone keeps the same `P2PControl`, so its queues still hold the last
/// round's events): `both_ready` and `answer` and `ice` of that negotiation, and the
/// recipient's `ack` and `request` of that transfer. A leftover `request` would rewind the
/// next attempt to a position the old recipient wanted (task 163, fix pass 2).
pub fn drain_previous_round(events: &mut P2PEvents) {
    drain(&mut events.both_ready);
    drain(&mut events.answer);
    drain(&mut events.ice);
    drain(&mut events.ack);
    drain(&mut events.request);
}

/// A signaling `p2p:error` code is FATAL only when the session is gone or has
/// been taken over by another socket — there is nothing to wait for. Everything
/// else (notably `peer_timeout`, `negotiation_timeout`, `transfer_stalled`) is a
/// transient state-machine timeout: the peer simply hasn't (re)joined yet, so we
/// keep waiting / retry instead of aborting the whole transfer.
///
/// Task 095 adds the two codes a session can end with — `session_locked`
/// and `rate_limited` — to the terminal set: waiting would never end. The
/// decision itself lives in `crate::answers::classify_signal`.
pub fn is_fatal_signaling_error(code: &str) -> bool {
    crate::answers::classify_signal(code) != crate::answers::Signal::Recoverable
}

/// The sentence a sender ends with when its session's time ran out before a recipient
/// joined (task 163).
pub const EXPIRED_BEFORE_RECIPIENT: &str =
    "The session expired before the recipient joined. Start a new share.";

/// The sentence a recipient ends with when the session's time ran out before the sender
/// started (task 163).
pub const EXPIRED_BEFORE_SENDER: &str =
    "The session expired before the sender started. Ask the sender to share again.";

/// The sentence a sender ends with when the session's time ran out after a recipient joined
/// but no connection to it could be made (task 215).
pub const EXPIRED_BEFORE_CONNECTING_TO_RECIPIENT: &str =
    "The session expired before a connection to the recipient could be made.";

/// The recipient's side of [`EXPIRED_BEFORE_CONNECTING_TO_RECIPIENT`].
pub const EXPIRED_BEFORE_CONNECTING_TO_SENDER: &str =
    "The session expired before a connection to the sender could be made.";

/// A first wait that ended at the expiry says nobody joined; once rounds have failed (`tried`),
/// the peer was seen, so the sentence says the connection could not be made instead.
pub fn after_failed_rounds(err: anyhow::Error, tried: bool) -> anyhow::Error {
    if !tried {
        return err;
    }
    match err.to_string().as_str() {
        EXPIRED_BEFORE_RECIPIENT => anyhow::anyhow!(EXPIRED_BEFORE_CONNECTING_TO_RECIPIENT),
        EXPIRED_BEFORE_SENDER => anyhow::anyhow!(EXPIRED_BEFORE_CONNECTING_TO_SENDER),
        _ => err,
    }
}

/// The sentence for a wait that follows a transfer which had started (a manual retry after
/// the session's time ran out): somebody did join, so it does not say nobody did.
pub const EXPIRED: &str = "The session expired. Start a new share.";

/// When a session's time runs out, for a first wait (task 163): the monotonic instant, and
/// whether a peer has already connected in this command (a manual retry), which changes
/// what the ending sentence may claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expiry {
    pub at: tokio::time::Instant,
    pub met: bool,
}

/// Unix milliseconds of an RFC 3339 timestamp as core writes it
/// (`2026-11-26T10:00:00.123Z`, or with a `+HH:MM` / `-HH:MM` zone). `None` for
/// anything else.
pub fn unix_ms(timestamp: &str) -> Option<i64> {
    let b = timestamp.as_bytes();
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    // The fixed shape `YYYY-MM-DDTHH:MM:SS`: separators where they belong, digits elsewhere.
    let shape = at(4, b'-')
        && at(7, b'-')
        && at(10, b'T')
        && at(13, b':')
        && at(16, b':')
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18].into_iter().all(digit);
    if !shape {
        return None;
    }
    // Only called on digits the shape check (or the fraction's own count) has seen.
    let number = |from: usize, to: usize| b[from..to].iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0'));
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let (hour, minute, second) = (number(11, 13), number(14, 16), number(17, 19));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    // A leap second (`:60`) is accepted and is the first instant of the next minute.
    if year == 0 || !(1..=12).contains(&month) || !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut end = 19;
    let mut millis = 0;
    if at(19, b'.') {
        let fraction = b[20..].iter().take_while(|c| c.is_ascii_digit()).count();
        if fraction == 0 {
            return None;
        }
        // Milliseconds: the first three digits, padded.
        let first = fraction.min(3);
        millis = number(20, 20 + first) * 10_i64.pow(3 - first as u32);
        end = 20 + fraction;
    }
    let offset_minutes = match &b[end..] {
        b"Z" => 0,
        zone if zone.len() == 6
            && (zone[0] == b'+' || zone[0] == b'-')
            && zone[3] == b':'
            && [1, 2, 4, 5].into_iter().all(|i| zone[i].is_ascii_digit()) =>
        {
            let sign = if zone[0] == b'+' { 1 } else { -1 };
            let minutes = number(end + 1, end + 3) * 60 + number(end + 4, end + 6);
            // Real zones run from -12:00 to +14:00, and a minute part is below 60.
            if number(end + 4, end + 6) > 59 || minutes > 14 * 60 {
                return None;
            }
            sign * minutes
        }
        _ => return None,
    };
    // Days since 1970-01-01 of a civil date (proleptic Gregorian).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + hour) * 60 + minute - offset_minutes) * 60_000 + second * 1000 + millis)
}

/// The monotonic instant a session expires at, from its `expiresAt` (task 163), given
/// core's clock (`core_now_unix_ms`) and the monotonic clock (`now`) read together. A time
/// already past is `now`. `None` when the timestamp cannot be read, or the deadline is too far
/// off to be an instant: the wait is then not bounded by it. Pure, so the paused clock of a
/// test decides what "now" is.
pub fn expiry_deadline(expires_at: &str, core_now_unix_ms: i64, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
    // More than a century away is not a session's expiry: it bounds nothing.
    const FAR_MS: i64 = 100 * 366 * 86_400_000;
    let left = unix_ms(expires_at)?.saturating_sub(core_now_unix_ms);
    (left <= FAR_MS).then(|| now + std::time::Duration::from_millis(left.max(0) as u64))
}

/// Unix milliseconds of an HTTP `Date` header (`Wed, 26 Nov 2026 10:00:00 GMT`), or `None`
/// for anything else.
pub fn http_date_ms(date: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let parts: Vec<&str> = date.split(' ').collect();
    let [day_name, day, month, year, time, "GMT"] = parts[..] else {
        return None;
    };
    if !day_name.ends_with(',') {
        return None;
    }
    let month = MONTHS.iter().position(|m| *m == month)? + 1;
    unix_ms(&format!("{year}-{month:02}-{day:0>2}T{time}Z"))
}

/// A session's deadline measured on core's clock: the time left is `expiresAt` minus the
/// `Date` of the response that carried it (core's own clock, both), added to the monotonic
/// `now` at that response, so a client clock that is hours off cannot move it. Without a usable
/// `Date` the local clock (`local_now_unix_ms`) stands in.
pub fn session_deadline_at(
    expires_at: &str,
    core_date: Option<&str>,
    local_now_unix_ms: i64,
    now: tokio::time::Instant,
) -> Option<tokio::time::Instant> {
    let core_now = core_date.and_then(http_date_ms).unwrap_or(local_now_unix_ms);
    expiry_deadline(expires_at, core_now, now)
}

/// [`session_deadline_at`] with the real clocks, for a response that has just arrived.
pub fn session_deadline(expires_at: &str, core_date: Option<&str>) -> Option<tokio::time::Instant> {
    let local = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    session_deadline_at(expires_at, core_date, local, tokio::time::Instant::now())
}

/// Sleeps until `until`; never ends for `None` (the wait has no session clock).
async fn expired(until: Option<Expiry>) {
    match until {
        Some(expiry) => tokio::time::sleep_until(expiry.at).await,
        None => std::future::pending().await,
    }
}

/// The sentence for a wait that ended at the expiry.
fn expired_sentence(until: Option<Expiry>, nobody: &'static str) -> &'static str {
    if until.is_some_and(|e| e.met) { EXPIRED } else { nobody }
}

/// Wait for `p2p:both-ready` event (sender side).
/// On the first attempt it waits until the recipient joins, the session ends, or `until`
/// (the session's expiry, task 163; `None` where no session clock exists, `--local`);
/// on retries it uses `PEER_TIMEOUT_SECS`.
pub async fn await_ready(events: &mut P2PEvents, first_attempt: bool, until: Option<Expiry>) -> Result<bool> {
    if first_attempt {
        loop {
            tokio::select! {
                biased;
                r = events.both_ready.recv() => {
                    r.ok_or_else(|| anyhow::anyhow!("socket closed before ready — session may have expired"))?;
                    crate::commands::log::event("both-ready received");
                    return Ok(true);
                }
                err = events.error.recv() => {
                    let code = err.unwrap_or_else(|| "unknown".into());
                    if is_fatal_signaling_error(&code) {
                        bail!(crate::answers::failure_message(&code, "signaling error while waiting for recipient"));
                    }
                    // Recoverable (e.g. peer_timeout): the recipient just hasn't
                    // joined yet — keep waiting for them.
                    crate::commands::log::event(&format!("waiting for recipient ({code})…"));
                }
                _ = expired(until) => bail!(expired_sentence(until, EXPIRED_BEFORE_RECIPIENT)),
            }
        }
    } else {
        tokio::select! {
            biased;
            r = events.both_ready.recv() => {
                r.ok_or_else(|| anyhow::anyhow!("socket closed before ready"))?;
                Ok(true)
            }
            err = events.error.recv() => {
                let code = err.unwrap_or_else(|| "unknown".into());
                if is_fatal_signaling_error(&code) {
                    bail!(crate::answers::failure_message(&code, "signaling error"));
                }
                // Recoverable — report "not ready" so the caller schedules a retry.
                Ok(false)
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(retry::PEER_TIMEOUT_SECS)) => {
                Ok(false)
            }
        }
    }
}

/// Wait for SDP offer (receiver side).
/// On the first attempt it waits until the offer comes, the session ends, or `until` (the
/// session's expiry, task 163); on retries it uses `PEER_TIMEOUT_SECS`.
pub async fn await_offer(events: &mut P2PEvents, first_attempt: bool, until: Option<Expiry>) -> Result<Option<Value>> {
    if first_attempt {
        let offer = loop {
            tokio::select! {
                biased;
                o = events.offer.recv() => {
                    if let Some(offer) = o {
                        crate::commands::log::event("offer received");
                        break offer;
                    }
                    bail!("socket closed before offer");
                }
                err = events.error.recv() => {
                    if let Some(code) = err {
                        if is_fatal_signaling_error(&code) {
                            bail!(crate::answers::failure_message(&code, "signaling error"));
                        }
                        // Recoverable (e.g. peer_timeout): the sender hasn't
                        // (re)joined yet — keep waiting for the offer.
                        crate::commands::log::event(&format!("waiting for sender ({code})…"));
                    }
                }
                _ = expired(until) => bail!(expired_sentence(until, EXPIRED_BEFORE_SENDER)),
            }
        };
        Ok(Some(offer))
    } else {
        // One deadline for the whole wait. A terminal code after a re-join (the
        // session ended while we were reconnecting) stops the retries. A
        // RECOVERABLE code (e.g. a `negotiation_timeout` left from before the drop,
        // or `peer_timeout` while the sender has not re-joined) is not an answer:
        // keep waiting for the sender's fresh offer inside the same deadline.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(retry::PEER_TIMEOUT_SECS);
        loop {
            tokio::select! {
                biased;
                o = events.offer.recv() => return Ok(o),
                err = events.error.recv() => match err {
                    // The error channel closed: no offer is coming through it.
                    None => return Ok(None),
                    Some(code) => {
                        if is_fatal_signaling_error(&code) {
                            bail!(crate::answers::failure_message(&code, "signaling error"));
                        }
                    }
                },
                _ = tokio::time::sleep_until(deadline) => return Ok(None),
            }
        }
    }
}

/// What a `--local` sender opened with (task 062).
#[derive(Debug, PartialEq)]
pub enum LocalStart {
    /// A folder sync: the payload is the `p2p:metadata` announcement carrying the
    /// sender's TCP data port. LAN sync never negotiates WebRTC at all.
    SyncOverTcp(Value),
    /// A single-payload transfer (task 128): the payload is the `p2p:metadata`
    /// announcement carrying the sender's TCP data port.
    SingleOverTcp(Value),
    /// An SDP offer: the sender negotiates WebRTC for a single payload, which
    /// `--local` no longer does (task 128). This build cannot take part; the
    /// caller stops with the update sentence.
    Offer,
}

/// Receiver side of `--local`: wait for whichever of the two the sender sends
/// first. A LAN sender announces its data port over signaling — sync under
/// `syncTcp`, a single payload under `localTcp`; a sender that negotiates WebRTC
/// for a single payload sends an SDP offer.
///
/// Unbounded on purpose: `--local` has no core and so no session clock, a `--local`
/// recipient is expected to sit and wait for its sender, and Ctrl-C ends the wait.
/// (The online first waits, `await_ready` and `await_offer`, end at the session's expiry.)
pub async fn await_local_start(events: &mut P2PEvents) -> Result<LocalStart> {
    loop {
        tokio::select! {
            biased;
            m = events.metadata.recv() => {
                match m {
                    Some(payload) if crate::commands::sync_tcp::is_sync_announcement(&payload) => {
                        crate::commands::log::event("sync data-port announcement received");
                        return Ok(LocalStart::SyncOverTcp(payload));
                    }
                    Some(payload) if crate::commands::local_tcp::is_announcement(&payload) => {
                        crate::commands::log::event("data-port announcement received");
                        return Ok(LocalStart::SingleOverTcp(payload));
                    }
                    // Anything else relayed on p2p:metadata is not ours to act on.
                    Some(_) => continue,
                    None => bail!("socket closed before the sender started"),
                }
            }
            o = events.offer.recv() => {
                match o {
                    Some(_offer) => {
                        crate::commands::log::event("offer received");
                        return Ok(LocalStart::Offer);
                    }
                    None => bail!("socket closed before offer"),
                }
            }
            err = events.error.recv() => {
                if let Some(code) = err {
                    if is_fatal_signaling_error(&code) {
                        bail!(crate::answers::failure_message(&code, "signaling error"));
                    }
                    // Recoverable (e.g. peer_timeout): the sender hasn't
                    // (re)joined yet — keep waiting.
                    crate::commands::log::event(&format!("waiting for sender ({code})…"));
                }
            }
        }
    }
}

/// The side of a peer that takes the other side's ICE candidates, so the relay of one can be
/// unit-tested without binding a UDP socket or spawning a WebRTC event loop.
pub trait CandidateSink {
    /// Hand the peer's event loop one candidate. Errs only when the loop is gone.
    async fn add_ice_candidate(&self, payload: Value) -> Result<()>;
}

/// The peer side of `await_answer`, so the timeout path can be unit-tested
/// without binding a UDP socket or spawning a WebRTC event loop.
pub trait AnswerSink: CandidateSink {
    async fn handle_answer(&self, sdp: Value) -> Result<()>;
}

/// A sender's peer as `await_sender_channel` sees it: its events and its candidate intake.
pub trait ChannelEvents: CandidateSink {
    async fn next_event(&mut self) -> Option<LoopEvent>;
}

impl ChannelEvents for SenderPeer {
    async fn next_event(&mut self) -> Option<LoopEvent> {
        SenderPeer::next_event(self).await
    }
}

impl ChannelEvents for ReceiverPeer {
    async fn next_event(&mut self) -> Option<LoopEvent> {
        ReceiverPeer::next_event(self).await
    }
}

impl CandidateSink for SenderPeer {
    async fn add_ice_candidate(&self, payload: Value) -> Result<()> {
        SenderPeer::add_ice_candidate(self, payload).await
    }
}

impl AnswerSink for SenderPeer {
    async fn handle_answer(&self, sdp: Value) -> Result<()> {
        SenderPeer::handle_answer(self, sdp).await
    }
}

impl CandidateSink for ReceiverPeer {
    async fn add_ice_candidate(&self, payload: Value) -> Result<()> {
        ReceiverPeer::add_ice_candidate(self, payload).await
    }
}

/// What a hand-over to the peer's event loop came to. `false` means the loop is gone: the reason
/// goes to the `--verbose` log (it is the loop's own error, no peer text) and the wait ends as a
/// failed round, which the retry flow counts like any other. (Task 172: this used to end the wait
/// with an error that the caller turned into a silent "did not open" or, for the answer, into the
/// end of the whole transfer.)
fn handed_over(result: Result<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(e) => {
            crate::commands::log::event(&format!("WebRTC error: {e}"));
            false
        }
    }
}

/// Relay one candidate to the peer while waiting for its channel (see [`handed_over`]).
async fn relay_candidate<S: CandidateSink>(peer: &S, candidate: Value) -> bool {
    handed_over(peer.add_ice_candidate(candidate).await)
}

/// How many candidates one pass drops after a channel is open (see [`drop_late_candidates`]).
pub const LATE_CANDIDATE_BATCH: usize = 256;

/// Candidates that reach us once a channel is open are of no use (the connection is made) and
/// nothing reads them: drop what has queued, so a peer that floods them during a transfer cannot
/// grow this process until the next round (task 172). At most [`LATE_CANDIDATE_BATCH`] a call, so
/// a flood that never ends cannot keep one pass from reaching the data; the transfer loops call it
/// every pass and also race the queue in their `select!`, after their data arms. Returns how many
/// it dropped.
pub fn drop_late_candidates(ice: &mut tokio::sync::mpsc::UnboundedReceiver<Value>) -> usize {
    let mut dropped = 0;
    while dropped < LATE_CANDIDATE_BATCH && ice.try_recv().is_ok() {
        dropped += 1;
    }
    #[cfg(test)]
    late_dropped::record(dropped);
    dropped
}

/// What a transfer loop's `select!` arm on the late candidates does with what it read: the
/// candidate is dropped (nothing uses it); a closed queue (the signalling socket is gone) is not
/// asked again, or the arm would be ready for ever.
pub fn late_candidate_arrived(late: Option<Value>, open: &mut bool) {
    if late.is_none() {
        *open = false;
    }
    #[cfg(test)]
    late_dropped::record(usize::from(late.is_some()));
}

/// Test seam (task 172, compiled in tests only): how many late candidates this thread has dropped.
#[cfg(test)]
pub(crate) mod late_dropped {
    thread_local! {
        static COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn record(n: usize) {
        COUNT.with(|c| c.set(c.get() + n));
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

/// The message shown when the recipient never answers our offer. Names the
/// causes an operator can actually act on — a silent hang here has, in the
/// field, always meant WebRTC negotiation never completed on the far side.
/// (Pure — for testing.)
pub fn answer_timeout_error(secs: u64) -> String {
    format!("No answer from the recipient after {secs}s{ANSWER_TIMEOUT_REST}")
}

/// What follows the "No answer from the recipient" opening, shared by the
/// 30 s timeout and core's own `negotiation_timeout` (which fires first, at 15 s).
const ANSWER_TIMEOUT_REST: &str = " — the recipient never completed \
     WebRTC negotiation. Check that UDP is permitted between the two hosts and \
     that a local security agent (VPN, firewall or endpoint protection) is not \
     blocking it. Run both sides with --verbose to see whether any ICE \
     candidates were gathered.";

/// The sentence for a `p2p:error` code read while the sender waits for the answer (task 215).
/// A recoverable code still ends the wait (no flow change), but with words that name the cause.
pub fn answer_wait_failure(code: &str) -> String {
    match code {
        "invalid_state" => "The recipient left before the connection was set up. Start a new share.".to_owned(),
        "negotiation_timeout" => format!("No answer from the recipient{ANSWER_TIMEOUT_REST}"),
        _ => crate::answers::failure_message(code, "signaling error"),
    }
}

/// Wait for SDP answer + relay ICE candidates (sender side).
///
/// Bounded by `retry::ANSWER_TIMEOUT_SECS`: unbounded, a recipient that never
/// answers would leave the sender silent for ever at every verbosity. Its sibling
/// `await_sender_channel` is bounded the same way.
///
/// For a caller with no round to retry (`--sync --p2p`): a loop that is gone ends it with the
/// loop's own words, "event loop closed", as before; the cause is also in the `--verbose` log.
pub async fn await_answer(sender: &SenderPeer, events: &mut P2PEvents) -> Result<()> {
    if await_answer_or_gone(sender, events).await? {
        Ok(())
    } else {
        bail!("event loop closed")
    }
}

/// `await_answer` for a caller that retries a round: `Ok(true)` the answer was handed over,
/// `Ok(false)` the peer's event loop is gone (logged; a failed round, never the end of the whole
/// transfer), `Err` what ended the wait for another reason (a timeout, a signalling error).
pub async fn await_answer_or_gone(sender: &SenderPeer, events: &mut P2PEvents) -> Result<bool> {
    await_answer_inner(sender, events, retry::ANSWER_TIMEOUT_SECS).await
}

async fn await_answer_inner<S: AnswerSink>(
    sender: &S,
    events: &mut P2PEvents,
    timeout_secs: u64,
) -> Result<bool> {
    let waiting = async {
        loop {
            tokio::select! {
                biased;
                answer = events.answer.recv() => {
                    if let Some(sdp) = answer {
                        crate::commands::log::event("answer received");
                        return Ok(handed_over(sender.handle_answer(sdp).await));
                    }
                    bail!("socket closed before answer");
                }
                ice = events.ice.recv() => {
                    if let Some(c) = ice {
                        crate::commands::log::event("ICE candidate received");
                        if !relay_candidate(sender, c).await {
                            return Ok(false);
                        }
                    }
                }
                err = events.error.recv() => {
                    if let Some(code) = err {
                        bail!(answer_wait_failure(&code));
                    }
                }
            }
        }
    };

    match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), waiting).await {
        Ok(result) => result,
        Err(_) => bail!(answer_timeout_error(timeout_secs)),
    }
}

/// Wait for DataChannel to open on sender peer, relaying ICE candidates.
/// Returns `true` if channel opened, `false` on timeout/error.
pub async fn await_sender_channel(
    sender: &mut SenderPeer,
    events: &mut P2PEvents,
) -> Result<bool> {
    await_sender_channel_inner(sender, events, retry::CHANNEL_TIMEOUT_SECS).await
}

/// `await_sender_channel` for any peer whose events can be read (a test passes its own).
async fn await_sender_channel_inner<P: ChannelEvents>(
    sender: &mut P,
    events: &mut P2PEvents,
    timeout_secs: u64,
) -> Result<bool> {
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        async {
            loop {
                tokio::select! {
                    biased;
                    event = sender.next_event() => {
                        match event {
                            Some(LoopEvent::ChannelOpen) => return true,
                            Some(LoopEvent::Error(e)) => {
                                crate::commands::log::event(&format!("WebRTC error: {e}"));
                                return false;
                            }
                            None => return false,
                            _ => {}
                        }
                    }
                    ice = events.ice.recv() => {
                        match ice {
                            Some(c) => {
                                if !relay_candidate(&*sender, c).await {
                                    return false;
                                }
                            }
                            // The signalling socket is gone: no candidate will ever come, and
                            // asking again would only spin until the timeout. A failed round.
                            None => {
                                crate::commands::log::event("signalling closed while the channel was opening");
                                return false;
                            }
                        }
                    }
                }
            }
        },
    )
    .await;
    Ok(matches!(result, Ok(true)))
}

/// Wait for DataChannel to open on receiver peer, relaying ICE candidates.
/// Returns `true` if channel opened, `false` on timeout/error.
pub async fn await_receiver_channel(
    receiver: &mut ReceiverPeer,
    events: &mut P2PEvents,
) -> Result<bool> {
    await_receiver_channel_inner(receiver, events, retry::CHANNEL_TIMEOUT_SECS).await
}

/// `await_receiver_channel` for any peer whose events can be read (a test passes its own).
async fn await_receiver_channel_inner<P: ChannelEvents>(
    receiver: &mut P,
    events: &mut P2PEvents,
    timeout_secs: u64,
) -> Result<bool> {
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        async {
            loop {
                tokio::select! {
                    biased;
                    event = receiver.next_event() => {
                        match event {
                            Some(LoopEvent::ChannelOpen) => return true,
                            Some(LoopEvent::Error(e)) => {
                                crate::commands::log::event(&format!("WebRTC error: {e}"));
                                return false;
                            }
                            Some(LoopEvent::Done) | None => return false,
                            _ => {}
                        }
                    }
                    ice = events.ice.recv() => {
                        match ice {
                            Some(c) => {
                                if !relay_candidate(&*receiver, c).await {
                                    return false;
                                }
                            }
                            // The signalling socket is gone: no candidate will ever come, and
                            // asking again would only spin until the timeout. A failed round.
                            None => {
                                crate::commands::log::event("signalling closed while the channel was opening");
                                return false;
                            }
                        }
                    }
                }
            }
        },
    )
    .await;
    Ok(matches!(result, Ok(true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn the_progress_pacer_is_due_at_once_and_then_once_a_second() {
        let t0 = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;
        let mut pacer = ProgressPacer::default();
        assert!(pacer.due(t0), "the first call (the channel just opened) is due");
        assert!(!pacer.due(t0), "not twice at the same instant");
        assert!(!pacer.due(t0 + ms(999)));
        assert!(pacer.due(t0 + ms(1000)));
        assert!(!pacer.due(t0 + ms(1500)), "the clock restarts at each emit");
        assert!(pacer.due(t0 + ms(2000)));
    }

    /// A control transport that records what it emitted (the control crate's own
    /// mock is private to its tests).
    struct RecordingTransport(std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>);

    impl ControlTransport for RecordingTransport {
        fn emit(&self, event: &str, payload: &Value) -> Result<()> {
            self.0.lock().unwrap().push((event.to_owned(), payload.clone()));
            Ok(())
        }
        fn is_alive(&self) -> bool {
            true
        }
    }

    fn recording_control() -> (P2PControl<RecordingTransport>, std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>) {
        let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        (P2PControl::new(RecordingTransport(said.clone()), P2PEvents::detached()), said)
    }

    #[test]
    fn a_recipient_says_progress_at_open_and_then_once_a_second_with_only_its_role() {
        let (control, said) = recording_control();
        let t0 = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;
        let mut progress = RecipientProgress::new();
        let _ = calls::take();
        assert!(control.is_alive(), "the recording transport is a live one");

        progress.opened(t0, &control);
        assert_eq!(said.lock().unwrap().len(), 1, "one at open");
        progress.data(t0 + ms(10), &control);
        progress.data(t0 + ms(999), &control);
        assert_eq!(said.lock().unwrap().len(), 1, "nothing inside the first second");
        progress.data(t0 + ms(1000), &control);
        assert_eq!(said.lock().unwrap().len(), 2, "one a second while data arrives");
        progress.data(t0 + ms(1500), &control);
        assert_eq!(said.lock().unwrap().len(), 2, "the clock restarts at each emit");

        let said = said.lock().unwrap();
        for (event, payload) in said.iter() {
            assert_eq!(event, "p2p:progress");
            assert_eq!(payload, &serde_json::json!({ "role": "recipient" }), "the web recipient's payload, nothing else");
        }
        assert_eq!(calls::take(), calls::Counts { opened: 1, data: 4, emitted: 2 });
    }

    // ── a save that takes long keeps core informed (task 166, item 6) ──

    /// The clock is the period handed in (20 ms here, a second in production) and the work is held
    /// until the third pulse: the test fails (the work times out with an error) instead of waiting.
    #[tokio::test]
    async fn work_that_takes_long_is_pulsed_once_a_period_and_its_result_comes_back() {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let period = std::time::Duration::from_millis(20);
        let mut pulses: Vec<std::time::Instant> = Vec::new();
        let result = while_working(
            period,
            move || held.recv_timeout(std::time::Duration::from_secs(30)).map_or(0, |()| 42),
            |due| {
                pulses.push(due);
                if pulses.len() == 3 {
                    release.send(()).unwrap();
                }
            },
        )
        .await;
        assert_eq!(result, 42, "the work's own result (0 would be its wait for the third pulse timing out)");
        assert_eq!(pulses.len(), 3);
        for pair in pulses.windows(2) {
            assert!(pair[1].duration_since(pair[0]) >= period, "two pulses are a whole period apart, so the pacer lets each one through");
        }
    }

    #[tokio::test]
    async fn quick_work_is_not_pulsed_and_a_panic_in_it_is_raised_again() {
        let result = while_working(std::time::Duration::from_secs(60), || "done", drop).await;
        assert_eq!(result, "done", "the first pulse is a period away");
        let panicked = tokio::spawn(while_working(std::time::Duration::from_secs(60), || -> u8 { panic!("boom in the save") }, drop)).await;
        let error = panicked.expect_err("the panic of the work is raised again by the awaiting task");
        assert!(error.is_panic());
    }

    // ── the recipient's hold after its confirmation (task 166) ──

    /// A peer's channel read from a list. Each read gives the runtime one turn first (so the candidate
    /// queue next to it is read too); once the list is used up the channel has ended (`None`), or, if it
    /// `stays_open`, says nothing for ever.
    struct Scripted {
        events: std::collections::VecDeque<LoopEvent>,
        stays_open: bool,
    }

    impl Scripted {
        fn ending(events: Vec<LoopEvent>) -> Scripted {
            Scripted { events: events.into(), stays_open: false }
        }

        fn open() -> Scripted {
            Scripted { events: std::collections::VecDeque::new(), stays_open: true }
        }
    }

    impl CandidateSink for Scripted {
        async fn add_ice_candidate(&self, _payload: Value) -> Result<()> {
            Ok(())
        }
    }

    impl ChannelEvents for Scripted {
        async fn next_event(&mut self) -> Option<LoopEvent> {
            tokio::task::yield_now().await;
            match self.events.pop_front() {
                None if self.stays_open => std::future::pending().await,
                other => other,
            }
        }
    }

    fn in_a_minute() -> tokio::time::Instant {
        tokio::time::Instant::now() + std::time::Duration::from_secs(60)
    }

    /// The channel's own end, `Done`, or its events ending, is the sender's close: the hold ends at
    /// once, by the channel (not core's deletion), with events before it skipped.
    #[tokio::test]
    async fn the_hold_ends_when_the_sender_closes_the_channel_and_skips_what_comes_before() {
        let (_keep, mut deleted) = tokio::sync::mpsc::unbounded_channel::<()>();
        let mut closed = Scripted::ending(vec![LoopEvent::ChannelOpen, LoopEvent::Message("{}".into()), LoopEvent::BinaryData(vec![1]), LoopEvent::Error("x".into()), LoopEvent::Done]);
        let held = tokio::time::timeout(std::time::Duration::from_secs(10), hold_until_the_sender_is_done(&mut closed, &mut deleted, in_a_minute())).await;
        assert_eq!(held, Ok(false), "the close ends the hold at once, and it is not core's deletion");
        assert!(closed.events.is_empty(), "everything up to the close was read");
        let mut ended = Scripted::ending(vec![]);
        let held = tokio::time::timeout(std::time::Duration::from_secs(10), hold_until_the_sender_is_done(&mut ended, &mut deleted, in_a_minute())).await;
        assert_eq!(held, Ok(false), "a channel whose events ended is closed");
    }

    /// Core's `p2p:deleted` ends it, and says so, so the recipient need not wait for it again.
    #[tokio::test]
    async fn the_hold_ends_when_core_says_the_session_is_deleted_and_says_so() {
        let (tx, mut deleted) = tokio::sync::mpsc::unbounded_channel::<()>();
        tx.send(()).unwrap();
        let held = tokio::time::timeout(std::time::Duration::from_secs(10), hold_until_the_sender_is_done(&mut Scripted::open(), &mut deleted, in_a_minute())).await;
        assert_eq!(held, Ok(true), "core's deletion ends the hold at once, long before its minute");
    }

    /// The channel waits read the peer's own events: a loop error or a closed channel is a failed round
    /// (logged), and an event that is neither (a text frame, a close before it opened, for the sender)
    /// is skipped. (These arms were covered by no test; the scripted peer of the hold reaches them.)
    #[tokio::test]
    async fn the_channel_waits_fail_a_round_on_a_loop_error_or_a_closed_channel_and_skip_other_events() {
        let cases: [(&str, fn() -> Vec<LoopEvent>, bool); 3] = [
            ("a channel that opens after other events", || vec![LoopEvent::Message("early".into()), LoopEvent::BinaryData(vec![1]), LoopEvent::ChannelOpen], true),
            ("a loop error", || vec![LoopEvent::Error("boom".into())], false),
            ("a channel whose events ended", Vec::new, false),
        ];
        // A candidate is waiting in each round's queue too: the scripted channel gives the runtime a turn
        // before each event, so the wait relays it (to a sink that takes it) before it reads the events.
        let queued = || {
            let (live, signalling) = live_events();
            let ice = live._keep.into_iter().nth(4).unwrap().downcast::<mpsc::UnboundedSender<Value>>().unwrap();
            ice.send(serde_json::json!({"candidate": "c"})).unwrap();
            (ice, signalling)
        };
        for (name, events, opened) in cases {
            let (_ice, mut signalling) = queued();
            assert_eq!(await_sender_channel_inner(&mut Scripted::ending(events()), &mut signalling, 30).await.unwrap(), opened, "sender: {name}");
            let (_ice, mut signalling) = queued();
            assert_eq!(await_receiver_channel_inner(&mut Scripted::ending(events()), &mut signalling, 30).await.unwrap(), opened, "recipient: {name}");
        }
        // A recipient's wait also ends on the channel's own close; a sender's skips it and goes on.
        let (_ice, mut signalling) = queued();
        assert_eq!(await_receiver_channel_inner(&mut Scripted::ending(vec![LoopEvent::Done]), &mut signalling, 30).await.unwrap(), false);
        let (_ice, mut signalling) = queued();
        assert_eq!(await_sender_channel_inner(&mut Scripted::ending(vec![LoopEvent::Done, LoopEvent::ChannelOpen]), &mut signalling, 30).await.unwrap(), true);
    }

    /// With neither, the deadline ends it, and a closed deletion queue is not a deletion.
    #[tokio::test]
    async fn the_hold_ends_at_its_deadline_whatever_the_sender_does() {
        let (tx, mut deleted) = tokio::sync::mpsc::unbounded_channel::<()>();
        let until = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        assert!(!hold_until_the_sender_is_done(&mut Scripted::open(), &mut deleted, until).await);
        drop(tx);
        let until = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        assert!(!hold_until_the_sender_is_done(&mut Scripted::open(), &mut deleted, until).await, "a closed queue never fires");
    }

    #[test]
    fn a_channel_that_opens_again_says_progress_at_once_however_recent_the_last_one_was() {
        let (control, said) = recording_control();
        let t0 = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;
        let mut progress = RecipientProgress::new();
        progress.opened(t0, &control);
        progress.data(t0 + ms(300), &control);
        assert_eq!(said.lock().unwrap().len(), 1);
        // A re-join's channel: core is back in NEGOTIATING, so it must hear at once.
        progress.opened(t0 + ms(400), &control);
        assert_eq!(said.lock().unwrap().len(), 2);
        progress.data(t0 + ms(900), &control);
        assert_eq!(said.lock().unwrap().len(), 2, "the second open restarted the clock");
    }

    #[test]
    fn drain_discards_all_buffered_messages() {
        let (tx, mut rx) = mpsc::unbounded_channel::<i32>();
        for i in 0..5 {
            tx.send(i).unwrap();
        }
        assert_eq!(drain(&mut rx), 5);
        assert!(rx.try_recv().is_err(), "receiver must be empty after drain");
    }

    #[test]
    fn the_previous_rounds_signals_are_all_drained_and_the_error_queue_is_left_alone() {
        let (live, mut events) = live_events();
        let sends: Vec<mpsc::UnboundedSender<serde_json::Value>> = live
            ._keep
            .iter()
            .filter_map(|k| k.downcast_ref::<mpsc::UnboundedSender<serde_json::Value>>().cloned())
            .collect();
        // joined, both-ready, offer, answer, ice, metadata, progress, complete, peer-disconnected,
        // peer-reconnected, ack, request, dc-status: every JSON sender of `live_events`.
        for tx in &sends {
            tx.send(serde_json::json!({"stale": true})).unwrap();
        }
        live.error.send("peer_timeout".into()).unwrap();
        drain_previous_round(&mut events);
        assert!(events.both_ready.try_recv().is_err());
        assert!(events.answer.try_recv().is_err());
        assert!(events.ice.try_recv().is_err());
        assert!(events.ack.try_recv().is_err(), "a stale ack would move the next attempt's window");
        assert!(events.request.try_recv().is_err(), "a stale request would rewind the next attempt");
        assert!(events.offer.try_recv().is_ok(), "the offer is not the sender's to drain here");
        assert_eq!(events.error.try_recv().ok().as_deref(), Some("peer_timeout"), "errors are read by the re-join itself");
    }

    #[test]
    fn drain_on_empty_returns_zero() {
        let (_tx, mut rx) = mpsc::unbounded_channel::<i32>();
        assert_eq!(drain(&mut rx), 0);
    }

    #[test]
    fn drain_clears_stale_then_fresh_message_survives() {
        // Models the bug: a stale `both_ready` is buffered from a previous round.
        // After draining, a FRESH `both_ready` (from this re-join) must be the one
        // the next `await_ready` consumes.
        let (tx, mut rx) = mpsc::unbounded_channel::<&str>();
        tx.send("stale-both-ready").unwrap();
        assert_eq!(drain(&mut rx), 1);
        tx.send("fresh-both-ready").unwrap();
        assert_eq!(
            rx.try_recv().unwrap(),
            "fresh-both-ready",
            "the fresh event after drain must be the next one read",
        );
    }

    /// A wait that must end: a misclassified code would otherwise hang the test.
    async fn soon<T>(wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(5), wait)
            .await
            .expect("the wait must end within 5 s")
    }

    // ── Signaling error classification ───────────────────────────────────────

    #[test]
    fn fatal_errors_are_classified_fatal() {
        for code in ["session_unavailable", "session_deleted", "evicted", "invalid_payload"] {
            assert!(is_fatal_signaling_error(code), "{code} should be fatal");
        }
    }

    #[test]
    fn transient_timeouts_are_not_fatal() {
        // These must not abort the whole transfer.
        for code in ["peer_timeout", "negotiation_timeout", "transfer_stalled", "invalid_state", "unknown"] {
            assert!(!is_fatal_signaling_error(code), "{code} should be recoverable");
        }
    }

    // ── await_ready error handling ───────────────────────────────────────────

    /// Build a `P2PEvents` whose `both_ready` and `error` channels we control;
    /// the other channels are present but unused by `await_ready`.
    fn make_events() -> (
        mpsc::UnboundedSender<serde_json::Value>,
        mpsc::UnboundedSender<String>,
        P2PEvents,
    ) {
        let (both_ready_tx, both_ready) = mpsc::unbounded_channel();
        let (error_tx, error) = mpsc::unbounded_channel();
        let (_jt, joined) = mpsc::unbounded_channel();
        let (_ot, offer) = mpsc::unbounded_channel();
        let (_at, answer) = mpsc::unbounded_channel();
        let (_it, ice) = mpsc::unbounded_channel();
        let (_mt, metadata) = mpsc::unbounded_channel();
        let (_pt, progress) = mpsc::unbounded_channel();
        let (_ct, complete) = mpsc::unbounded_channel();
        let (_bct, both_completed) = mpsc::unbounded_channel();
        let (_pdt, peer_disconnected) = mpsc::unbounded_channel();
        let (_prt, peer_reconnected) = mpsc::unbounded_channel();
        let (_akt, ack) = mpsc::unbounded_channel();
        let (_rqt, request) = mpsc::unbounded_channel();
        let (_dst, dc_status) = mpsc::unbounded_channel();
        let (_dt, deleted) = mpsc::unbounded_channel();
        let events = P2PEvents {
            joined, both_ready, offer, answer, ice, metadata, progress, complete,
            both_completed, peer_disconnected, peer_reconnected, ack,
            request, dc_status, deleted, error,
        };
        (both_ready_tx, error_tx, events)
    }

    #[tokio::test]
    async fn await_ready_returns_true_on_both_ready() {
        let (both_ready_tx, _err, mut events) = make_events();
        both_ready_tx.send(serde_json::json!({"generation": 1})).unwrap();
        assert!(soon(await_ready(&mut events, true, None)).await.unwrap());
    }

    #[tokio::test]
    async fn await_ready_retry_peer_timeout_is_not_ready_not_error() {
        // The reported bug: peer_timeout on a retry must NOT abort the transfer.
        let (_br, error_tx, mut events) = make_events();
        error_tx.send("peer_timeout".to_string()).unwrap();
        assert_eq!(
            soon(await_ready(&mut events, false, None)).await.unwrap(),
            false,
            "peer_timeout on retry → not-ready (caller retries), not a hard error",
        );
    }

    #[tokio::test]
    async fn await_ready_fatal_error_aborts() {
        let (_br, error_tx, mut events) = make_events();
        error_tx.send("session_deleted".to_string()).unwrap();
        assert!(soon(await_ready(&mut events, false, None)).await.is_err());
    }

    // ── await_answer bounding ────────────────────────────────────────────────

    /// Records what `await_answer` handed to the peer, without any real WebRTC.
    #[derive(Default)]
    struct FakeSink {
        answers: std::sync::Mutex<Vec<Value>>,
        candidates: std::sync::Mutex<Vec<Value>>,
    }

    impl CandidateSink for FakeSink {
        async fn add_ice_candidate(&self, payload: Value) -> Result<()> {
            self.candidates.lock().unwrap().push(payload);
            Ok(())
        }
    }

    impl AnswerSink for FakeSink {
        async fn handle_answer(&self, sdp: Value) -> Result<()> {
            self.answers.lock().unwrap().push(sdp);
            Ok(())
        }
    }

    /// Extend `make_events` with handles for the answer + ice channels.
    fn make_answer_events() -> (
        mpsc::UnboundedSender<serde_json::Value>, // answer
        mpsc::UnboundedSender<serde_json::Value>, // ice
        mpsc::UnboundedSender<String>,            // error
        P2PEvents,
    ) {
        let (answer_tx, answer) = mpsc::unbounded_channel();
        let (ice_tx, ice) = mpsc::unbounded_channel();
        let (error_tx, error) = mpsc::unbounded_channel();
        let (_jt, joined) = mpsc::unbounded_channel();
        let (_brt, both_ready) = mpsc::unbounded_channel();
        let (_ot, offer) = mpsc::unbounded_channel();
        let (_mt, metadata) = mpsc::unbounded_channel();
        let (_pt, progress) = mpsc::unbounded_channel();
        let (_ct, complete) = mpsc::unbounded_channel();
        let (_bct, both_completed) = mpsc::unbounded_channel();
        let (_pdt, peer_disconnected) = mpsc::unbounded_channel();
        let (_prt, peer_reconnected) = mpsc::unbounded_channel();
        let (_akt, ack) = mpsc::unbounded_channel();
        let (_rqt, request) = mpsc::unbounded_channel();
        let (_dst, dc_status) = mpsc::unbounded_channel();
        let (_dt, deleted) = mpsc::unbounded_channel();
        let events = P2PEvents {
            joined, both_ready, offer, answer, ice, metadata, progress, complete,
            both_completed, peer_disconnected, peer_reconnected, ack,
            request, dc_status, deleted, error,
        };
        (answer_tx, ice_tx, error_tx, events)
    }

    #[tokio::test(start_paused = true)]
    async fn await_answer_times_out_instead_of_hanging_forever() {
        // No answer ever arrives: an unbounded wait would go on for ever with no
        // output. It must bail with an actionable message.
        let (_answer_tx, _ice_tx, _err_tx, mut events) = make_answer_events();
        let sink = FakeSink::default();
        let err = await_answer_inner(&sink, &mut events, retry::ANSWER_TIMEOUT_SECS)
            .await
            .expect_err("a missing answer must not hang — it must time out");
        assert_eq!(err.to_string(), answer_timeout_error(retry::ANSWER_TIMEOUT_SECS));
    }

    #[tokio::test(start_paused = true)]
    async fn await_answer_relays_ice_then_returns_on_answer() {
        // The happy path must survive the timeout wrapper: candidates arriving
        // before the answer are still relayed, and the answer still resolves.
        let (answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        ice_tx.send(serde_json::json!({"candidate": "candidate:1 1 udp 1 10.0.0.1 5000 typ host"})).unwrap();
        // The select is `biased` toward the answer, so send it only after the
        // candidate has had a chance to be drained (paused clock: no real wait).
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let _ = answer_tx.send(serde_json::json!({"type": "answer", "sdp": "v=0"}));
        });
        let sink = FakeSink::default();
        await_answer_inner(&sink, &mut events, retry::ANSWER_TIMEOUT_SECS)
            .await
            .expect("an answer within the budget must succeed");
        assert_eq!(sink.answers.lock().unwrap().len(), 1);
        assert_eq!(
            sink.candidates.lock().unwrap().len(),
            1,
            "candidates received while waiting must still be relayed to the peer",
        );
    }

    #[tokio::test(start_paused = true)]
    async fn await_answer_still_reports_signaling_errors() {
        let (_answer_tx, _ice_tx, err_tx, mut events) = make_answer_events();
        err_tx.send("session_deleted".to_string()).unwrap();
        let sink = FakeSink::default();
        let err = await_answer_inner(&sink, &mut events, retry::ANSWER_TIMEOUT_SECS)
            .await
            .expect_err("a signaling error must surface, not wait for the timeout");
        assert!(err.to_string().contains("session_deleted"));
    }

    async fn answer_wait_ended_by(code: &str) -> String {
        let (_answer_tx, _ice_tx, err_tx, mut events) = make_answer_events();
        err_tx.send(code.to_string()).unwrap();
        let sink = FakeSink::default();
        await_answer_inner(&sink, &mut events, retry::ANSWER_TIMEOUT_SECS)
            .await
            .expect_err("a signaling error ends the wait")
            .to_string()
    }

    #[tokio::test(start_paused = true)]
    async fn an_invalid_state_ends_the_answer_wait_with_a_sentence() {
        assert_eq!(
            answer_wait_ended_by("invalid_state").await,
            "The recipient left before the connection was set up. Start a new share."
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_negotiation_timeout_ends_the_answer_wait_with_the_timeout_wording_and_no_seconds() {
        let msg = answer_wait_ended_by("negotiation_timeout").await;
        assert!(msg.starts_with("No answer from the recipient \u{2014} the recipient never completed"), "{msg}");
        assert!(msg.contains("UDP") && msg.contains("--verbose"), "{msg}");
        assert!(!msg.contains("after ") && !msg.contains("signaling error"), "{msg}");
    }

    #[tokio::test(start_paused = true)]
    async fn another_code_in_the_answer_wait_keeps_its_form_but_is_escaped() {
        assert_eq!(answer_wait_ended_by("peer_timeout").await, "signaling error: peer_timeout");
        let msg = answer_wait_ended_by("x\u{1b}[2Jy\u{202e}").await;
        assert!(!msg.contains('\u{1b}') && !msg.contains('\u{202e}'), "{msg:?}");
        assert!(msg.starts_with("signaling error: x\\u{1b}[2Jy"), "{msg}");
    }

    #[test]
    fn answer_timeout_error_is_actionable() {
        let msg = answer_timeout_error(30);
        assert!(msg.contains("30s"));
        assert!(msg.contains("never completed"), "must name the likely cause");
        assert!(msg.contains("UDP"), "must tell the operator what to check");
        assert!(msg.contains("--verbose"), "must point at the ICE diagnostics");
    }

    #[test]
    fn answer_timeout_is_its_own_constant() {
        // Must not silently ride on an unrelated timeout.
        assert_eq!(retry::ANSWER_TIMEOUT_SECS, 30);
        assert_ne!(retry::ANSWER_TIMEOUT_SECS, retry::CHANNEL_TIMEOUT_SECS);
        assert_ne!(retry::ANSWER_TIMEOUT_SECS, retry::PEER_TIMEOUT_SECS);
    }

    #[tokio::test]
    async fn await_ready_first_attempt_skips_recoverable_then_becomes_ready() {
        let (both_ready_tx, error_tx, mut events) = make_events();
        error_tx.send("peer_timeout".to_string()).unwrap(); // buffered, recoverable
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let _ = both_ready_tx.send(serde_json::json!({}));
        });
        assert!(
            soon(await_ready(&mut events, true, None)).await.unwrap(),
            "first attempt skips peer_timeout and then becomes ready",
        );
    }

    // ── Session-ending codes are terminal (task 095) ──────────────────────────

    #[test]
    fn locked_and_rate_limited_are_fatal() {
        for code in ["session_locked", "rate_limited"] {
            assert!(is_fatal_signaling_error(code), "{code} should be fatal");
        }
    }

    /// Events with every sender kept alive (so no channel reads as closed) and
    /// handles for the error, offer and metadata channels.
    struct Live {
        error: mpsc::UnboundedSender<String>,
        _keep: Vec<Box<dyn std::any::Any>>,
    }

    fn live_events() -> (Live, P2PEvents) {
        let (error_tx, error) = mpsc::unbounded_channel();
        let (jt, joined) = mpsc::unbounded_channel::<serde_json::Value>();
        let (bt, both_ready) = mpsc::unbounded_channel::<serde_json::Value>();
        let (ot, offer) = mpsc::unbounded_channel::<serde_json::Value>();
        let (at, answer) = mpsc::unbounded_channel::<serde_json::Value>();
        let (it, ice) = mpsc::unbounded_channel::<serde_json::Value>();
        let (mt, metadata) = mpsc::unbounded_channel::<serde_json::Value>();
        let (pt, progress) = mpsc::unbounded_channel::<serde_json::Value>();
        let (ct, complete) = mpsc::unbounded_channel::<serde_json::Value>();
        let (bct, both_completed) = mpsc::unbounded_channel::<()>();
        let (pdt, peer_disconnected) = mpsc::unbounded_channel::<serde_json::Value>();
        let (prt, peer_reconnected) = mpsc::unbounded_channel::<serde_json::Value>();
        let (akt, ack) = mpsc::unbounded_channel::<serde_json::Value>();
        let (rqt, request) = mpsc::unbounded_channel::<serde_json::Value>();
        let (dst, dc_status) = mpsc::unbounded_channel::<serde_json::Value>();
        let (dt, deleted) = mpsc::unbounded_channel::<()>();
        let events = P2PEvents {
            joined, both_ready, offer, answer, ice, metadata, progress, complete,
            both_completed, peer_disconnected, peer_reconnected, ack,
            request, dc_status, deleted, error,
        };
        let keep: Vec<Box<dyn std::any::Any>> = vec![
            Box::new(jt), Box::new(bt), Box::new(ot), Box::new(at), Box::new(it),
            Box::new(mt), Box::new(pt), Box::new(ct), Box::new(bct), Box::new(pdt),
            Box::new(prt), Box::new(akt), Box::new(rqt), Box::new(dst), Box::new(dt),
        ];
        (Live { error: error_tx, _keep: keep }, events)
    }

    #[tokio::test]
    async fn sender_waiting_for_the_recipient_stops_when_the_session_is_locked() {
        // The recipient's third wrong password locks the session while the sender
        // sits in its first-attempt wait: it must stop, not wait for ever.
        let (live, mut events) = live_events();
        live.error.send("session_locked".into()).unwrap();
        let err = soon(await_ready(&mut events, true, None)).await.unwrap_err();
        assert_eq!(err.to_string(), crate::answers::SESSION_CLOSED);
    }

    #[tokio::test]
    async fn sender_waiting_for_the_recipient_stops_when_rate_limited() {
        let (live, mut events) = live_events();
        live.error.send("rate_limited".into()).unwrap();
        let err = soon(await_ready(&mut events, true, None)).await.unwrap_err();
        assert_eq!(err.to_string(), crate::answers::RATE_LIMITED);
    }

    #[tokio::test]
    async fn sender_retry_wait_stops_when_the_session_is_locked() {
        let (live, mut events) = live_events();
        live.error.send("session_locked".into()).unwrap();
        let err = soon(await_ready(&mut events, false, None)).await.unwrap_err();
        assert_eq!(err.to_string(), crate::answers::SESSION_CLOSED);
    }

    #[tokio::test]
    async fn first_ready_wait_keeps_the_existing_text_for_a_deleted_session() {
        let (live, mut events) = live_events();
        live.error.send("session_deleted".into()).unwrap();
        let err = soon(await_ready(&mut events, true, None)).await.unwrap_err();
        assert_eq!(err.to_string(), "signaling error while waiting for recipient: session_deleted");
    }

    #[tokio::test]
    async fn recipient_waiting_for_the_offer_stops_when_the_session_is_locked() {
        let (live, mut events) = live_events();
        live.error.send("session_locked".into()).unwrap();
        let err = soon(await_offer(&mut events, true, None)).await.unwrap_err();
        assert_eq!(err.to_string(), crate::answers::SESSION_CLOSED);
    }

    #[tokio::test]
    async fn recipient_offer_wait_keeps_the_existing_text_for_a_deleted_session() {
        let (live, mut events) = live_events();
        live.error.send("evicted".into()).unwrap();
        let err = soon(await_offer(&mut events, true, None)).await.unwrap_err();
        assert_eq!(err.to_string(), "signaling error: evicted");
    }

    #[tokio::test]
    async fn local_recipient_wait_stops_on_a_terminal_code() {
        let (live, mut events) = live_events();
        live.error.send("rate_limited".into()).unwrap();
        let err = soon(await_local_start(&mut events)).await.unwrap_err();
        assert_eq!(err.to_string(), crate::answers::RATE_LIMITED);
    }

    // ── the first waits end at the session's expiry (task 163) ───────────────

    #[test]
    fn a_timestamp_as_core_writes_it_reads_as_unix_milliseconds() {
        for (text, ms) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2026-11-26T10:00:00Z", 1_795_687_200_000),
            ("2026-11-26T10:00:00.123Z", 1_795_687_200_123),
            ("2026-11-26T10:00:00.5Z", 1_795_687_200_500),
            ("2026-11-26T10:00:00.123456Z", 1_795_687_200_123),
            ("2099-01-01T00:00:00Z", 4_070_908_800_000),
            ("2026-02-28T23:59:59+07:00", 1_772_297_999_000),
            ("2000-02-29T12:00:00-05:30", 951_845_400_000),
            ("2024-02-29T00:00:00Z", 1_709_164_800_000),
            ("2026-11-26T10:00:00+14:00", 1_795_636_800_000),
            // A leap second is the first instant of the next minute.
            ("2026-12-31T23:59:60Z", 1_798_761_600_000),
            ("2027-01-01T00:00:00Z", 1_798_761_600_000),
        ] {
            assert_eq!(unix_ms(text), Some(ms), "{text}");
        }
    }

    #[test]
    fn a_string_that_is_not_a_timestamp_reads_as_none() {
        for text in [
            "",
            "tomorrow",
            "2026-11-26",
            "2026-11-26 10:00:00Z",
            "2026-11-26T10:00:00",
            "2026-11-26T10:00:00z",
            "2026-11-26T10:00:00.Z",
            "2026-13-26T10:00:00Z",
            "2026-00-26T10:00:00Z",
            "2026-11-32T10:00:00Z",
            "2026-11-26T24:00:00Z",
            "2026-11-26T10:60:00Z",
            "2026-11-26T10:00:61Z",
            "2026-11-26T10:00:00+0700",
            "2026-11-26T10:00:00+07-00",
            "2026-11-26T10:00:",
            "2026-02-31T10:00:00Z",
            "2026-02-29T10:00:00Z",
            "2026-04-31T10:00:00Z",
            "2026-11-00T10:00:00Z",
            "0000-11-26T10:00:00Z",
            "2026-11-26T10:00:00+14:01",
            "2026-11-26T10:00:00+15:00",
            "2026-11-26T10:00:00-00:60",
            "2026-11-26T10:00:00+0a:00",
            "2026-11-26T10:00:00+07:0a",
            "2026-11-26T10:00:00Zjunk",
            "+026-11-26T10:00:00Z",
            "2026-11-26T1a:00:00Z",
        ] {
            assert_eq!(unix_ms(text), None, "{text:?}");
        }
    }

    #[test]
    fn the_deadline_is_the_time_left_on_the_monotonic_clock_and_never_before_now() {
        let now = tokio::time::Instant::now();
        let at = |text| expiry_deadline(text, 1_795_687_200_000, now);
        assert_eq!(at("2026-11-26T10:01:00Z"), Some(now + std::time::Duration::from_secs(60)));
        assert_eq!(at("2026-11-26T10:00:00Z"), Some(now));
        assert_eq!(at("2026-11-26T09:00:00Z"), Some(now), "a time already past is now");
        assert_eq!(at("not a time"), None, "an unreadable time bounds nothing");
    }

    #[tokio::test(start_paused = true)]
    async fn the_session_deadline_reads_the_real_clock_when_core_sent_no_date() {
        let in_a_day = session_deadline("2099-01-01T00:00:00Z", None).expect("a readable time");
        assert!(in_a_day > tokio::time::Instant::now() + std::time::Duration::from_secs(86_400));
        assert_eq!(session_deadline("2020-01-01T00:00:00Z", None), Some(tokio::time::Instant::now()));
        assert_eq!(session_deadline("soon", None), None);
        assert_eq!(session_deadline("2020-01-01T00:00:00Z", Some("not a date")), Some(tokio::time::Instant::now()), "an unusable Date falls back to the local clock");
    }

    #[test]
    fn an_http_date_reads_as_unix_milliseconds_and_anything_else_as_none() {
        assert_eq!(http_date_ms("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(http_date_ms("Thu, 26 Nov 2026 10:00:00 GMT"), Some(1_795_687_200_000));
        assert_eq!(http_date_ms("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777_000));
        for text in ["", "Thu, 26 Nov 2026 10:00:00", "Thu, 26 Nov 2026 10:00:00 UTC", "Thu 26 Nov 2026 10:00:00 GMT", "Thu, 26 Foo 2026 10:00:00 GMT", "Thu, 32 Nov 2026 10:00:00 GMT", "Thu, 26 Nov 2026 25:00:00 GMT"] {
            assert_eq!(http_date_ms(text), None, "{text:?}");
        }
    }

    /// The deadline is measured on core's clock: a client clock hours off (either way) changes
    /// nothing as long as core sent its `Date`.
    #[test]
    fn a_client_clock_that_is_hours_off_does_not_move_the_deadline_when_core_sent_its_date() {
        let now = tokio::time::Instant::now();
        let core_date = Some("Thu, 26 Nov 2026 10:00:00 GMT");
        let honest = Some(now + std::time::Duration::from_secs(60));
        for local_ms in [1_795_687_200_000 + 5 * 3_600_000, 1_795_687_200_000 - 5 * 3_600_000, 0] {
            assert_eq!(session_deadline_at("2026-11-26T10:01:00Z", core_date, local_ms, now), honest, "local clock {local_ms}");
        }
        // Without a Date the local clock is all there is.
        assert_eq!(session_deadline_at("2026-11-26T10:01:00Z", None, 1_795_687_200_000 + 5 * 3_600_000, now), Some(now));
    }

    #[test]
    fn a_deadline_too_far_off_to_be_an_instant_bounds_nothing() {
        let now = tokio::time::Instant::now();
        assert_eq!(expiry_deadline("9999-12-31T23:59:59Z", i64::MIN, now), None);
        assert_eq!(expiry_deadline("0001-01-01T00:00:00Z", i64::MAX, now), Some(now));
    }

    const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);

    /// A wait that must end by the session's expiry: ten minutes on the paused clock make a wait
    /// that ignores the expiry fail the test instead of hanging it.
    async fn by_the_expiry<T>(wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(10 * MINUTE, wait).await.expect("the wait must end at the session's expiry")
    }

    /// A sender waiting for a recipient that never comes ends at the session's expiry, and
    /// not before. The clock is paused: the wait "takes" a minute and the test none.
    #[tokio::test(start_paused = true)]
    async fn a_sender_that_waits_for_a_recipient_ends_at_the_sessions_expiry() {
        let (_live, mut events) = live_events();
        let start = tokio::time::Instant::now();
        let err = by_the_expiry(await_ready(&mut events, true, Some(Expiry { at: start + MINUTE, met: false }))).await.unwrap_err();
        assert_eq!(err.to_string(), EXPIRED_BEFORE_RECIPIENT);
        assert_eq!(start.elapsed(), MINUTE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_recipient_that_waits_for_a_sender_ends_at_the_sessions_expiry() {
        let (_live, mut events) = live_events();
        let start = tokio::time::Instant::now();
        let err = by_the_expiry(await_offer(&mut events, true, Some(Expiry { at: start + MINUTE, met: false }))).await.unwrap_err();
        assert_eq!(err.to_string(), EXPIRED_BEFORE_SENDER);
        assert_eq!(start.elapsed(), MINUTE);
    }

    /// Recoverable codes do not shorten or extend the wait: it still ends at the expiry.
    #[tokio::test(start_paused = true)]
    async fn a_recoverable_code_during_the_wait_leaves_the_expiry_in_place() {
        let (live, mut events) = live_events();
        let start = tokio::time::Instant::now();
        live.error.send("peer_timeout".into()).unwrap();
        let err = by_the_expiry(await_ready(&mut events, true, Some(Expiry { at: start + MINUTE, met: false }))).await.unwrap_err();
        assert_eq!(err.to_string(), EXPIRED_BEFORE_RECIPIENT);
        assert_eq!(start.elapsed(), MINUTE);
        live.error.send("negotiation_timeout".into()).unwrap();
        let start = tokio::time::Instant::now();
        let err = by_the_expiry(await_offer(&mut events, true, Some(Expiry { at: start + MINUTE, met: false }))).await.unwrap_err();
        assert_eq!(err.to_string(), EXPIRED_BEFORE_SENDER);
        assert_eq!(start.elapsed(), MINUTE);
    }

    /// After a transfer had started (a manual retry), the sentence does not say nobody came.
    #[tokio::test(start_paused = true)]
    async fn a_wait_after_a_peer_has_been_met_says_only_that_the_session_expired() {
        let (_live, mut events) = live_events();
        let at = tokio::time::Instant::now() + MINUTE;
        let met = Some(Expiry { at, met: true });
        assert_eq!(by_the_expiry(await_ready(&mut events, true, met)).await.unwrap_err().to_string(), EXPIRED);
        assert_eq!(by_the_expiry(await_offer(&mut events, true, met)).await.unwrap_err().to_string(), EXPIRED);
    }

    /// Task 215: once rounds have failed, the expiry sentence says the connection could not be made.
    #[test]
    fn after_failed_rounds_the_expiry_sentences_say_a_connection_could_not_be_made() {
        let sender = after_failed_rounds(anyhow::anyhow!(EXPIRED_BEFORE_RECIPIENT), true);
        assert_eq!(sender.to_string(), "The session expired before a connection to the recipient could be made.");
        let recipient = after_failed_rounds(anyhow::anyhow!(EXPIRED_BEFORE_SENDER), true);
        assert_eq!(recipient.to_string(), "The session expired before a connection to the sender could be made.");
        // No failed round: unchanged. Other errors and the met sentence: unchanged.
        assert_eq!(after_failed_rounds(anyhow::anyhow!(EXPIRED_BEFORE_RECIPIENT), false).to_string(), EXPIRED_BEFORE_RECIPIENT);
        assert_eq!(after_failed_rounds(anyhow::anyhow!(EXPIRED), true).to_string(), EXPIRED);
        assert_eq!(after_failed_rounds(anyhow::anyhow!("socket closed"), true).to_string(), "socket closed");
    }

    /// An expiry that has already passed ends the wait at once.
    #[tokio::test(start_paused = true)]
    async fn a_session_that_has_already_expired_ends_the_wait_at_once() {
        let (_live, mut events) = live_events();
        let start = tokio::time::Instant::now();
        assert!(by_the_expiry(await_ready(&mut events, true, Some(Expiry { at: start, met: false }))).await.is_err());
        assert!(by_the_expiry(await_offer(&mut events, true, Some(Expiry { at: start, met: false }))).await.is_err());
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }

    /// The other end arriving, or core ending the session, ends the wait before the expiry.
    #[tokio::test(start_paused = true)]
    async fn the_other_peer_or_core_ending_the_session_ends_the_wait_before_the_expiry() {
        let (live, mut events) = live_events();
        let start = tokio::time::Instant::now();
        let until = Some(Expiry { at: start + MINUTE, met: false });
        live.error.send("session_unavailable".into()).unwrap();
        live.error.send("session_unavailable".into()).unwrap();
        assert_eq!(by_the_expiry(await_ready(&mut events, true, until)).await.unwrap_err().to_string(), crate::answers::SESSION_UNAVAILABLE);
        assert_eq!(by_the_expiry(await_offer(&mut events, true, until)).await.unwrap_err().to_string(), crate::answers::SESSION_UNAVAILABLE);
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);

        let (both_ready, _error, mut events) = make_events();
        both_ready.send(serde_json::json!({"generation": 1})).unwrap();
        assert!(by_the_expiry(await_ready(&mut events, true, until)).await.unwrap());
    }

    /// Without a session clock (`--local`) the wait has no end of its own.
    #[tokio::test(start_paused = true)]
    async fn a_wait_with_no_session_clock_is_unbounded() {
        let (_live, mut events) = live_events();
        let day = std::time::Duration::from_secs(86_400);
        assert!(tokio::time::timeout(day, await_ready(&mut events, true, None)).await.is_err());
        assert!(tokio::time::timeout(day, await_offer(&mut events, true, None)).await.is_err());
        assert!(tokio::time::timeout(day, await_local_start(&mut events)).await.is_err());
    }

    // ── what a `--local` sender opens with (task 128) ────────────────────────

    /// The `p2p:metadata` sender and the `p2p:offer` sender of `live_events`
    /// (see the order of `keep` there: joined, both-ready, offer, answer, ice,
    /// metadata).
    fn local_senders(
        live: Live,
    ) -> (
        mpsc::UnboundedSender<serde_json::Value>,
        mpsc::UnboundedSender<serde_json::Value>,
        Live,
    ) {
        let Live { error, mut _keep } = live;
        let metadata = _keep.remove(5).downcast::<mpsc::UnboundedSender<serde_json::Value>>().unwrap();
        let offer = _keep.remove(2).downcast::<mpsc::UnboundedSender<serde_json::Value>>().unwrap();
        (*metadata, *offer, Live { error, _keep })
    }

    #[tokio::test]
    async fn a_local_sender_that_announces_a_single_payload_data_port_starts_a_tcp_receive() {
        let (live, mut events) = live_events();
        let (metadata, _offer, _live) = local_senders(live);
        // Metadata that is neither announcement is not ours to act on.
        metadata.send(serde_json::json!({"type": "metadata", "contentType": "file"})).unwrap();
        let announcement = crate::commands::local_tcp::announce("127.0.0.1", 4001);
        metadata.send(announcement.clone()).unwrap();
        assert_eq!(soon(await_local_start(&mut events)).await.unwrap(), LocalStart::SingleOverTcp(announcement));
    }

    #[tokio::test]
    async fn a_local_sender_that_announces_a_sync_data_port_starts_a_sync_receive() {
        let (live, mut events) = live_events();
        let (metadata, _offer, _live) = local_senders(live);
        let announcement = crate::commands::sync_tcp::announce("127.0.0.1", 4002);
        metadata.send(announcement.clone()).unwrap();
        assert_eq!(soon(await_local_start(&mut events)).await.unwrap(), LocalStart::SyncOverTcp(announcement));
    }

    #[tokio::test]
    async fn a_local_sender_that_offers_webrtc_ends_the_recipient_with_the_update_sentence() {
        let (live, mut events) = live_events();
        let (_metadata, offer, _live) = local_senders(live);
        offer.send(serde_json::json!({"sdp": "v=0"})).unwrap();
        assert_eq!(soon(await_local_start(&mut events)).await.unwrap(), LocalStart::Offer);
    }

    #[tokio::test]
    async fn a_local_wait_ends_with_an_error_when_the_relay_socket_closes() {
        let (live, mut events) = live_events();
        let (metadata, offer, _live) = local_senders(live);
        drop(metadata);
        let err = soon(await_local_start(&mut events)).await.unwrap_err();
        assert_eq!(err.to_string(), "socket closed before the sender started");

        // With the metadata channel still open, a closed offer channel ends it too.
        let (live, mut events) = live_events();
        let (_metadata, offer_tx, _live) = local_senders(live);
        drop(offer_tx);
        let err = soon(await_local_start(&mut events)).await.unwrap_err();
        assert_eq!(err.to_string(), "socket closed before offer");
        drop(offer);
    }

    #[tokio::test]
    async fn a_local_wait_goes_on_through_a_recoverable_signalling_code() {
        let (live, mut events) = live_events();
        live.error.send("peer_timeout".into()).unwrap();
        let (metadata, _offer, _live) = local_senders(live);
        let announcement = crate::commands::local_tcp::announce("127.0.0.1", 4003);
        metadata.send(announcement.clone()).unwrap();
        assert_eq!(soon(await_local_start(&mut events)).await.unwrap(), LocalStart::SingleOverTcp(announcement));
    }

    #[tokio::test(start_paused = true)]
    async fn await_answer_reports_a_locked_session_with_its_own_message() {
        let (_answer_tx, _ice_tx, err_tx, mut events) = make_answer_events();
        err_tx.send("session_locked".to_string()).unwrap();
        let sink = FakeSink::default();
        let err = await_answer_inner(&sink, &mut events, retry::ANSWER_TIMEOUT_SECS)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), crate::answers::SESSION_CLOSED);
    }

    // ── the retry wait for an offer reads terminal codes (fix pass 1, F2) ────

    #[tokio::test]
    async fn offer_retry_wait_stops_on_a_terminal_code() {
        let (live, mut events) = live_events();
        live.error.send("session_unavailable".into()).unwrap();
        let err = soon(await_offer(&mut events, false, None)).await.unwrap_err();
        assert_eq!(err.to_string(), crate::answers::SESSION_UNAVAILABLE);

        live.error.send("session_locked".into()).unwrap();
        let err = soon(await_offer(&mut events, false, None)).await.unwrap_err();
        assert_eq!(err.to_string(), crate::answers::SESSION_CLOSED);
    }

    #[tokio::test(start_paused = true)]
    async fn offer_retry_wait_keeps_waiting_through_a_recoverable_code_and_returns_the_offer() {
        // A recoverable code does not mean "no offer yet": returning at once on it would
        // discard the sender's fresh offer after a resume (a `negotiation_timeout` may be
        // queued from before the drop). A recoverable code is not an answer.
        let (live, mut events) = live_events();
        live.error.send("negotiation_timeout".into()).unwrap();
        let Live { error, mut _keep } = live;
        let offer_tx = _keep.remove(2).downcast::<mpsc::UnboundedSender<serde_json::Value>>().unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            offer_tx.send(serde_json::json!({"sdp": "fresh"})).unwrap();
        });
        assert_eq!(await_offer(&mut events, false, None).await.unwrap(), Some(serde_json::json!({"sdp": "fresh"})));
        drop(error);
    }

    #[tokio::test(start_paused = true)]
    async fn offer_retry_wait_stays_inside_one_deadline_however_many_recoverable_codes_arrive() {
        let (live, mut events) = live_events();
        let started = tokio::time::Instant::now();
        let error = live.error.clone();
        tokio::spawn(async move {
            for secs in [2, 3, 4] {   // at 2 s, 5 s and 9 s
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                let _ = error.send("negotiation_timeout".into());
            }
        });
        assert_eq!(await_offer(&mut events, false, None).await.unwrap(), None);
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(retry::PEER_TIMEOUT_SECS));
        drop(live);
    }

    #[tokio::test]
    async fn offer_retry_wait_with_a_closed_error_channel_is_no_offer() {
        let (live, mut events) = live_events();
        let Live { error, _keep } = live;
        drop(error);
        assert_eq!(soon(await_offer(&mut events, false, None)).await.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn offer_retry_wait_times_out_without_an_offer() {
        let (_live, mut events) = live_events();
        assert_eq!(await_offer(&mut events, false, None).await.unwrap(), None);
    }

    #[tokio::test]
    async fn offer_retry_wait_returns_an_offer_that_is_already_there() {
        let (live, mut events) = live_events();
        let Live { error, mut _keep } = live;
        let _ = error;
        // The offer sender is the third kept sender (see `live_events`).
        let offer_tx = _keep.remove(2).downcast::<mpsc::UnboundedSender<serde_json::Value>>().unwrap();
        offer_tx.send(serde_json::json!({"sdp": "x"})).unwrap();
        assert_eq!(soon(await_offer(&mut events, false, None)).await.unwrap(), Some(serde_json::json!({"sdp": "x"})));
    }
    // ── the channel wait reports what failed (task 172) ──────────────────────

    /// A peer whose event loop is gone: it never says anything and refuses every candidate with
    /// the loop's own error.
    struct GoneLoop;

    impl CandidateSink for GoneLoop {
        async fn add_ice_candidate(&self, _payload: Value) -> Result<()> {
            Err(anyhow::anyhow!("event loop closed"))
        }
    }

    impl ChannelEvents for GoneLoop {
        async fn next_event(&mut self) -> Option<LoopEvent> {
            std::future::pending().await
        }
    }

    impl AnswerSink for GoneLoop {
        async fn handle_answer(&self, _sdp: Value) -> Result<()> {
            Err(anyhow::anyhow!("event loop closed"))
        }
    }

    /// A live peer that opens its channel once it has taken `wanted` candidates, and keeps them.
    struct OpensAfter {
        wanted: usize,
        taken: std::sync::Mutex<Vec<Value>>,
    }

    impl CandidateSink for OpensAfter {
        async fn add_ice_candidate(&self, payload: Value) -> Result<()> {
            self.taken.lock().unwrap().push(payload);
            Ok(())
        }
    }

    impl ChannelEvents for OpensAfter {
        async fn next_event(&mut self) -> Option<LoopEvent> {
            if self.taken.lock().unwrap().len() >= self.wanted {
                return Some(LoopEvent::ChannelOpen);
            }
            std::future::pending().await
        }
    }

    fn captured_lines_with(text: &str) -> usize {
        crate::commands::log::take_captured().iter().filter(|l| l.contains(text)).count()
    }

    #[tokio::test(start_paused = true)]
    async fn a_sender_wait_whose_loop_is_gone_logs_the_true_error_and_counts_as_a_failed_round() {
        let (_answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        ice_tx.send(serde_json::json!({"candidate": "x"})).unwrap();
        let _ = crate::commands::log::take_captured();
        let opened = await_sender_channel_inner(&mut GoneLoop, &mut events, retry::CHANNEL_TIMEOUT_SECS).await.unwrap();
        assert_eq!(opened, false, "not an error: the round failed, and the retry flow counts it");
        assert_eq!(captured_lines_with("WebRTC error: event loop closed"), 1, "the log says what happened");
    }

    #[tokio::test(start_paused = true)]
    async fn a_receiver_wait_whose_loop_is_gone_logs_the_true_error_and_counts_as_a_failed_round() {
        let (_answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        ice_tx.send(serde_json::json!({"candidate": "x"})).unwrap();
        let _ = crate::commands::log::take_captured();
        let opened = await_receiver_channel_inner(&mut GoneLoop, &mut events, retry::CHANNEL_TIMEOUT_SECS).await.unwrap();
        assert_eq!(opened, false);
        assert_eq!(captured_lines_with("WebRTC error: event loop closed"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sender_wait_relays_every_candidate_of_a_burst_in_order_and_ends_open() {
        let (_answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        for i in 0..10 {
            ice_tx.send(serde_json::json!({"candidate": i})).unwrap();
        }
        let mut peer = OpensAfter { wanted: 10, taken: Default::default() };
        let opened = await_sender_channel_inner(&mut peer, &mut events, retry::CHANNEL_TIMEOUT_SECS).await.unwrap();
        assert_eq!(opened, true);
        let taken: Vec<i64> = peer.taken.lock().unwrap().iter().map(|c| c["candidate"].as_i64().unwrap()).collect();
        assert_eq!(taken, (0..10).collect::<Vec<i64>>(), "all ten, in arrival order");
    }

    #[tokio::test(start_paused = true)]
    async fn a_receiver_wait_relays_every_candidate_of_a_burst_in_order_and_ends_open() {
        let (_answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        for i in 0..10 {
            ice_tx.send(serde_json::json!({"candidate": i})).unwrap();
        }
        let mut peer = OpensAfter { wanted: 10, taken: Default::default() };
        assert_eq!(await_receiver_channel_inner(&mut peer, &mut events, retry::CHANNEL_TIMEOUT_SECS).await.unwrap(), true);
        assert_eq!(peer.taken.lock().unwrap().len(), 10);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sender_wait_for_a_channel_that_never_opens_times_out_as_a_failed_round_without_an_error_line() {
        let (_answer_tx, _ice_tx, _err_tx, mut events) = make_answer_events();
        let _ = crate::commands::log::take_captured();
        let mut peer = OpensAfter { wanted: 1, taken: Default::default() };
        assert_eq!(await_sender_channel_inner(&mut peer, &mut events, retry::CHANNEL_TIMEOUT_SECS).await.unwrap(), false);
        assert_eq!(captured_lines_with("WebRTC error"), 0, "running out of time is not an error of the loop");
    }

    // ── fix pass 1: a closed candidate stream, the answer's hand-over, late candidates ──

    /// The signalling socket is gone: no candidate will ever come. The wait ends at once as a
    /// failed round (the same poll), not by spinning on a closed queue until its timeout.
    #[tokio::test]
    async fn a_sender_wait_whose_candidate_stream_is_closed_ends_at_once_as_a_failed_round() {
        use futures_util::FutureExt;
        let (_answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        drop(ice_tx);
        let _ = crate::commands::log::take_captured();
        let mut peer = OpensAfter { wanted: 1, taken: Default::default() };
        let opened = await_sender_channel_inner(&mut peer, &mut events, retry::CHANNEL_TIMEOUT_SECS)
            .now_or_never()
            .expect("a closed candidate stream ends the wait in the first poll")
            .unwrap();
        assert_eq!(opened, false);
        assert_eq!(captured_lines_with("signalling closed while the channel was opening"), 1);
    }

    #[tokio::test]
    async fn a_receiver_wait_whose_candidate_stream_is_closed_ends_at_once_as_a_failed_round() {
        use futures_util::FutureExt;
        let (_answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        drop(ice_tx);
        let _ = crate::commands::log::take_captured();
        let mut peer = OpensAfter { wanted: 1, taken: Default::default() };
        let opened = await_receiver_channel_inner(&mut peer, &mut events, retry::CHANNEL_TIMEOUT_SECS)
            .now_or_never()
            .expect("a closed candidate stream ends the wait in the first poll")
            .unwrap();
        assert_eq!(opened, false);
        assert_eq!(captured_lines_with("signalling closed while the channel was opening"), 1);
    }

    /// A loop that is gone when the answer is handed over: logged, and a failed round (`Ok(false)`),
    /// not an error that would end the whole transfer.
    #[tokio::test(start_paused = true)]
    async fn an_answer_for_a_gone_loop_is_logged_and_is_a_failed_round() {
        let (answer_tx, _ice_tx, _err_tx, mut events) = make_answer_events();
        answer_tx.send(serde_json::json!({"type": "answer", "sdp": "v=0"})).unwrap();
        let _ = crate::commands::log::take_captured();
        let answered = await_answer_inner(&GoneLoop, &mut events, retry::ANSWER_TIMEOUT_SECS).await.unwrap();
        assert_eq!(answered, false);
        assert_eq!(captured_lines_with("WebRTC error: event loop closed"), 1);
    }

    /// The same for a candidate that arrives before the answer.
    #[tokio::test(start_paused = true)]
    async fn a_candidate_for_a_gone_loop_while_waiting_for_the_answer_is_logged_and_is_a_failed_round() {
        let (_answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        ice_tx.send(serde_json::json!({"candidate": "x"})).unwrap();
        let _ = crate::commands::log::take_captured();
        let answered = await_answer_inner(&GoneLoop, &mut events, retry::ANSWER_TIMEOUT_SECS).await.unwrap();
        assert_eq!(answered, false);
        assert_eq!(captured_lines_with("WebRTC error: event loop closed"), 1);
    }

    /// With a real peer whose loop has ended: the retrying caller reads `Ok(false)`; the caller with
    /// no round to retry (`--sync --p2p`) ends with the loop's own words, as it always did.
    #[tokio::test]
    async fn a_real_peer_whose_loop_ended_is_a_failed_round_for_one_caller_and_the_old_sentence_for_the_other() {
        // (A connection takes one answer, so each caller gets a peer of its own.)
        let retrying = SenderPeer::new(vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        let once = SenderPeer::new(vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        retrying.abandon();
        once.abandon();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (answer_tx, _ice_tx, _err_tx, mut events) = make_answer_events();
        answer_tx.send(serde_json::json!({"type": "answer", "sdp": "v=0"})).unwrap();
        assert_eq!(await_answer_or_gone(&retrying, &mut events).await.unwrap(), false);
        answer_tx.send(serde_json::json!({"type": "answer", "sdp": "v=0"})).unwrap();
        assert_eq!(await_answer(&once, &mut events).await.unwrap_err().to_string(), "event loop closed");
    }

    /// A drain takes at most one batch, so a flood that never ends cannot keep a pass from the data.
    #[test]
    fn late_candidates_are_dropped_a_bounded_batch_at_a_time() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        for i in 0..1000 {
            tx.send(serde_json::json!({"candidate": i})).unwrap();
        }
        assert_eq!(drop_late_candidates(&mut rx), LATE_CANDIDATE_BATCH);
        assert_eq!(rx.len(), 1000 - LATE_CANDIDATE_BATCH, "the rest waits for the next pass");
        while drop_late_candidates(&mut rx) > 0 {}
        assert_eq!(rx.len(), 0);
        assert_eq!(drop_late_candidates(&mut rx), 0, "an empty queue drops nothing");
    }

    /// The arm's own handling: a candidate is dropped and the arm stays; a closed queue shuts it.
    #[test]
    fn a_late_candidate_is_dropped_and_a_closed_queue_is_not_asked_again() {
        let mut open = true;
        late_candidate_arrived(Some(serde_json::json!({})), &mut open);
        assert!(open);
        late_candidate_arrived(None, &mut open);
        assert!(!open);
    }

    /// `await_answer` for the caller with no round to retry: a signalling error while waiting is
    /// its error (not "event loop closed"), as it always was.
    #[tokio::test]
    async fn await_answer_for_the_caller_with_no_round_to_retry_still_reports_a_signalling_error() {
        let peer = SenderPeer::new(vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        let (_answer_tx, _ice_tx, err_tx, mut events) = make_answer_events();
        err_tx.send("session_deleted".to_string()).unwrap();
        let err = await_answer(&peer, &mut events).await.unwrap_err();
        assert!(err.to_string().contains("session_deleted"), "{err}");
        peer.abandon();
    }

    /// A candidate relayed to a REAL receiver peer (the production type behind
    /// `await_receiver_channel`): taken by its loop, no error, and the round, whose sender never
    /// answers, runs out its (shortened) wait.
    #[tokio::test]
    async fn a_candidate_relayed_to_a_real_receiver_peer_is_taken_and_a_silent_sender_times_the_wait_out() {
        let sender = SenderPeer::new(vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        let mut receiver = ReceiverPeer::from_offer(sender.offer_sdp_json(), vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        let (_answer_tx, ice_tx, _err_tx, mut events) = make_answer_events();
        ice_tx.send(serde_json::json!({"candidate": "candidate:1 1 udp 2113937151 192.0.2.1 40001 typ host"})).unwrap();
        let _ = crate::commands::log::take_captured();
        assert_eq!(await_receiver_channel_inner(&mut receiver, &mut events, 1).await.unwrap(), false);
        assert_eq!(captured_lines_with("WebRTC error"), 0, "the loop took the candidate; running out of time is not an error");
        assert!(events.ice.try_recv().is_err(), "the candidate was taken from the stream");
        receiver.abandon();
        sender.abandon();
    }
}
