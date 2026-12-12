//! Test-only stand-in for core's HTTP routes and `/p2p` signaling namespace
//! (task 095): it records what the CLI sends on `POST /p2p/sessions` and on
//! `p2p:join`, answers each join from a script (by join number), and can answer
//! `p2p:offer`, drop the first socket, relay between two peers, and tell the
//! joined sockets the session is locked. That is what lets every online join
//! site, the re-join paths and a whole transfer run without a real server.
//!
//! Faithful to core where it matters (task 087): `session_locked` is only ever
//! delivered to sockets already in the room, never as the answer to a join; a
//! join to a session that has ended is answered `session_unavailable`.
//!
//! Where it differs from real core (task 103; read before trusting a result):
//! - it relays the `p2p:complete` payload exactly as received and announces
//!   `p2p:both-completed` on any complete; core since task 104 relays only
//!   `{role}` (the role it recorded at join) and announces both-completed only
//!   on a recipient's (or both sides') complete;
//! - it accepts any proof and any join count the script allows, and has no
//!   per-IP limit, no state machine and no session timeouts;
//! - it relays every handled event to the other peer only with `with_relay`;
//! - `p2p:deleted` goes to every joined socket whoever asks;
//! - it records everything a socket sends (`signals`), which core does not.
//!
//! Nothing here is compiled outside `cargo test`.

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::Path;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use socketioxide::extract::{Data, Event, SocketRef};
use socketioxide::SocketIo;

/// Events to emit to the joining socket for the n-th join (1-based).
pub type JoinScript = Arc<dyn Fn(usize) -> Vec<(&'static str, Value)> + Send + Sync>;

/// The name of the join event (this file is one of those allowed to spell it,
/// see `answers::tests::every_call_of_the_control_join_is_on_the_list`).
pub const JOIN_EVENT: &str = "p2p:join";

/// One event as a socket sent it: which socket, the event name, every argument.
#[derive(Clone)]
pub struct Signal {
    pub socket: String,
    pub event: String,
    pub args: Vec<Value>,
}

/// What the fake core does. Built with [`Script::new`] and the `with_*` methods.
pub struct Script {
    on_join: JoinScript,
    on_offer: Vec<(&'static str, Value)>,
    drop_first_after_ms: Option<u64>,
    relay: bool,
    code_on: Option<(&'static str, &'static str)>,
    /// With `code_on`: say it the first time only.
    code_once: bool,
    peer_gone_on: Option<(&'static str, u64)>,
    peer_gone_to_both: bool,
    rejoin_events: Vec<(u64, &'static str, Value)>,
    wrong_password: Option<u32>,
    proof_metadata: Option<Value>,
    drop_first: Option<&'static str>,
    session_clock: Option<(i64, u64)>,
    ice_flood: Option<(&'static str, usize, bool)>,
    held_until_released: Option<&'static str>,
}

impl Script {
    /// Answer the n-th join with `on_join(n)`.
    pub fn new(on_join: impl Fn(usize) -> Vec<(&'static str, Value)> + Send + Sync + 'static) -> Script {
        Script { on_join: Arc::new(on_join), on_offer: vec![], drop_first_after_ms: None, relay: false, code_on: None, code_once: false, peer_gone_on: None, peer_gone_to_both: false, rejoin_events: vec![], wrong_password: None, proof_metadata: None, drop_first: None, session_clock: None, ice_flood: None, held_until_released: None }
    }

    /// Answer the recipient's HTTP `verify` with core's wrong-password 401, `attempts_left`
    /// attempts left (by default it answers 201 to any proof).
    pub fn with_wrong_password(mut self, attempts_left: u32) -> Script {
        self.wrong_password = Some(attempts_left);
        self
    }

    /// Serve this as the session's `proofMetadata` at `GET /p2p/sessions/:id`
    /// instead of what the sender created it with (task 156: a test of the
    /// recipient's fence serves parameters no honest sender would).
    pub fn with_proof_metadata(mut self, metadata: Value) -> Script {
        self.proof_metadata = Some(metadata);
        self
    }

    /// Emit these events to the sender when it offers.
    pub fn with_offer_answer(mut self, events: Vec<(&'static str, Value)>) -> Script {
        self.on_offer = events;
        self
    }

    /// Disconnect the first socket this long after its join, so the CLI's next
    /// re-join finds a dead socket.
    pub fn with_first_socket_dropped_after(mut self, ms: u64) -> Script {
        self.drop_first_after_ms = Some(ms);
        self
    }

    /// Relay offer, answer, ICE, metadata, ack and the rest between two peers
    /// (like a real room), and announce both-ready when both roles have joined.
    pub fn with_relay(mut self) -> Script {
        self.relay = true;
        self
    }

    /// Tell every joined socket the session is locked when this event arrives.
    pub fn with_lock_when(self, event: &'static str) -> Script {
        self.with_code_when(event, "session_locked")
    }

    /// Send every joined socket `p2p:error` with this code when this event arrives
    /// (e.g. core's `negotiation_timeout`, which it sends to both rooms 15 s after
    /// an offer when no `p2p:progress` has arrived; the CLI recipient sends it, so a run
    /// that wants the code scripts it).
    pub fn with_code_when(mut self, event: &'static str, code: &'static str) -> Script {
        self.code_on = Some((event, code));
        self
    }

    /// As [`Script::with_code_when`], but only the first time the event arrives: a word that is said
    /// once, so what a peer kept of it is the only witness afterwards (task 185).
    pub fn with_code_once_when(mut self, event: &'static str, code: &'static str) -> Script {
        self.code_on = Some((event, code));
        self.code_once = true;
        self
    }

    /// The first time this event arrives, tell the socket that sent it, `ms`
    /// later, that its peer disconnected (once).
    pub fn with_peer_gone_after(mut self, event: &'static str, ms: u64) -> Script {
        self.peer_gone_on = Some((event, ms));
        self
    }

    /// Do not relay the first `event` to the other peer (a lost message, once). Needs
    /// `with_relay`.
    pub fn with_first_dropped(mut self, event: &'static str) -> Script {
        self.drop_first = Some(event);
        self
    }

    /// The first time this event arrives, send the socket that sent it `count` ICE candidates (a
    /// peer that floods, as one can: core relays whatever it is sent). Task 172.
    pub fn with_ice_flood_to_the_sender_of(mut self, event: &'static str, count: usize) -> Script {
        self.ice_flood = Some((event, count, false));
        self
    }

    /// As [`Script::with_ice_flood_to_the_sender_of`], but the flood goes to the other peer in the
    /// room (the one the event is relayed to).
    pub fn with_ice_flood_to_the_peer_of(mut self, event: &'static str, count: usize) -> Script {
        self.ice_flood = Some((event, count, true));
        self
    }

    /// Every `event` core is sent is lost (not relayed) until [`FakeCore::release`] is called: a
    /// peer's request that gets no answer, for as long as a test needs the transfer to wait (it is
    /// the test, not a timer, that ends the wait). Needs `with_relay`. Task 172.
    pub fn with_lost_until_released(mut self, event: &'static str) -> Script {
        self.held_until_released = Some(event);
        self
    }

    /// Core's clock runs `offset_ms` ahead of the real one (it may be hours off, either
    /// way), the session ends `lifetime_secs` after "now" on that clock, and core says
    /// both: `expiresAt` in the create and lookup answers, and the `Date` header of the
    /// answer. Without it a session expires in 2099 and `Date` is the real time.
    pub fn with_session_clock(mut self, offset_ms: i64, lifetime_secs: u64) -> Script {
        self.session_clock = Some((offset_ms, lifetime_secs));
        self
    }

    /// With [`Script::with_peer_gone_after`]: tell BOTH sockets in the room, not only
    /// the one that sent the event, that their peer disconnected (what a real core
    /// does when a transfer's channel drops), so both re-join and the sender makes
    /// a fresh offer: a resume that completes.
    pub fn with_peer_gone_reaching_both(mut self) -> Script {
        self.peer_gone_to_both = true;
        self
    }

    /// Send a recipient that RE-joins these events, each `ms` after its join
    /// (what a real core and a real sender do around a resume: a recoverable
    /// code, then the sender's fresh offer).
    pub fn with_events_to_a_rejoining_recipient(mut self, events: Vec<(u64, &'static str, Value)>) -> Script {
        self.rejoin_events = events;
        self
    }
}

/// A running fake core. `created` holds the bodies of `POST /p2p/sessions`,
/// `joins` the payloads of `p2p:join`, in arrival order. `signals` holds EVERY
/// event any socket sent, whatever its name and however many arguments it had,
/// in arrival order (task 103: the control-plane wire tap).
pub struct FakeCore {
    pub url: String,
    pub created: Arc<Mutex<Vec<Value>>>,
    pub joins: Arc<Mutex<Vec<Value>>>,
    /// The bodies of `POST /p2p/sessions/:id/verify`, in arrival order.
    pub verifies: Arc<Mutex<Vec<Value>>>,
    pub signals: Arc<Mutex<Vec<Signal>>>,
    /// When each join arrived, in the same order as `joins`.
    pub join_times: Arc<Mutex<Vec<std::time::Instant>>>,
    /// How many error messages the `with_code_when` trigger has sent.
    pub codes_sent: Arc<AtomicUsize>,
    /// How many `p2p:answer` events peers have sent.
    pub answers: Arc<AtomicUsize>,
    /// How many candidates in the documentation address range (192.0.2.0/24, what the flood tests
    /// send) core handed to a socket's send buffer: relayed from a peer or flooded by
    /// `with_ice_flood_*`. Each one reaches the socket's owner (the buffer is not dropped).
    pub flood_delivered: Arc<AtomicUsize>,
    /// How many of those core's emit refused (a socket's 128-message buffer was full): they are
    /// lost, as a real core's would be, and a test must count only `flood_delivered`.
    pub flood_refused: Arc<AtomicUsize>,
    released: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl FakeCore {
    /// End the loss `with_lost_until_released` started: what arrives from now on is relayed.
    pub fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
    }
}

/// Count one emit of `event` with `payload`: a candidate in the documentation address range is a
/// flood candidate (delivered, or refused by a full send buffer).
fn count_flood_emit(event: &str, payload: &Value, sent: bool, delivered: &AtomicUsize, refused: &AtomicUsize) {
    if event == "p2p:ice" && payload["candidate"].as_str().is_some_and(|c| c.contains(" 192.0.2.")) {
        (if sent { delivered } else { refused }).fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for FakeCore {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// The joined/both-ready answer to a first join of the sender.
pub fn joined() -> (&'static str, Value) {
    ("p2p:joined", json!({"state": "JOINED", "lastChunkOffset": 0}))
}

/// What core answers a join to a session that has ended.
pub fn unavailable() -> (&'static str, Value) {
    ("p2p:error", json!({"code": "session_unavailable"}))
}

/// What a socket already in the room receives when the session is locked.
pub fn locked() -> (&'static str, Value) {
    ("p2p:error", json!({"code": "session_locked"}))
}

/// The `Date` header (a list of at most one header; empty leaves the server's own) and the
/// `expiresAt` of an answer, on core's clock (see [`Script::with_session_clock`]).
fn core_time(clock: Option<(i64, u64)>) -> (axum::http::HeaderMap, String) {
    let mut headers = axum::http::HeaderMap::new();
    let Some((offset_ms, lifetime_secs)) = clock else {
        return (headers, "2099-01-01T00:00:00Z".to_owned());
    };
    let real_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    let now_secs = (real_ms + offset_ms).div_euclid(1000);
    headers.insert(axum::http::header::DATE, civil(now_secs, true).parse().unwrap());
    (headers, civil(now_secs + lifetime_secs as i64, false))
}

/// A Unix time in seconds as an HTTP date (`Thu, 26 Nov 2026 10:00:00 GMT`) or as RFC 3339.
fn civil(secs: i64, http: bool) -> String {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (h, m, s) = (rest / 3600, rest % 3600 / 60, rest % 60);
    if http {
        const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        format!("{}, {day:02} {} {year} {h:02}:{m:02}:{s:02} GMT", DAYS[days.rem_euclid(7) as usize], MONTHS[month as usize - 1])
    } else {
        format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
    }
}

/// Start a fake core on an ephemeral loopback port.
pub async fn start(session_id: &'static str, script: Script) -> FakeCore {
    let created: Arc<Mutex<Vec<Value>>> = Arc::default();
    let joins: Arc<Mutex<Vec<Value>>> = Arc::default();
    let verifies: Arc<Mutex<Vec<Value>>> = Arc::default();
    let signals: Arc<Mutex<Vec<Signal>>> = Arc::default();
    let room: Arc<Mutex<Vec<SocketRef>>> = Arc::default();
    let roles: Arc<Mutex<Vec<String>>> = Arc::default();
    let counter = Arc::new(AtomicUsize::new(0));
    let codes_sent = Arc::new(AtomicUsize::new(0));
    let answers = Arc::new(AtomicUsize::new(0));
    let peer_gone_done = Arc::new(AtomicBool::new(false));
    let drop_first_done = Arc::new(AtomicBool::new(false));
    let flood_done = Arc::new(AtomicBool::new(false));
    let flood_delivered = Arc::new(AtomicUsize::new(0));
    let flood_refused = Arc::new(AtomicUsize::new(0));
    let released = Arc::new(AtomicBool::new(false));
    let code_said = Arc::new(AtomicBool::new(false));
    let Script { on_join, on_offer, drop_first_after_ms, relay, code_on, code_once, peer_gone_on, peer_gone_to_both, rejoin_events, wrong_password, proof_metadata, drop_first, session_clock, ice_flood, held_until_released } = script;

    // A loaded test machine can starve a peer's single-threaded runtime (debug
    // PBKDF2 runs for seconds); a long ping timeout keeps the fake core from
    // closing a healthy socket because a pong came late.
    let (layer, io) = SocketIo::builder()
        .ping_interval(std::time::Duration::from_secs(120))
        .ping_timeout(std::time::Duration::from_secs(600))
        .build_layer();
    let recorded_joins = joins.clone();
    let ns_signals = signals.clone();
    let join_times: Arc<Mutex<Vec<std::time::Instant>>> = Arc::default();
    let recorded_times = join_times.clone();
    let ns_codes = codes_sent.clone();
    let ns_answers = answers.clone();
    let ns_delivered = flood_delivered.clone();
    let ns_refused = flood_refused.clone();
    let ns_released = released.clone();
    io.ns("/p2p", move |socket: SocketRef| {
        let recorded_joins = recorded_joins.clone();
        let signals = ns_signals.clone();
        let recorded_times = recorded_times.clone();
        let on_join = on_join.clone();
        let counter = counter.clone();
        let room = room.clone();
        let roles = roles.clone();
        let on_offer = on_offer.clone();
        let codes_sent = ns_codes.clone();
        let answers = ns_answers.clone();
        let peer_gone_done = peer_gone_done.clone();
        let rejoin_events = rejoin_events.clone();

        socket.on("p2p:join", {
            let room = room.clone();
            let signals = signals.clone();
            move |socket: SocketRef, Data(AllArgs(args)): Data<AllArgs>| {
                let payload = record(&signals, &socket, JOIN_EVENT, args);
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                let role = payload["role"].as_str().unwrap_or("").to_owned();
                recorded_joins.lock().unwrap().push(payload);
                recorded_times.lock().unwrap().push(std::time::Instant::now());
                let answer = on_join(n);
                // A refused join (an error answer) does not put the socket in the room.
                let refused = answer.iter().any(|(event, _)| *event == "p2p:error");
                for (event, body) in &answer {
                    let _ = socket.emit(*event, body);
                }
                if !refused {
                    let mut members = room.lock().unwrap();
                    if !members.iter().any(|m| m.id == socket.id) {
                        members.push(socket.clone());
                    }
                    roles.lock().unwrap().push(role.clone());
                }
                let times_this_role_joined = roles.lock().unwrap().iter().filter(|r| **r == role).count();
                let both = {
                    let roles = roles.lock().unwrap();
                    relay && roles.iter().any(|r| r == "sender") && roles.iter().any(|r| r == "recipient")
                };
                let to_all = room.lock().unwrap().clone();
                if role == "recipient" && times_this_role_joined >= 2 {
                    for (ms, event, body) in rejoin_events.clone() {
                        let to = socket.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                            let _ = to.emit(event, &body);
                        });
                    }
                }
                async move {
                    if both {
                        for s in &to_all {
                            let _ = s.emit("p2p:both-ready", &json!({"generation": 1}));
                        }
                    }
                    if n == 1 {
                        if let Some(ms) = drop_first_after_ms {
                            tokio::spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                                let _ = socket.disconnect();
                            });
                        }
                    }
                }
            }
        });

        // The scripted answer to an offer (the sender's channel never opens).
        socket.on("p2p:offer", {
            let room = room.clone();
            let signals = signals.clone();
            let codes_sent = codes_sent.clone();
            let code_said = code_said.clone();
            move |socket: SocketRef, Data(AllArgs(args)): Data<AllArgs>| {
                let payload = record(&signals, &socket, "p2p:offer", args);
                for (event, body) in &on_offer {
                    let _ = socket.emit(*event, body);
                }
                // Core refusing the offer (task 215): `with_code_when("p2p:offer", ..)` tells every joined socket.
                if let Some((trigger, code)) = code_on {
                    if trigger == "p2p:offer" && !(code_once && code_said.swap(true, Ordering::SeqCst)) {
                        for s in room.lock().unwrap().iter() {
                            let _ = s.emit("p2p:error", &json!({"code": code}));
                            codes_sent.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
                let others = others_of(&room, &socket);
                async move {
                    if relay {
                        for s in &others {
                            let _ = s.emit("p2p:offer", &payload);
                        }
                    }
                }
            }
        });

        // Everything else is relayed to the other peer (only with `with_relay`),
        // and the lock event, if any, is told to every joined socket first.
        for event in ["p2p:answer", "p2p:ice", "p2p:metadata", "p2p:progress", "p2p:request", "p2p:dc-status", "p2p:ack"] {
            let room = room.clone();
            let codes_sent = codes_sent.clone();
            let code_said = code_said.clone();
            let answers = answers.clone();
            let peer_gone_done = peer_gone_done.clone();
            let drop_first_done = drop_first_done.clone();
            let flood_done = flood_done.clone();
            let flood_delivered = ns_delivered.clone();
            let flood_refused = ns_refused.clone();
            let released = ns_released.clone();
            let signals = signals.clone();
            socket.on(event, move |socket: SocketRef, Data(AllArgs(args)): Data<AllArgs>| {
                let payload = record(&signals, &socket, event, args);
                if event == "p2p:answer" {
                    answers.fetch_add(1, Ordering::SeqCst);
                }
                if let Some((trigger, code)) = code_on {
                    if trigger == event && !(code_once && code_said.swap(true, Ordering::SeqCst)) {
                        for s in room.lock().unwrap().iter() {
                            let _ = s.emit("p2p:error", &json!({"code": code}));
                            codes_sent.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
                if let Some((trigger, count, to_peer)) = ice_flood {
                    if trigger == event && !flood_done.swap(true, Ordering::SeqCst) {
                        let targets = if to_peer { others_of(&room, &socket) } else { vec![socket.clone()] };
                        let (delivered, refused) = (flood_delivered.clone(), flood_refused.clone());
                        tokio::spawn(async move {
                            for i in 0..count {
                                let candidate = json!({
                                    "candidate": format!("candidate:{i} 1 udp 2113937151 192.0.2.{} {} typ host", 1 + i % 250, 40000 + i % 20000),
                                    "sdpMid": "0",
                                    "sdpMLineIndex": 0,
                                });
                                for to in &targets {
                                    let sent = to.emit("p2p:ice", &candidate).is_ok();
                                    count_flood_emit("p2p:ice", &candidate, sent, &delivered, &refused);
                                }
                                // The socket's own send buffer holds 128: let it empty, or the
                                // rest of the flood would be refused here, not delivered.
                                if i % 64 == 63 {
                                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                                }
                            }
                        });
                    }
                }
                if let Some((trigger, ms)) = peer_gone_on {
                    if trigger == event && !peer_gone_done.swap(true, Ordering::SeqCst) {
                        let to = socket.clone();
                        let everyone = if peer_gone_to_both { room.lock().unwrap().clone() } else { vec![] };
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                            let _ = to.emit("p2p:peer-disconnected", &json!({"role": "sender"}));
                            for other in everyone.iter().filter(|s| s.id != to.id) {
                                let _ = other.emit("p2p:peer-disconnected", &json!({"role": "recipient"}));
                            }
                        });
                    }
                }
                let others = others_of(&room, &socket);
                // A message core loses, once.
                let lost = (drop_first == Some(event) && !drop_first_done.swap(true, Ordering::SeqCst))
                    || (held_until_released == Some(event) && !released.load(Ordering::SeqCst));
                let (delivered, refused) = (flood_delivered.clone(), flood_refused.clone());
                async move {
                    if relay && !lost {
                        for s in &others {
                            let sent = s.emit(event, &payload).is_ok();
                            count_flood_emit(event, &payload, sent, &delivered, &refused);
                        }
                    }
                }
            });
        }
        socket.on("p2p:complete", {
            let room = room.clone();
            let signals = signals.clone();
            move |socket: SocketRef, Data(AllArgs(args)): Data<AllArgs>| {
                let payload = record(&signals, &socket, "p2p:complete", args);
                let others = others_of(&room, &socket);
                let all = room.lock().unwrap().clone();
                async move {
                    for s in &others {
                        let _ = s.emit("p2p:complete", &payload);
                    }
                    for s in &all {
                        let _ = s.emit("p2p:both-completed", &json!({}));
                    }
                }
            }
        });
        socket.on("p2p:delete", {
            let room = room.clone();
            let signals = signals.clone();
            move |socket: SocketRef, Data(AllArgs(args)): Data<AllArgs>| {
                record(&signals, &socket, "p2p:delete", args);
                let all = room.lock().unwrap().clone();
                async move {
                    for s in &all {
                        let _ = s.emit("p2p:deleted", &json!({}));
                    }
                }
            }
        });
        // Anything the fake does not handle (an event name it has never heard of)
        // is still recorded, with all its arguments.
        socket.on_fallback({
            let signals = signals.clone();
            move |socket: SocketRef, Event(event): Event, Data(AllArgs(args)): Data<AllArgs>| {
                record(&signals, &socket, &event, args);
                async {}
            }
        });
        async {}
    });

    let recorded_creates = created.clone();
    let app = Router::new()
        .route(
            "/p2p/sessions",
            post(move |Json(body): Json<Value>| async move {
                recorded_creates.lock().unwrap().push(body);
                let (date, expires_at) = core_time(session_clock);
                (
                    date,
                    Json(json!({
                        "sessionId": session_id,
                        // Core may show an ID grouped in its link; the CLI strips it.
                        "shareUrl": format!("http://core.test/p2p/{}", grouped(session_id)),
                        "expiresAt": expires_at,
                        "status": "waiting",
                    })),
                )
            }),
        )
        .route(
            "/p2p/sessions/{id}",
            get({
                let created = created.clone();
                move |Path(id): Path<String>| {
                    let served = proof_metadata.clone();
                    let created = created.clone();
                    async move {
                        // What core serves before the password: the parameters the
                        // sender stored (a recipient with no sender in the test gets
                        // the fixed vector's).
                        let stored = created.lock().unwrap().last().map(|body| body["proofMetadata"].clone());
                        let metadata = served.or(stored).unwrap_or_else(default_proof_metadata);
                        let (date, expires_at) = core_time(session_clock);
                        (
                            date,
                            Json(json!({
                                "sessionId": id,
                                "status": "waiting",
                                "expiresAt": expires_at,
                                "proofMetadata": metadata,
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/p2p/sessions/{id}/verify",
            post({
                let verifies = verifies.clone();
                move |Json(body): Json<Value>| {
                    let verifies = verifies.clone();
                    async move {
                    verifies.lock().unwrap().push(body);
                    match wrong_password {
                        Some(attempts_left) => {
                            (StatusCode::UNAUTHORIZED, Json(json!({"code": "wrong_password", "attemptsLeft": attempts_left})))
                        }
                        // Like the doc above says, any proof is accepted: a test of a
                        // sender that sealed under another password needs the recipient
                        // past `verify`. The bodies are recorded in `verifies`.
                        None => (StatusCode::CREATED, Json(json!({}))),
                    }
                    }
                }
            }),
        )
        .route("/p2p/ice-servers", get(|| async { Json(json!([])) }))
        .layer(layer);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    // Spawned as a bare future: it never finishes (the drop aborts it), so no
    // statement may follow the serve call.
    let handle = tokio::spawn(axum::serve(listener, app).into_future());

    FakeCore { url: format!("http://{addr}"), created, joins, verifies, signals, join_times, codes_sent, answers, flood_delivered, flood_refused, released, handle }
}

/// Every argument of an event. `Data<Value>` would take the first only, and
/// socketioxide gives a sequence type only the first argument too; a tuple-shaped
/// request is what makes it hand over all of them.
struct AllArgs(Vec<Value>);

/// Collects every element of the sequence it is handed.
struct Collect;

impl<'de> serde::de::Visitor<'de> for Collect {
    type Value = AllArgs;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("the arguments of an event")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<AllArgs, A::Error> {
        let mut all = Vec::new();
        while let Some(arg) = seq.next_element::<Value>()? {
            all.push(arg);
        }
        Ok(AllArgs(all))
    }
}

impl<'de> serde::Deserialize<'de> for AllArgs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_tuple(0, Collect)
    }
}

/// The parameters served for a session no sender created: the design vector's
/// salt (bytes 0 to 15), 250,000 iterations, PBKDF2.
fn default_proof_metadata() -> Value {
    json!({"salt": "AAECAwQFBgcICQoLDA0ODw==", "iterations": 250_000, "kdf": "PBKDF2"})
}

/// A 6-character session ID as core still groups it in its links (`k7m-9xq`).
fn grouped(id: &str) -> String {
    format!("{}-{}", &id[..3], &id[3..])
}

/// Record one received event with every argument; returns its first argument
/// (what the fake's handlers act on; `null` when there was none).
fn record(signals: &Arc<Mutex<Vec<Signal>>>, socket: &SocketRef, event: &str, args: Vec<Value>) -> Value {
    let first = args.first().cloned().unwrap_or(Value::Null);
    signals.lock().unwrap().push(Signal { socket: socket.id.to_string(), event: event.to_owned(), args });
    first
}

/// The joined sockets other than `me`.
fn others_of(room: &Arc<Mutex<Vec<SocketRef>>>, me: &SocketRef) -> Vec<SocketRef> {
    room.lock().unwrap().iter().filter(|s| s.id != me.id).cloned().collect()
}

#[cfg(test)]
mod tests {
    /// A flood candidate (documentation address range) is counted as delivered or refused by what
    /// the emit said; no other event, and no real candidate, is counted.
    #[test]
    fn flood_candidates_are_counted_as_delivered_or_refused_and_nothing_else_is() {
        let (delivered, refused) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let flood = json!({"candidate": "candidate:1 1 udp 2113937151 192.0.2.7 40001 typ host"});
        let real = json!({"candidate": "candidate:1 1 udp 2113937151 127.0.0.1 40001 typ host"});
        count_flood_emit("p2p:ice", &flood, true, &delivered, &refused);
        count_flood_emit("p2p:ice", &flood, true, &delivered, &refused);
        count_flood_emit("p2p:ice", &flood, false, &delivered, &refused);
        count_flood_emit("p2p:ice", &real, true, &delivered, &refused);
        count_flood_emit("p2p:offer", &flood, true, &delivered, &refused);
        assert_eq!((delivered.load(Ordering::SeqCst), refused.load(Ordering::SeqCst)), (2, 1));
    }

    #[test]
    fn the_core_clock_writes_http_dates_and_rfc3339_times() {
        assert_eq!(civil(0, true), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(civil(1_795_687_200, true), "Thu, 26 Nov 2026 10:00:00 GMT");
        assert_eq!(civil(1_795_687_200, false), "2026-11-26T10:00:00Z");
        assert_eq!(civil(-1, false), "1969-12-31T23:59:59Z");
        let (headers, expires_at) = core_time(Some((0, 60)));
        assert!(headers.contains_key(axum::http::header::DATE));
        assert!(expires_at.ends_with('Z') && expires_at.starts_with("20"), "{expires_at}");
        assert_eq!(core_time(None).1, "2099-01-01T00:00:00Z");
    }

    use super::*;
    use crate::commands::display::take_captured;
    use crate::commands::get::{self, ExtractOpts};
    use crate::commands::share;
    use crate::crypto::sha256_hex;
    use crate::answers::{RATE_LIMITED, SESSION_CLOSED, SESSION_UNAVAILABLE};
    use crate::webrtc::{SenderPeer, SessionMode};
    use std::time::Duration;

    /// No flow may hang `cargo test`: a regression must fail, not wait. A real
    /// transfer between two peers gets 300 s (a loaded machine is slow).
    async fn within<T>(fut: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(300), fut)
            .await
            .expect("the flow must finish: a hang is the failure")
    }

    /// A scripted, non-transfer flow finishes in about 12 s (a channel wait and
    /// a back-off): 60 s, so a regression fails fast.
    async fn quickly<T>(fut: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(60), fut)
            .await
            .expect("the scripted flow must finish within 60 s: a hang is the failure")
    }

    /// Wait until the sender has created its session.
    async fn session_exists(core: &FakeCore) {
        while core.created.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Run the recipient of a real transfer: it starts once the session exists.
    async fn recipient_transfer(core: &FakeCore, input: &str, dest: Option<String>) -> anyhow::Result<()> {
        within(async {
            session_exists(core).await;
            get::run(input, Some("secret".to_owned()), &mut String::new, dest, Some(core.url.clone()), false, ExtractOpts::default(), &mut logger()).await
        })
        .await
    }

    async fn sender_transfer(core: &FakeCore, mode_flag: &str, content: &str) -> anyhow::Result<()> {
        within(share::run(content, "secret", "p2p", mode_flag, Some(core.url.clone()), None, true, false, &mut logger())).await
    }

    /// Wait until `done()` holds, polling.
    async fn until(done: impl Fn() -> bool) {
        while !done() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The proof of "secret" a recipient derives for a session no sender created:
    /// the fake serves the design vector's salt and count, and the proof is
    /// computed here with the crates, not with the code under test.
    fn recipient_proof() -> Value {
        json!(crate::share_proof::independent::proof("secret", "AAECAwQFBgcICQoLDA0ODw==", 250_000))
    }

    /// The proof a create body must carry, computed from the metadata it states.
    fn sender_proof(created: &Value) -> Value {
        json!(crate::share_proof::independent::proof_of_body("secret", created))
    }

    /// Every spelling of the unsalted proof of before task 156, `sha256_hex("secret")`, that a
    /// request body could hold: lower and upper hex, and base64 of the raw digest.
    fn old_proof_spellings() -> Vec<String> {
        use base64::Engine;
        let hex = sha256_hex("secret");
        let raw: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut all = vec![hex.clone(), hex.to_uppercase()];
        for engine in [&base64::engine::general_purpose::STANDARD, &base64::engine::general_purpose::STANDARD_NO_PAD, &base64::engine::general_purpose::URL_SAFE, &base64::engine::general_purpose::URL_SAFE_NO_PAD] {
            all.push(engine.encode(&raw));
            all.push(engine.encode(hex.as_bytes()));
        }
        all
    }

    fn assert_old_proof_nowhere(core: &FakeCore) {
        let everything = format!(
            "{:?}{:?}{:?}{:?}",
            core.created.lock().unwrap(),
            core.joins.lock().unwrap(),
            core.verifies.lock().unwrap(),
            core.signals.lock().unwrap().iter().map(|s| s.args.clone()).collect::<Vec<_>>()
        );
        for spelling in old_proof_spellings() {
            assert!(!everything.contains(&spelling), "the unsalted proof ({spelling}) reached core");
        }
    }

    thread_local! {
        static LOGGED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// The `log` callback the flows take: it records what `get` prints as the
    /// result. `a_relayed_text_arrives_through_the_session` asserts it.
    fn logger() -> impl FnMut(&str) {
        |s: &str| LOGGED.with(|l| l.borrow_mut().push(s.to_owned()))
    }

    async fn recipient(core: &FakeCore, input: &str) -> anyhow::Result<()> {
        quickly(get::run(input, Some("secret".to_owned()), &mut String::new, None, Some(core.url.clone()), false, ExtractOpts::default(), &mut logger())).await
    }

    async fn sender(core: &FakeCore, mode_flag: &str, content: &str) -> anyhow::Result<()> {
        quickly(share::run(content, "secret", "p2p", mode_flag, Some(core.url.clone()), None, true, false, &mut logger())).await
    }

    // ── the recorder (task 103) ──────────────────────────────────────────

    #[tokio::test]
    async fn the_recorder_keeps_unknown_events_and_every_argument() {
        use nullseal_socketio::client::WsTransport;
        use nullseal_socketio::transport::TungsteniteWs;
        let core = start("k7m9xq", Script::new(|_| vec![joined()])).await;
        let ws_url = format!("{}/socket.io/?EIO=4&transport=websocket", core.url.replace("http://", "ws://"));
        let mut ws = TungsteniteWs::connect(&ws_url).await.unwrap();
        ws.send("40/p2p,".to_owned()).await.unwrap();
        // The engine's open frame (and now and then a ping) come before the namespace
        // acknowledgement; events sent earlier would be lost.
        loop {
            if ws.recv().await.unwrap().starts_with("40/p2p,") {
                break;
            }
        }
        ws.send(format!(r#"42/p2p,["{JOIN_EVENT}",{{"sessionId":"k7m9xq","role":"sender"}}]"#)).await.unwrap();
        ws.send(r#"42/p2p,["p2p:integrity",{"checksum":"x"},{"size":5098}]"#.to_owned()).await.unwrap();
        ws.send(r#"42/p2p,["p2p:ack",{"through":1},"extra"]"#.to_owned()).await.unwrap();
        ws.send(r#"42/p2p,["p2p:no-arguments"]"#.to_owned()).await.unwrap();
        within(until(|| core.signals.lock().unwrap().len() == 4)).await;

        let seen: Vec<(String, Vec<Value>)> =
            core.signals.lock().unwrap().iter().map(|s| (s.event.clone(), s.args.clone())).collect();
        assert_eq!(
            seen,
            vec![
                (JOIN_EVENT.to_owned(), vec![json!({"sessionId": "k7m9xq", "role": "sender"})]),
                ("p2p:integrity".to_owned(), vec![json!({"checksum": "x"}), json!({"size": 5098})]),
                ("p2p:ack".to_owned(), vec![json!({"through": 1}), json!("extra")]),
                ("p2p:no-arguments".to_owned(), vec![]),
            ]
        );
        let sockets: std::collections::HashSet<String> = core.signals.lock().unwrap().iter().map(|s| s.socket.clone()).collect();
        assert_eq!(sockets.len(), 1, "one socket sent all four");
    }

    /// A sequence of `items` good elements, then either the end or a failure.
    struct Sequence {
        items: u32,
        then_fail: bool,
    }

    impl<'de> serde::de::SeqAccess<'de> for Sequence {
        type Error = serde::de::value::Error;
        fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
            if self.items > 0 {
                self.items -= 1;
                return seed.deserialize(serde::de::value::U32Deserializer::<Self::Error>::new(7)).map(Some);
            }
            if self.then_fail {
                return Err(serde::de::Error::custom("broken element"));
            }
            Ok(None)
        }
    }

    #[test]
    fn the_argument_collector_names_what_it_expects() {
        assert_eq!((&Collect as &dyn serde::de::Expected).to_string(), "the arguments of an event");
    }

    #[test]
    fn the_argument_collector_keeps_every_element() {
        let all = serde::de::Visitor::visit_seq(Collect, Sequence { items: 3, then_fail: false }).ok().unwrap();
        assert_eq!(all.0, vec![json!(7), json!(7), json!(7)]);
    }

    #[test]
    fn the_argument_collector_passes_on_an_error_from_the_sequence() {
        let err = serde::de::Visitor::visit_seq(Collect, Sequence { items: 1, then_fail: true }).err().expect("the error comes through");
        assert!(err.to_string().contains("broken element"));
    }

    // ── first joins: recipient ───────────────────────────────────────────

    #[tokio::test]
    async fn recipient_join_to_an_ended_session_says_so_and_carries_the_proof() {
        let core = start("k7m9xq", Script::new(|_| vec![unavailable()])).await;

        // The typed form: upper case with a space instead of the dash.
        let err = recipient(&core, "K7M 9XQ").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);

        let joins = core.joins.lock().unwrap();
        assert_eq!(joins.len(), 1);
        assert_eq!(joins[0]["sessionId"], "k7m9xq", "the typed code reaches core normalised");
        assert_eq!(joins[0]["role"], "recipient");
        assert_eq!(joins[0]["proof"], recipient_proof());
        drop(joins);
        assert_old_proof_nowhere(&core);
    }

    /// Task 153: the password is checked by core at `verify` (and the sender's proof
    /// at its join); no proof is exchanged on the DataChannel. A recipient with the
    /// wrong password is refused here, with core's sentence, before it joins the
    /// room, for a `--p2p` single payload and a `--sync --p2p` session alike (both
    /// are `get <code>`; the mode only shows in the sender's later `metadata`).
    #[tokio::test]
    async fn a_recipient_with_the_wrong_password_is_refused_with_cores_sentence_before_it_joins() {
        // The script is the one every other test uses; its join answer is never asked for.
        let core = start("k7m9xq", Script::new(joined_only).with_wrong_password(2)).await;

        let err = recipient(&core, "k7m-9xq").await.unwrap_err();
        assert_eq!(err.to_string(), "Wrong password. 2 attempt(s) left.");
        assert!(core.joins.lock().unwrap().is_empty(), "it never reached the room");
    }

    /// Task 156: the recipient derives the proof from the session's own salt and
    /// iteration count (here not the default's), uses it for verify and for join,
    /// and the unsalted proof is nowhere.
    #[tokio::test]
    async fn a_recipient_derives_the_proof_from_the_sessions_salt_and_iteration_count() {
        use base64::Engine;
        let salt = base64::engine::general_purpose::STANDARD.encode((16u8..32).collect::<Vec<u8>>());
        let metadata = json!({"salt": salt, "iterations": 250_001, "kdf": "PBKDF2"});
        let core = start("k7m9xq", Script::new(|_| vec![unavailable()]).with_proof_metadata(metadata)).await;

        let err = recipient(&core, "k7m-9xq").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);

        let expected = json!(crate::share_proof::independent::proof("secret", &salt, 250_001));
        assert_ne!(expected, recipient_proof(), "another salt and count, another proof");
        assert_eq!(*core.verifies.lock().unwrap(), vec![json!({"proof": expected})]);
        assert_eq!(core.joins.lock().unwrap()[0]["proof"], expected);
        assert_old_proof_nowhere(&core);
    }

    /// Task 156: parameters the build refuses end in an error that is not a
    /// wrong-password answer, before any verify request or join.
    #[tokio::test]
    async fn a_recipient_refuses_bad_proof_parameters_before_any_verify_or_join() {
        let good_salt = "AAECAwQFBgcICQoLDA0ODw==";
        for (what, metadata) in [
            ("another kdf", json!({"salt": good_salt, "iterations": 250_000, "kdf": "scrypt"})),
            ("too few iterations", json!({"salt": good_salt, "iterations": 1_000, "kdf": "PBKDF2"})),
            ("a count that is not a number this build runs", json!({"salt": good_salt, "iterations": 1.5, "kdf": "PBKDF2"})),
            ("a short salt", json!({"salt": "AAEC", "iterations": 250_000, "kdf": "PBKDF2"})),
            ("a salt that is not base64", json!({"salt": "!!!!", "iterations": 250_000, "kdf": "PBKDF2"})),
        ] {
            let core = start("k7m9xq", Script::new(joined_only).with_proof_metadata(metadata)).await;
            let err = recipient(&core, "k7m-9xq").await.unwrap_err().to_string();
            assert!(!err.to_lowercase().contains("wrong password"), "{what}: {err}");
            assert!(err.starts_with("Refusing to"), "{what}: {err}");
            assert!(core.verifies.lock().unwrap().is_empty(), "{what}: no verify request");
            assert!(core.joins.lock().unwrap().is_empty(), "{what}: no join");
        }
    }

    #[tokio::test]
    async fn recipient_in_the_room_stops_when_the_session_is_locked() {
        // Core tells a socket already in the room; the join itself succeeded.
        let core = start("k7m9xq", Script::new(|_| vec![joined(), locked()])).await;

        let err = recipient(&core, "k7m-9xq").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);
        assert_eq!(core.joins.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn recipient_rate_limited_join_is_terminal_not_a_hang() {
        let core = start("k7m9xq", Script::new(|_| vec![("p2p:error", json!({"code": "rate_limited"}))])).await;

        let err = recipient(&core, "k7m-9xq").await.unwrap_err();
        assert_eq!(err.to_string(), RATE_LIMITED);
    }

    // ── first joins: p2p sender ──────────────────────────────────────────

    #[tokio::test]
    async fn p2p_sender_creates_a_session_and_joins_with_the_proof() {
        let core = start("k7m9xq", Script::new(|_| vec![joined(), locked()])).await;

        let err = sender(&core, "txt", "hello").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);

        let created = core.created.lock().unwrap();
        assert_eq!(created.len(), 1);
        assert!(created[0].get("gated").is_none(), "the create carries only the proof and the mode");
        assert_eq!(created[0]["mode"], "p2p");
        assert_eq!(created[0]["passwordProof"], sender_proof(&created[0]));
        let mut keys: Vec<&String> = created[0].as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["mode", "passwordProof", "proofMetadata"], "exactly the proof, its parameters and the mode");
        assert_eq!(created[0]["proofMetadata"]["kdf"], "PBKDF2");
        assert_eq!(created[0]["proofMetadata"]["iterations"], 250_000);

        let joins = core.joins.lock().unwrap();
        assert_eq!(joins.len(), 1);
        assert_eq!(joins[0]["sessionId"], "k7m9xq");
        assert_eq!(joins[0]["role"], "sender");
        assert_eq!(joins[0]["proof"], sender_proof(&created[0]));
        drop((created, joins));
        assert_old_proof_nowhere(&core);
    }

    #[tokio::test]
    async fn p2p_sender_first_join_refusals_are_terminal() {
        let core = start("k7m9xq", Script::new(|_| vec![("p2p:error", json!({"code": "rate_limited"}))])).await;
        assert_eq!(sender(&core, "txt", "hello").await.unwrap_err().to_string(), RATE_LIMITED);

        let core = start("k7m9xq", Script::new(|_| vec![unavailable()])).await;
        assert_eq!(sender(&core, "txt", "hello").await.unwrap_err().to_string(), SESSION_UNAVAILABLE);
    }

    // ── first joins: sync sender ─────────────────────────────────────────

    fn folder() -> tempfile::TempDir {
        // Not `tempdir()`: its names start with a dot, which a recipient refuses (task 158).
        let dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        dir
    }

    #[tokio::test]
    async fn sync_sender_creates_a_sync_session_and_joins_with_the_proof() {
        let dir = folder();
        let core = start("k7m9xq", Script::new(|_| vec![joined(), locked()])).await;

        let err = sender(&core, "sync", dir.path().to_str().unwrap()).await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);

        let created = core.created.lock().unwrap();
        assert!(created[0].get("gated").is_none(), "the create carries only the proof and the mode");
        assert_eq!(created[0]["mode"], "sync");
        assert_eq!(created[0]["passwordProof"], sender_proof(&created[0]));

        let joins = core.joins.lock().unwrap();
        assert_eq!(joins.len(), 1);
        assert_eq!(joins[0]["role"], "sender");
        assert_eq!(joins[0]["proof"], sender_proof(&created[0]));
        drop((created, joins));
        assert_old_proof_nowhere(&core);
    }

    #[tokio::test]
    async fn sync_sender_refused_at_the_first_join_stops_with_a_sentence() {
        let dir = folder();
        let core = start("k7m9xq", Script::new(|_| vec![unavailable()])).await;

        let err = sender(&core, "sync", dir.path().to_str().unwrap()).await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);
        assert_eq!(core.joins.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn sync_sender_stops_with_the_session_sentence_when_a_lock_arrived_while_the_channel_was_opening() {
        // The sync sender makes a single attempt; the lock reached its socket
        // while the channel was opening: it ends with the session sentence, not "DataChannel open failed."
        let dir = folder();
        let mut answer = bogus_answer();
        answer.push(locked());
        let core = start(
            "k7m9xq",
            Script::new(|_| vec![joined(), ("p2p:both-ready", json!({"generation": 1}))]).with_offer_answer(answer),
        )
        .await;

        let err = sender(&core, "sync", dir.path().to_str().unwrap()).await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);
    }

    /// The `--sync --p2p` sender's first wait ends at the session's expiry too (task 163): core's
    /// clock is 5 hours ahead and the session lasts 4 seconds on it.
    #[tokio::test]
    async fn a_sync_sender_that_waits_for_a_recipient_ends_when_the_session_expires_on_cores_clock() {
        let dir = folder();
        let core = start("k7m9xq", Script::new(|_| vec![joined()]).with_session_clock(5 * 3_600_000, 4)).await;

        let err = tokio::time::timeout(Duration::from_secs(120), sender(&core, "sync", dir.path().to_str().unwrap()))
            .await
            .expect("the wait ends at the session's expiry, not hours later")
            .unwrap_err();
        assert_eq!(err.to_string(), crate::commands::p2p_stages::EXPIRED_BEFORE_RECIPIENT);
    }

    #[tokio::test]
    async fn sync_sender_whose_channel_never_opens_still_says_so_when_no_code_arrived() {
        let dir = folder();
        let core = start(
            "k7m9xq",
            Script::new(|_| vec![joined(), ("p2p:both-ready", json!({"generation": 1}))]).with_offer_answer(bogus_answer()),
        )
        .await;

        let err = sender(&core, "sync", dir.path().to_str().unwrap()).await.unwrap_err();
        assert_eq!(err.to_string(), "DataChannel open failed.");
    }

    /// A genuine failure, unchanged by task 172: the recipient's answer never connects, so the
    /// channel wait runs out; the sender prints the same retry line as before and the peer it gave
    /// up is closed at once (its loop ended), not left answering ICE checks. Real time: one
    /// channel wait of 10 s and the 1 second back-off.
    #[tokio::test(flavor = "current_thread")]
    async fn a_round_whose_channel_never_opens_prints_the_unconnected_retry_line_and_closes_its_peer() {
        let core = start("k7m9xq", sender_script(vec![unavailable()])).await;
        let _ = crate::commands::log::take_captured();
        let _ = crate::webrtc::test_abandoned::take();

        let err = sender(&core, "txt", "hello").await.unwrap_err();

        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);
        // Task 215: no channel has ever opened, so the line counts attempts and names no limit.
        let lines = crate::commands::log::take_captured();
        assert!(!lines.iter().any(|l| l.contains("retrying")), "{lines:?}");
        let retries: Vec<&String> = lines.iter().filter(|l| l.contains("Could not connect")).collect();
        assert_eq!(
            retries,
            ["Could not connect to the recipient (attempt 1); still waiting until the session expires — channel open failed…"]
        );
        assert_eq!(crate::webrtc::test_abandoned::take(), 1, "the given-up round's peer was closed");
    }

    // ── re-joins: every branch sends the proof and waits properly ────────

    fn bogus_answer() -> Vec<(&'static str, Value)> {
        vec![("p2p:answer", json!({"sdp": {"type": "answer", "sdp": "not-an-sdp"}}))]
    }

    /// The sender gets `both-ready`, offers, is answered with an answer that
    /// never connects, so the channel wait times out and the re-join runs.
    fn sender_script(on_rejoin: Vec<(&'static str, Value)>) -> Script {
        Script::new(move |n| {
            if n == 1 {
                vec![joined(), ("p2p:both-ready", json!({"generation": 1}))]
            } else {
                on_rejoin.clone()
            }
        })
        .with_offer_answer(bogus_answer())
    }

    fn assert_rejoined_with_the_proof(core: &FakeCore, role: &str) {
        // The first join and exactly one re-join, both with role, code and proof.
        let seen: Vec<(Value, Value, Value)> = core
            .joins
            .lock()
            .unwrap()
            .iter()
            .map(|j| (j["role"].clone(), j["sessionId"].clone(), j["proof"].clone()))
            .collect();
        // A test with a sender has the session its create made; one without has the default.
        let expected = match core.created.lock().unwrap().first() {
            Some(created) => sender_proof(created),
            None => recipient_proof(),
        };
        let each = (json!(role), json!("k7m9xq"), expected);
        assert_eq!(seen, vec![each.clone(), each]);
        assert_old_proof_nowhere(core);
    }

    #[tokio::test]
    async fn sender_rejoin_on_a_live_socket_sends_the_proof_and_stops_on_an_ended_session() {
        let core = start("k7m9xq", sender_script(vec![unavailable()])).await;

        let err = sender(&core, "txt", "hello").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);
        assert_rejoined_with_the_proof(&core, "sender");
    }

    #[tokio::test]
    async fn sender_rejoin_on_a_dead_socket_sends_the_proof_and_stops_on_an_ended_session() {
        let script = sender_script(vec![unavailable()]).with_first_socket_dropped_after(3000);
        let core = start("k7m9xq", script).await;

        let err = sender(&core, "txt", "hello").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);
        assert_rejoined_with_the_proof(&core, "sender");
    }

    #[tokio::test]
    async fn sender_stops_instead_of_rejoining_when_a_lock_arrived_during_negotiation() {
        // The lock reaches the sender's socket while the channel is still opening;
        // a drain that threw it away would re-join into a closed session.
        let mut answer = bogus_answer();
        answer.push(locked());
        let script = Script::new(|_| vec![joined(), ("p2p:both-ready", json!({"generation": 1}))])
            .with_offer_answer(answer);
        let core = start("k7m9xq", script).await;

        let err = sender(&core, "txt", "hello").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);
        assert_eq!(core.joins.lock().unwrap().len(), 1, "no re-join into a closed session");
    }

    /// A real offer that nobody completes: the recipient builds its peer, answers,
    /// and its channel never opens, so the re-join runs.
    async fn real_offer() -> (SenderPeer, Value) {
        let offerer = SenderPeer::new(vec![], None, SessionMode::Online).await.unwrap();
        let offer = json!({ "sdp": offerer.offer_sdp_json() });
        (offerer, offer)
    }

    fn recipient_script(offer: Value, on_rejoin: Vec<(&'static str, Value)>) -> Script {
        Script::new(move |n| {
            if n == 1 { vec![joined(), ("p2p:offer", offer.clone())] } else { on_rejoin.clone() }
        })
    }

    #[tokio::test]
    async fn recipient_rejoin_on_a_live_socket_sends_the_proof_and_reads_a_terminal_code() {
        let (_offerer, offer) = real_offer().await;
        let core = start("k7m9xq", recipient_script(offer, vec![unavailable()])).await;

        let err = recipient(&core, "k7m-9xq").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);
        assert_rejoined_with_the_proof(&core, "recipient");
    }

    #[tokio::test]
    async fn recipient_rejoin_on_a_dead_socket_sends_the_proof_and_stops_on_an_ended_session() {
        let (_offerer, offer) = real_offer().await;
        let script = recipient_script(offer, vec![unavailable()]).with_first_socket_dropped_after(3000);
        let core = start("k7m9xq", script).await;

        let err = recipient(&core, "k7m-9xq").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);
        assert_rejoined_with_the_proof(&core, "recipient");
    }

    #[tokio::test]
    async fn recipient_reads_a_lock_after_a_channel_that_never_opened() {
        // The lock arrived while the channel was opening; the retry wait for the
        // next offer must act on it instead of running out its retries.
        let (_offerer, offer) = real_offer().await;
        let core = start(
            "k7m9xq",
            Script::new(move |_| vec![joined(), ("p2p:offer", offer.clone()), locked()]),
        )
        .await;

        let err = recipient(&core, "k7m-9xq").await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);
    }

    // ── a transfer in progress is not aborted by a lock (decision F4) ────

    /// The answer to every join: joined (shared by the relay script and the
    /// wrong-password test, whose join is never asked for).
    fn joined_only(_join: usize) -> Vec<(&'static str, Value)> {
        vec![joined()]
    }

    fn relay_script() -> Script {
        Script::new(joined_only).with_relay()
    }

    /// A file big enough that the recipient acknowledges chunks while it runs.
    fn big_file(len: u32) -> (tempfile::NamedTempFile, Vec<u8>) {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let src = tempfile::Builder::new().suffix(".txt").tempfile().unwrap();
        std::fs::write(src.path(), &payload).unwrap();
        (src, payload)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_lock_during_a_running_transfer_does_not_stop_it() {
        // Both peers proved the password before the channel opened; three wrong
        // guesses from a stranger must not be able to kill a running transfer.
        let core = start("k7m9xq", relay_script().with_lock_when("p2p:ack")).await;
        let (src, payload) = big_file(1_500_000);
        let dest = tempfile::tempdir().unwrap();

        let (sent, got) = tokio::join!(
            sender_transfer(&core, "file", src.path().to_str().unwrap()),
            recipient_transfer(&core, "k7m-9xq", Some(dest.path().to_str().unwrap().to_owned())),
        );
        sent.expect("the sender finishes");
        got.expect("the recipient finishes");
        let saved = std::fs::read(dest.path().join(src.path().file_name().unwrap())).unwrap();
        assert_eq!(saved, payload, "the whole file arrived");
        assert!(core.codes_sent.load(Ordering::SeqCst) >= 1, "the lock really was sent mid-transfer");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_relayed_text_arrives_through_the_session() {
        let core = start("k7m9xq", relay_script()).await;
        LOGGED.with(|l| l.borrow_mut().clear());

        let (sent, got) = tokio::join!(
            sender_transfer(&core, "txt", "hello by code"),
            recipient_transfer(&core, "K7M 9XQ", None),
        );
        sent.expect("the sender finishes");
        got.expect("the recipient finishes");
        assert_eq!(LOGGED.with(|l| l.borrow().clone()), ["hello by code"]);
    }

    // ── a resume after a drop (the recipient's offer RETRY wait) ─────────

    /// Poll `background` alongside `body` and return `body`'s output; whatever the
    /// background has not finished by then is dropped. (No spawn, no select arms:
    /// nothing runs after the background's last await.)
    async fn run_beside<T>(background: impl std::future::Future, body: impl std::future::Future<Output = T>) -> T {
        // A future must not be polled again after it has finished: once the
        // background is done it is dropped, and the body alone decides the outcome.
        let mut background = Some(Box::pin(background));
        let mut body = Box::pin(body);
        std::future::poll_fn(|cx| {
            // Keep the background only while it is still pending (no branch: the
            // same code runs whether it finished or not).
            background = background.take().and_then(|mut running| {
                let pending = running.as_mut().poll(cx).is_pending();
                pending.then_some(running)
            });
            body.as_mut().poll(cx)
        })
        .await
    }

    /// A real file sender (a plain call: it is dropped, not awaited to the end).
    fn sender_of_a_file(core: &FakeCore, src: &std::path::Path) -> impl std::future::Future<Output = anyhow::Result<()>> {
        sender_sealing_under(core, "file", src, "secret")
    }

    /// A real sender of `content` (a file, or a folder for "sync") whose password is `password`.
    fn sender_sealing_under(
        core: &FakeCore,
        mode_flag: &'static str,
        content: &std::path::Path,
        password: &'static str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> {
        let url = core.url.clone();
        let path = content.to_str().unwrap().to_owned();
        // Leaked (a few bytes per test) so the returned future owns no borrow, and
        // so it is a plain `share::run` future with no `async` block around it.
        let log: &'static mut dyn FnMut(&str) = Box::leak(Box::new(logger()));
        share::run(path, password, "p2p", mode_flag, Some(url), None, true, false, log)
    }

    /// The recipient of a real transfer, saving into a fresh directory.
    async fn recipient_of_a_file(core: &FakeCore, finished: &AtomicBool) -> anyhow::Result<()> {
        let dest = tempfile::tempdir().unwrap();
        let result = recipient_transfer(core, "k7m-9xq", Some(dest.path().to_str().unwrap().to_owned())).await;
        finished.store(true, Ordering::SeqCst);
        result
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_resume_answers_the_fresh_offer_although_a_recoverable_code_is_queued() {
        // Real core sends `negotiation_timeout` to both rooms when no
        // `p2p:progress` arrives within 15 s (the recipient now sends one, but a
        // stalled peer would not), and it sits unread while the channel
        // is open. After a drop the recipient must
        // keep waiting for the sender's one fresh offer — not read the stale code
        // as "no offer", re-join twice and discard the offer.
        let (_reofferer, reoffer) = real_offer().await;
        let core = start(
            "k7m9xq",
            relay_script()
                .with_code_when("p2p:ack", "negotiation_timeout")
                .with_peer_gone_after("p2p:ack", 200)
                .with_events_to_a_rejoining_recipient(vec![
                    (100, "p2p:error", json!({"code": "negotiation_timeout"})),
                    (300, "p2p:offer", reoffer),
                ]),
        )
        .await;
        let (src, _) = big_file(3_000_000);

        // The recipient must still be resuming (not finished, not failed) once it has
        // answered the fresh offer.
        let recipient_finished = AtomicBool::new(false);
        run_beside(
            futures_util::future::join(sender_of_a_file(&core, src.path()), recipient_of_a_file(&core, &recipient_finished)),
            within(until(|| core.answers.load(Ordering::SeqCst) >= 2)),
        )
        .await;
        assert!(!recipient_finished.load(Ordering::SeqCst));
        assert_eq!(core.answers.load(Ordering::SeqCst), 2, "the first answer and the answer to the fresh offer");
        let roles: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap().to_owned()).collect();
        assert_eq!(roles.iter().filter(|r| *r == "recipient").count(), 2, "one re-join, not two");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_resume_after_a_drop_stops_on_a_terminal_code_in_the_retry_wait() {
        // The channel opened once and dropped; the session has ended, so every
        // re-join is answered `session_unavailable`.
        let core = start(
            "k7m9xq",
            Script::new(|n| if n <= 2 { vec![joined()] } else { vec![unavailable()] })
                .with_relay()
                .with_peer_gone_after("p2p:ack", 200),
        )
        .await;
        let (src, _) = big_file(3_000_000);

        let err = run_beside(sender_of_a_file(&core, src.path()), recipient_of_a_file(&core, &AtomicBool::new(false)))
            .await
            .unwrap_err();
        let stopped_after = std::time::Instant::now();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);

        // The recipient stopped IN the offer wait that follows its first re-join
        // (sender join, recipient join, one re-join: three joins). Without that
        // arm the wait runs out its 10 s, and only the next re-join's drain
        // reports the same sentence: later, but still with three joins.
        let joined_at = core.join_times.lock().unwrap().clone();
        assert_eq!(joined_at.len(), 3, "sender, recipient, and exactly one re-join");
        assert!(
            stopped_after.duration_since(joined_at[2]) < Duration::from_secs(5),
            "the recipient must stop at once when the re-join is answered with a terminal code, not after the 10 s wait"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_lock_that_arrived_during_the_transfer_stops_a_resume_before_it_re_joins() {
        // The lock did not abort the transfer (decision F4), but a re-join is now
        // needed and the session is closed: stop, without joining a closed room.
        let core = start(
            "k7m9xq",
            relay_script().with_lock_when("p2p:ack").with_peer_gone_after("p2p:ack", 200),
        )
        .await;
        let (src, _) = big_file(3_000_000);

        let err = run_beside(sender_of_a_file(&core, src.path()), recipient_of_a_file(&core, &AtomicBool::new(false)))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);
        // Give a join that was sent just before the command stopped time to arrive.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let roles: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap().to_owned()).collect();
        assert_eq!(roles.iter().filter(|r| *r == "recipient").count(), 1, "the recipient never re-joined");
    }

    /// L2 (task 185): the lock is said ONCE, so what the recipient kept of it while its transfer loop
    /// read it is the only witness when the resume needs a re-join: it stops on the lock's sentence
    /// and never re-joins.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lock_said_once_during_the_transfer_still_stops_a_resume_before_it_re_joins() {
        let core = start(
            "k7m9xq",
            relay_script().with_code_once_when("p2p:ack", "session_locked").with_peer_gone_after("p2p:ack", 200),
        )
        .await;
        let (src, _) = big_file(3_000_000);

        let err = run_beside(sender_of_a_file(&core, src.path()), recipient_of_a_file(&core, &AtomicBool::new(false)))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);
        tokio::time::sleep(Duration::from_millis(700)).await;
        let roles: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap().to_owned()).collect();
        assert_eq!(roles.iter().filter(|r| *r == "recipient").count(), 1, "the recipient never re-joined");
        let said = core.codes_sent.load(Ordering::SeqCst);
        assert!((1..=2).contains(&said), "the lock was said once (to each socket in the room): {said}");
    }

    /// Task 186: the single-payload sender is held by decision F4 as every other path is. A transfer
    /// longer than the window has the sender waiting for acks when the lock arrives; it must go on.
    #[test]
    fn a_lock_during_a_transfer_longer_than_the_window_does_not_stop_the_sender() {
        // The body runs on a thread with an explicit 16 MiB stack: the two peers' futures are deep,
        // and the default test thread's stack was too close to their depth (task 186, fix pass 1).
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                    let _window = share::test_window(8);
                    let core = start("k7m9xq", relay_script().with_lock_when("p2p:ack")).await;
                    let (src, payload) = big_file(3_000_000);
                    let dest = tempfile::tempdir().unwrap();

                    let (sent, got) = tokio::join!(
                        sender_transfer(&core, "file", src.path().to_str().unwrap()),
                        recipient_transfer(&core, "k7m-9xq", Some(dest.path().to_str().unwrap().to_owned())),
                    );
                    sent.expect("the sender finishes");
                    got.expect("the recipient finishes");
                    let saved = std::fs::read(dest.path().join(src.path().file_name().unwrap())).unwrap();
                    assert_eq!(saved, payload, "the whole file arrived");
                    assert!(core.codes_sent.load(Ordering::SeqCst) >= 1, "the lock really was sent mid-transfer");
                });
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Task 186, R2: the lock is said once and the channel is lost: the sender kept it, so it stops
    /// on the lock's sentence and never re-joins.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lock_said_once_during_the_transfer_stops_the_sender_s_resume_before_it_re_joins() {
        let _window = share::test_window(8);
        let core = start(
            "k7m9xq",
            relay_script()
                .with_code_once_when("p2p:ack", "session_locked")
                .with_peer_gone_after("p2p:ack", 200)
                .with_peer_gone_reaching_both(),
        )
        .await;
        let (src, _) = big_file(3_000_000);

        let err = run_beside(recipient_of_a_file(&core, &AtomicBool::new(false)), sender_of_a_file(&core, src.path()))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);
        tokio::time::sleep(Duration::from_millis(700)).await;
        let roles: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap().to_owned()).collect();
        assert_eq!(roles.iter().filter(|r| *r == "sender").count(), 1, "the sender never re-joined");
    }

    /// Task 186, fix pass 1: a recoverable code (core's `negotiation_timeout`) read mid-transfer is
    /// stale news and is NOT kept: after the channel is lost the sender re-joins (a kept code would
    /// have stopped it before the join, as a lock does).
    #[tokio::test(flavor = "current_thread")]
    async fn a_recoverable_code_said_once_during_the_transfer_is_not_kept_and_the_sender_re_joins() {
        let _window = share::test_window(8);
        let core = start(
            "k7m9xq",
            relay_script()
                .with_code_once_when("p2p:ack", "negotiation_timeout")
                .with_peer_gone_after("p2p:ack", 200)
                .with_peer_gone_reaching_both(),
        )
        .await;
        let (src, _) = big_file(3_000_000);
        let sender_joins = || core.joins.lock().unwrap().iter().filter(|j| j["role"] == "sender").count();

        let ended = run_beside(
            futures_util::future::join(sender_of_a_file(&core, src.path()), recipient_of_a_file(&core, &AtomicBool::new(false))),
            within(async {
                until(|| sender_joins() >= 2).await;
            }),
        )
        .await;
        let _ = ended;
        assert_eq!(sender_joins(), 2, "the sender re-joined, as nothing was kept");
    }

    /// Task 215 (row 30): core refuses the sender's offer with `invalid_state` (the recipient left
    /// between "both ready" and the offer). The sender ends with a sentence, never the raw code.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_offer_ends_the_sender_with_a_sentence_and_not_the_raw_code() {
        // Both ready at once, then the offer is refused and nobody answers it.
        let script = Script::new(|_| vec![joined(), ("p2p:both-ready", json!({"generation": 1}))])
            .with_code_when("p2p:offer", "invalid_state");
        let core = start("k7m9xq", script).await;
        let ended = sender(&core, "txt", "hello").await;
        let msg = ended.unwrap_err().to_string();
        assert_eq!(msg, "The recipient left before the connection was set up. Start a new share.");
        assert!(!msg.contains("signaling error") && !msg.contains("invalid_state"), "{msg}");
    }

    /// As above for a rate limit: its own sentence.
    #[tokio::test(flavor = "current_thread")]
    async fn a_rate_limit_said_once_during_the_transfer_stops_the_sender_s_resume_with_its_sentence() {
        let _window = share::test_window(8);
        let core = start(
            "k7m9xq",
            relay_script()
                .with_code_once_when("p2p:ack", "rate_limited")
                .with_peer_gone_after("p2p:ack", 200)
                .with_peer_gone_reaching_both(),
        )
        .await;
        let (src, _) = big_file(3_000_000);

        let err = run_beside(recipient_of_a_file(&core, &AtomicBool::new(false)), sender_of_a_file(&core, src.path()))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), crate::answers::RATE_LIMITED);
        tokio::time::sleep(Duration::from_millis(700)).await;
        let roles: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap().to_owned()).collect();
        assert_eq!(roles.iter().filter(|r| *r == "sender").count(), 1, "the sender never re-joined");
    }

    #[tokio::test]
    async fn run_beside_stops_polling_a_background_that_has_finished() {
        let polls = std::sync::atomic::AtomicUsize::new(0);
        let background = std::future::poll_fn(|_| {
            // Panics if polled again after it returned Ready once.
            assert_eq!(polls.fetch_add(1, Ordering::SeqCst), 0, "polled after completion");
            std::task::Poll::Ready(())
        });
        let body = async {
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            7
        };
        assert_eq!(run_beside(background, body).await, 7);
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    // ── what the user is shown follows the link kind ─────────────────────

    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_share_shows_a_sync_link_and_a_bare_code_gets_no_link_warning() {
        let _mode = crate::commands::log::hold_normal_mode();
        let _ = take_captured();
        let src = folder();
        let dest = tempfile::tempdir().unwrap();
        let core = start("k7m9xq", relay_script()).await;

        let (sent, got) = tokio::join!(
            sender_transfer(&core, "sync", src.path().to_str().unwrap()),
            recipient_transfer(&core, "k7m-9xq", Some(dest.path().to_str().unwrap().to_owned())),
        );
        sent.expect("the sync sender finishes");
        got.expect("the sync recipient finishes");

        let shown = take_captured().join("\n");
        assert!(shown.contains("nullseal get k7m9xq"), "the box prints the bare code: {shown}");
        assert!(!shown.contains("k7m-9xq"), "no dashed code is written: {shown}");
        assert!(!shown.contains("not a /sync/"), "a bare code makes no link claim: {shown}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_share_opened_through_a_p2p_link_says_the_link_was_not_a_sync_one() {
        let _mode = crate::commands::log::hold_normal_mode();
        let _ = take_captured();
        let src = folder();
        let dest = tempfile::tempdir().unwrap();
        let core = start("k7m9xq", relay_script()).await;

        let (sent, got) = tokio::join!(
            sender_transfer(&core, "sync", src.path().to_str().unwrap()),
            recipient_transfer(&core, "p2p/k7m-9xq", Some(dest.path().to_str().unwrap().to_owned())),
        );
        sent.expect("the sync sender finishes");
        got.expect("the sync recipient finishes");

        let shown = take_captured().join("\n");
        assert!(shown.contains("this link is not a /sync/ one"), "{shown}");
    }

    // ── the link a user sees follows the kind of share ───────────────────

    /// The `URL:` line of the box a sender printed.
    fn shown_url() -> String {
        let shown = take_captured();
        let line = shown.iter().find(|l| l.contains("URL:")).expect("a box with a URL line").clone();
        line.split("URL:").nth(1).unwrap().replace("\x1b[0m", "").trim().trim_end_matches('│').trim().to_owned()
    }

    #[tokio::test]
    async fn a_p2p_share_prints_a_p2p_link_with_the_plain_code() {
        crate::site::set_for_this_thread(Some("https://site.test"));
        let _ = take_captured();
        let core = start("k7m9xq", Script::new(|_| vec![joined(), locked()])).await;
        let _ = sender(&core, "txt", "hello").await;
        assert_eq!(shown_url(), "https://site.test/p2p/k7m9xq");
    }

    #[tokio::test]
    async fn the_session_created_log_line_prints_the_code_plain_even_if_core_sent_a_dash() {
        crate::site::set_for_this_thread(Some("https://site.test"));
        let _ = crate::commands::log::take_captured();
        let core = start("k7m-9xq", Script::new(|_| vec![joined(), locked()])).await;
        let _ = sender(&core, "txt", "hello").await;
        let lines = crate::commands::log::take_captured();
        assert!(lines.iter().any(|l| l.contains("session created k7m9xq")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("k7m-9xq")), "{lines:?}");
    }

    #[tokio::test]
    async fn a_sync_share_prints_a_sync_link_with_the_plain_code() {
        crate::site::set_for_this_thread(Some("https://site.test"));
        let _ = take_captured();
        let dir = folder();
        let core = start("k7m9xq", Script::new(|_| vec![joined(), locked()])).await;
        let _ = sender(&core, "sync", dir.path().to_str().unwrap()).await;
        assert_eq!(shown_url(), "https://site.test/sync/k7m9xq");
    }

    #[tokio::test]
    async fn without_a_site_url_the_link_is_cores_with_the_dash_removed() {
        crate::site::set_for_this_thread(None);
        let _ = take_captured();
        let core = start("k7m9xq", Script::new(|_| vec![joined(), locked()])).await;
        let _ = sender(&core, "txt", "hello").await;
        assert_eq!(shown_url(), "http://core.test/p2p/k7m9xq", "core returns k7m-9xq; the CLI does not write it");
    }

    // ── a sender sealing under another password (core accepted a wrong one) ──

    /// The recipient joined once: no retry, no re-join.
    fn recipient_joins(core: &FakeCore) -> usize {
        core.joins.lock().unwrap().iter().filter(|j| j["role"] == "recipient").count()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_single_payload_sealed_under_another_password_ends_with_the_wrong_password_sentence_and_no_retry() {
        let core = start("k7m9xq", relay_script()).await;
        let (src, _) = big_file(40_000);
        let dest = tempfile::tempdir().unwrap();

        let err = run_beside(
            sender_sealing_under(&core, "file", src.path(), "another password"),
            recipient_transfer(&core, "k7m-9xq", Some(dest.path().to_str().unwrap().to_owned())),
        )
        .await
        .unwrap_err();

        assert_eq!(err.to_string(), crate::commands::local_tcp::wrong_password_error());
        assert_eq!(recipient_joins(&core), 1, "a wrong password is not retried");
        assert!(std::fs::read_dir(dest.path()).unwrap().next().is_none(), "nothing was saved");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_sealed_under_another_password_ends_with_the_sync_wrong_password_sentence() {
        let core = start("k7m9xq", relay_script()).await;
        let src = folder();
        let dest = tempfile::tempdir().unwrap();

        let err = run_beside(
            sender_sealing_under(&core, "sync", src.path(), "another password"),
            recipient_transfer(&core, "k7m-9xq", Some(dest.path().to_str().unwrap().to_owned())),
        )
        .await
        .unwrap_err();

        assert_eq!(err.to_string(), crate::commands::sync_tcp::wrong_password_error());
        assert_eq!(recipient_joins(&core), 1);
    }
}
