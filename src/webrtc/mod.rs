// Phase 7: str0m-based WebRTC DataChannel abstraction
//
// str0m 0.26 with the `openssl` feature (vendored OpenSSL, see Cargo.toml) — sans-I/O.
//
// Architecture: str0m is sans-I/O — the caller owns the UDP socket and
// drives the state machine via rtc.poll_output() / rtc.handle_input().
// Each peer spawns a tokio task for the event loop, communicating with
// the command layer via tokio mpsc channels.
//
// Module structure:
//   net.rs        — IP discovery + UDP binding
//   event_loop.rs — sans-I/O event loop driving str0m
//   sender.rs     — SenderPeer (creates offer, sends data)
//   receiver.rs   — ReceiverPeer (accepts offer, receives data)

mod event_loop;
#[cfg(test)]
pub(crate) use event_loop::test_mute;
#[cfg(test)]
pub(crate) use receiver::test_abandoned as test_abandoned_receiver;
#[cfg(test)]
pub(crate) use receiver::test_closed;
#[cfg(test)]
pub(crate) use sender::test_abandoned;
pub mod ice_log;

/// Test-only tap on the DataChannel (task 153 fix pass 2): every frame the
/// event loops of this thread wrote to a channel, as the bytes handed to the
/// transport. Nothing of it is compiled outside tests, so production behaviour
/// is unchanged. A test calls [`dc_tap::start`] before a flow (the flow's
/// peers run on the test's own thread) and [`dc_tap::take`] after it.
#[cfg(test)]
pub(crate) mod dc_tap {
    use std::cell::RefCell;

    /// One frame as written: `(is_binary, bytes)`.
    pub(crate) type Frame = (bool, Vec<u8>);

    thread_local! {
        static FRAMES: RefCell<Option<Vec<Frame>>> = const { RefCell::new(None) };
    }

    /// Begin recording on this thread (drops anything recorded before).
    pub(crate) fn start() {
        FRAMES.with(|f| *f.borrow_mut() = Some(Vec::new()));
    }

    /// Stop recording and return every frame written since [`start`].
    pub(crate) fn take() -> Vec<Frame> {
        FRAMES.with(|f| f.borrow_mut().take().unwrap_or_default())
    }

    /// Called by the event loop for each frame the channel accepted.
    pub(crate) fn record(binary: bool, bytes: &[u8]) {
        FRAMES.with(|f| {
            if let Some(frames) = f.borrow_mut().as_mut() {
                frames.push((binary, bytes.to_vec()));
            }
        });
    }
}
pub mod net;
mod receiver;
#[cfg(test)]
mod relay_tests;
mod sender;
pub mod turn;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use anyhow::Result;
use str0m::{Candidate, Rtc};
use tokio::net::UdpSocket;

use crate::api::IceServer as ApiIceServer;
use nullseal_turn::allocate::Credentials;
use nullseal_turn::control::TurnControl;

// ── Re-exports ────────────────────────────────────────────────────────────────

pub use ice_log::CandidateInfo;
pub use net::discover_local_ip;
pub use receiver::ReceiverPeer;
pub use sender::SenderPeer;

// ── Shared types ──────────────────────────────────────────────────────────────

/// What the data path hands the event loop. Bounded by the sender's small command queue, which is
/// the transfer's back-pressure. The peer's answer and ICE candidates are not here: they travel on
/// their own queue (`event_loop::Signal`), so a full data queue can neither refuse nor delay them.
pub(crate) enum LoopCmd {
    SendData(String),
    /// A binary DataChannel frame. Carries [`crate::crypto::Sealed`], not
    /// `Vec<u8>`: nothing but password-derived ciphertext can be queued here.
    SendBinary(crate::crypto::Sealed),
}

pub enum LoopEvent {
    ChannelOpen,
    Message(String),
    BinaryData(Vec<u8>),
    Done,
    Error(String),
}

// ── Session mode ──────────────────────────────────────────────────────────────

/// Whether the peer on the other end **could** be on this same machine.
///
/// This is the one thing that decides if the extra `127.0.0.1` host candidate is
/// worth advertising (see [`build_rtc_inner`]):
///
/// - [`SessionMode::Local`] — a peer that could be on this host or this LAN. A
///   loopback candidate is genuinely pairable there. No product path uses it
///   since task 128 (`--local` moved to TCP, no WebRTC); see the variant.
/// - [`SessionMode::Online`] — server-signalled `--p2p` sessions. The peer is
///   somewhere else on the internet, so our `127.0.0.1` can only ever resolve to
///   **its own** loopback: a wasted candidate pair, and — with a TURN relay in
///   the path — a request that the relay forward to `127.0.0.1`, which a TURN
///   server such as coturn refuses with 403 before it sends anything (task 075).
///   (The relay-side line `udp send: Operation not permitted` comes from a private
///   address such as 192.168.x.x that the relay's host refuses; the event loop does not
///   ask a public relay for those, task 295.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    /// Same machine / same LAN — advertise the loopback candidate.
    ///
    /// Not constructed by the product since task 128: single-payload `--local`
    /// moved to TCP (`commands::local_tcp`) and `--sync --local` never used
    /// WebRTC after task 062. The variant stays because dropping it would edit
    /// `build_rtc_inner` and every `SessionMode` parameter the online `--p2p`
    /// path runs through, which the owner asked not to touch; only the tests in
    /// this module construct it.
    #[allow(dead_code)]
    Local,
    /// Server-signalled remote peer — never advertise loopback.
    Online,
}

impl SessionMode {
    /// Only local-mode sessions advertise the extra loopback host candidate.
    fn advertises_loopback(self) -> bool {
        matches!(self, SessionMode::Local)
    }
}

// ── Shared builder ────────────────────────────────────────────────────────────

/// The loopback host candidate to additionally advertise so a peer on the SAME
/// machine (a browser at 127.0.0.1, or the e2e/CI harness) can always pair.
/// Returns `None` when `local_addr` is already loopback (nothing to add).
///
/// Purely an address computation — whether it is *advertised* is
/// [`SessionMode`]'s call, made in [`build_rtc_inner`].
fn loopback_candidate_addr(local_addr: SocketAddr) -> Option<SocketAddr> {
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    if local_addr.ip() == lo {
        None
    } else {
        Some(SocketAddr::new(lo, local_addr.port()))
    }
}

/// Add a local candidate to `rtc` and record it for the verbose ICE log, so the
/// operator can see exactly what was gathered (and, crucially, when nothing was).
fn add_and_record(rtc: &mut Rtc, candidate: Candidate, gathered: &mut Vec<CandidateInfo>) {
    if let Some(info) = ice_log::parse_candidate_line(&candidate.to_sdp_string()) {
        gathered.push(info);
    }
    rtc.add_local_candidate(candidate);
}

/// Build the `Rtc` **and** the list of local candidates advertised on it.
/// The list is what `ice_log::log_gathered` reports at `--verbose`.
fn build_rtc(local_addr: SocketAddr, mode: SessionMode) -> Result<(Rtc, Vec<CandidateInfo>)> {
    build_rtc_inner(local_addr, false, mode)
}

/// Relay-only variant: no host candidates at all, so `mode` never changes what
/// is gathered here. It is still taken so every construction site has to state
/// which kind of session it is building.
fn build_rtc_relay_only(
    local_addr: SocketAddr,
    mode: SessionMode,
) -> Result<(Rtc, Vec<CandidateInfo>)> {
    build_rtc_inner(local_addr, true, mode)
}

fn build_rtc_inner(
    local_addr: SocketAddr,
    relay_only: bool,
    mode: SessionMode,
) -> Result<(Rtc, Vec<CandidateInfo>)> {
    let mut rtc = Rtc::new(Instant::now());
    let mut gathered = Vec::new();

    if !relay_only {
        let candidate = Candidate::host(local_addr, "udp")
            .map_err(|e| anyhow::anyhow!("failed to create host candidate: {e}"))?;
        add_and_record(&mut rtc, candidate, &mut gathered);

        // Local sessions only. On an online session the peer is remote, so a
        // `127.0.0.1` candidate points at *its* loopback, never at us — and a
        // TURN relay asked to forward there is refused with 403 before it sends
        // anything. See `SessionMode`.
        if mode.advertises_loopback() {
            if let Some(lo) = loopback_candidate_addr(local_addr) {
                if let Ok(c) = Candidate::host(lo, "udp") {
                    add_and_record(&mut rtc, c, &mut gathered);
                }
            }
        }
    }
    Ok((rtc, gathered))
}

// ── TURN relay state ──────────────────────────────────────────────────────────

/// TURN relay state passed to the event loop for encapsulation.
pub(crate) struct TurnRelay {
    /// TURN server address to send indications to.
    pub server_addr: SocketAddr,
    /// Relay address allocated by the TURN server (used to match Transmit.source).
    pub relay_addr: SocketAddr,
    /// The TURN control machine (task 288): permissions, allocation refresh, recovery from 438.
    pub control: TurnControl,
}

impl TurnRelay {
    pub(crate) fn new(
        server_addr: SocketAddr,
        relay_addr: SocketAddr,
        control: TurnControl,
    ) -> Self {
        TurnRelay { server_addr, relay_addr, control }
    }
}

/// Attempt TURN allocation using the first TURN server in `ice_servers`.
/// On success, injects the relay candidate into `rtc`, and the server-reflexive one unless the
/// session is `relay_only`, and returns TurnRelay. A relay-only session offers no host candidate,
/// so a server-reflexive one would make str0m check from the plain socket and then drop the
/// requests that arrive there: one side believes it is connected and nothing arrives (task 311).
/// Returns `None` if no TURN server with credentials is found or the allocation fails.
pub(crate) async fn setup_turn(
    socket: &UdpSocket,
    local_addr: SocketAddr,
    ice_servers: &[ApiIceServer],
    rtc: &mut Rtc,
    gathered: &mut Vec<CandidateInfo>,
    relay_only: bool,
) -> Option<TurnRelay> {
    // Find first TURN server with credentials
    let (turn_uri, username, credential) = ice_servers.iter().find_map(|s| {
        let username = s.username.as_deref()?;
        let credential = s.credential.as_deref()?;
        // Extract URI string from urls (can be string or array)
        let uri = s.urls.as_str().map(String::from).or_else(|| {
            s.urls.as_array()?.iter().find_map(|u| {
                let u = u.as_str()?;
                if u.starts_with("turn:") || u.starts_with("turns:") {
                    Some(u.to_string())
                } else {
                    None
                }
            })
        })?;
        if uri.starts_with("turn:") || uri.starts_with("turns:") {
            Some((uri, username.to_string(), credential.to_string()))
        } else {
            None
        }
    })?;

    let server_addr = turn::parse_turn_uri(&turn_uri).ok()?;
    let creds = Credentials {
        username: username.clone(),
        password: credential,
    };

    let alloc = turn::allocate(socket, server_addr, creds.clone()).await.ok()?;

    // Inject relay candidate
    if let Ok(c) = Candidate::relayed(alloc.relayed, local_addr, "udp") {
        add_and_record(rtc, c, gathered);
    }
    // Inject server-reflexive candidate
    if !relay_only {
        if let Ok(c) = Candidate::server_reflexive(alloc.srflx, local_addr, "udp") {
            add_and_record(rtc, c, gathered);
        }
    }

    let control = TurnControl::new(
        creds,
        server_addr,
        &alloc.realm,
        &alloc.nonce,
        alloc.lifetime,
        Instant::now(),
    );
    Some(TurnRelay::new(server_addr, alloc.relayed, control))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_candidate_added_for_lan_addr() {
        let lan: SocketAddr = "192.168.1.50:54321".parse().unwrap();
        assert_eq!(
            loopback_candidate_addr(lan),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
            "a LAN host candidate must be paired with a loopback candidate for same-machine peers",
        );
    }

    /// The machine `setup_turn` hands the loop asks with the credentials, realm and nonce the
    /// Allocate ended with, to the server's address, and is due at half the granted lifetime.
    #[tokio::test]
    async fn setup_turn_hands_the_control_machine_the_realm_and_nonce_the_allocate_used() {
        use nullseal_turn::allocate::build_create_permission;
        use nullseal_turn::attr::{encode_error_code, encode_xor_address};
        use nullseal_turn::control::Out;
        use nullseal_turn::message::{decode, Class, MessageBuilder, Method};

        let fake = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = fake.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let relayed: SocketAddr = "192.0.2.50:49152".parse().unwrap();
        let servers = [ApiIceServer {
            urls: serde_json::json!([format!("turn:{server}")]),
            username: Some("user".into()),
            credential: Some("pass".into()),
        }];
        let (mut rtc, mut gathered) = build_rtc_relay_only(local, SessionMode::Online).unwrap();

        let answering = async {
            let mut buf = [0u8; 2048];
            for attempt in 0..2 {
                let (n, from) = fake.recv_from(&mut buf).await.unwrap();
                let txn = decode(&buf[..n]).unwrap().txn_id;
                let class = if attempt == 0 { Class::Error } else { Class::Success };
                let mut b = MessageBuilder::new(Method::Allocate, class, txn);
                if attempt == 0 {
                    b.add_raw_attr(0x0009, &encode_error_code(401, ""));
                    b.add_realm("the-realm");
                    b.add_nonce("the-nonce");
                } else {
                    b.add_raw_attr(0x0016, &encode_xor_address(&relayed, &txn));
                    b.add_raw_attr(0x0020, &encode_xor_address(&local, &txn));
                    b.add_lifetime(600);
                }
                fake.send_to(&b.build_raw(), from).await.unwrap();
            }
        };
        let (relay, ()) = tokio::join!(setup_turn(&socket, local, &servers, &mut rtc, &mut gathered, true), answering);
        let mut relay = relay.expect("allocated");
        assert_eq!((relay.server_addr, relay.relay_addr), (server, relayed));

        let peer: SocketAddr = "192.0.2.9:41002".parse().unwrap();
        let outs = relay.control.want_permission(peer, Instant::now());
        let [Out::Send(req)] = &outs[..] else { panic!("one request, got {outs:?}") };
        let txn = decode(&req.bytes).unwrap().txn_id;
        let key = nullseal_turn::auth::long_term_key("user", "the-realm", "pass");
        assert_eq!(req.bytes, build_create_permission(&txn, "user", "the-realm", "the-nonce", &key, &peer));
        // An answer is taken from the server's address only.
        let ok = MessageBuilder::new(Method::CreatePermission, Class::Success, txn).build_raw();
        relay.control.handle_packet(server, &ok, Instant::now());
        assert!(relay.control.is_permitted(peer.ip(), Instant::now()));
    }

    #[test]
    fn no_extra_loopback_when_already_loopback() {
        let lo: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        assert_eq!(loopback_candidate_addr(lo), None);
    }

    /// The candidate list `build_rtc` gathered, as the verbose log would print it.
    fn described(local_addr: &str, mode: SessionMode) -> Vec<String> {
        let (_rtc, gathered) = build_rtc(local_addr.parse().unwrap(), mode).unwrap();
        gathered.iter().map(|c| c.describe()).collect()
    }

    #[test]
    fn build_rtc_succeeds_for_lan_and_loopback() {
        for mode in [SessionMode::Local, SessionMode::Online] {
            assert!(build_rtc("192.168.1.50:54321".parse().unwrap(), mode).is_ok());
            assert!(build_rtc("127.0.0.1:40000".parse().unwrap(), mode).is_ok());
        }
    }

    #[test]
    fn local_session_records_the_candidates_it_gathered() {
        // A LAN address in a LOCAL session yields host + loopback; both must show
        // up in the list the verbose ICE log reports. This is what lets a browser
        // at 127.0.0.1 and the same-machine e2e harness pair.
        assert_eq!(
            described("192.168.1.50:54321", SessionMode::Local),
            vec!["host udp 192.168.1.50:54321", "host udp 127.0.0.1:54321"],
        );

        assert_eq!(
            described("127.0.0.1:40000", SessionMode::Local),
            vec!["host udp 127.0.0.1:40000"],
        );
    }

    #[test]
    fn online_session_never_advertises_loopback() {
        // Task 075: a remote peer can only ever probe its OWN loopback with this,
        // and a TURN relay asked to forward to 127.0.0.1 is refused with 403 before
        // it sends anything.
        let gathered = described("192.168.1.50:54321", SessionMode::Online);
        assert_eq!(gathered, vec!["host udp 192.168.1.50:54321"]);
        assert!(
            !gathered.iter().any(|c| c.contains("127.0.0.1")),
            "an online session must not advertise a loopback candidate: {gathered:?}",
        );
    }

    #[test]
    fn an_already_loopback_bind_is_unaffected_by_mode() {
        // When the socket itself is bound to loopback the host candidate already
        // IS loopback — gating changes nothing, in either mode.
        assert_eq!(
            described("127.0.0.1:40000", SessionMode::Online),
            described("127.0.0.1:40000", SessionMode::Local),
        );
    }

    #[test]
    fn relay_only_gathers_nothing_without_turn() {
        // The exact silent-hang shape: relay-only + no TURN allocation means the
        // SDP goes out empty. `log_gathered` must then emit NO_LOCAL_CANDIDATES.
        for mode in [SessionMode::Local, SessionMode::Online] {
            let (_rtc, gathered) =
                build_rtc_relay_only("192.168.1.50:54321".parse().unwrap(), mode).unwrap();
            assert!(
                gathered.is_empty(),
                "relay-only gathers nothing until setup_turn injects the relay candidate",
            );
        }
    }
}
