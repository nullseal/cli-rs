//! Task 288: the TURN control machine (CreatePermission and Refresh after Allocate).
//!
//! The clock is a plain `Instant` the tests move by hand; the machine never reads one.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use nullseal_turn::allocate::{build_create_permission, build_refresh, Credentials};
use nullseal_turn::attr::{encode_error_code, Attribute};
use nullseal_turn::auth;
use nullseal_turn::control::*;
use nullseal_turn::message::{self, Class, MessageBuilder, Method, StunMessage};

const USER: &str = "user";
const PASS: &str = "pass";
const REALM: &str = "r1";
const N1: &str = "n1";
const N2: &str = "n2";

fn server() -> SocketAddr {
    "203.0.113.7:3478".parse().unwrap()
}
fn stranger() -> SocketAddr {
    "203.0.113.8:3478".parse().unwrap()
}
fn peer1() -> SocketAddr {
    "198.51.100.1:5000".parse().unwrap()
}
fn peer2() -> SocketAddr {
    "198.51.100.2:6000".parse().unwrap()
}
fn ip(addr: SocketAddr) -> IpAddr {
    addr.ip()
}
fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}
fn ms(m: u64) -> Duration {
    Duration::from_millis(m)
}

fn machine(t0: Instant) -> TurnControl {
    machine_with_lifetime(t0, 600)
}

fn machine_with_lifetime(t0: Instant, lifetime: u32) -> TurnControl {
    TurnControl::new(
        Credentials { username: USER.into(), password: PASS.into() },
        server(),
        REALM,
        N1,
        lifetime,
        t0,
    )
}

fn key(realm: &str) -> [u8; 16] {
    auth::long_term_key(USER, realm, PASS)
}

fn sends(outs: &[Out]) -> Vec<&Request> {
    outs.iter()
        .filter_map(|o| match o {
            Out::Send(r) => Some(r),
            _ => None,
        })
        .collect()
}

fn failures(outs: &[Out]) -> Vec<&Failure> {
    outs.iter()
        .filter_map(|o| match o {
            Out::Failed(f) => Some(f),
            _ => None,
        })
        .collect()
}

fn decoded(req: &Request) -> StunMessage {
    message::decode(&req.bytes).expect("a request the machine built decodes")
}

fn nonce_of(msg: &StunMessage) -> String {
    msg.attrs
        .iter()
        .find_map(|a| if let Attribute::Nonce(n) = a { Some(n.clone()) } else { None })
        .expect("the request carries a NONCE")
}

fn realm_of(msg: &StunMessage) -> String {
    msg.attrs
        .iter()
        .find_map(|a| if let Attribute::Realm(n) = a { Some(n.clone()) } else { None })
        .expect("the request carries a REALM")
}

/// The one Send in `outs`.
fn only_send(outs: &[Out]) -> &Request {
    let s = sends(outs);
    assert_eq!(s.len(), 1, "exactly one request expected, got {outs:?}");
    s[0]
}

/// The request must equal what the builder makes with these inputs: so MESSAGE-INTEGRITY is
/// valid for exactly this key, nonce and realm.
fn assert_create_permission_is(req: &Request, peer: SocketAddr, realm: &str, nonce: &str) {
    let msg = decoded(req);
    assert_eq!(msg.method, Method::CreatePermission.code());
    assert_eq!(msg.class, Class::Request);
    let expected = build_create_permission(&msg.txn_id, USER, realm, nonce, &key(realm), &peer);
    assert_eq!(req.bytes, expected, "MESSAGE-INTEGRITY is made with the key of realm {realm}");
}

fn error_response(method: Method, txn: [u8; 12], code: u16, nonce: Option<&str>, realm: Option<&str>) -> Vec<u8> {
    let mut b = MessageBuilder::new(method, Class::Error, txn);
    b.add_raw_attr(0x0009, &encode_error_code(code, "reason"));
    if let Some(r) = realm {
        b.add_realm(r);
    }
    if let Some(n) = nonce {
        b.add_nonce(n);
    }
    b.build_raw()
}

fn success_response(method: Method, txn: [u8; 12]) -> Vec<u8> {
    MessageBuilder::new(method, Class::Success, txn).build_raw()
}

fn txn(req: &Request) -> [u8; 12] {
    decoded(req).txn_id
}

/// Ask for a permission and return the request.
fn ask(m: &mut TurnControl, peer: SocketAddr, now: Instant) -> Request {
    let outs = m.want_permission(peer, now);
    only_send(&outs).clone()
}

/// Ask and have the relay grant it at `at`.
fn permit(m: &mut TurnControl, peer: SocketAddr, now: Instant, at: Instant) {
    let req = ask(m, peer, now);
    let outs = m.handle_packet(server(), &success_response(Method::CreatePermission, txn(&req)), at);
    assert!(outs.is_empty());
}

// ── the request itself ──────────────────────────────────────────────────────────────

#[test]
fn the_first_request_for_a_peer_is_a_valid_create_permission_with_the_allocation_nonce() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    assert_eq!(req.kind, RequestKind::CreatePermission);
    assert_eq!(req.peer, Some(peer1()));
    assert_create_permission_is(&req, peer1(), REALM, N1);
    assert_eq!(nonce_of(&decoded(&req)), N1);
}

#[test]
fn the_allocation_refresh_is_sent_at_half_the_lifetime_with_the_lifetime_and_valid_integrity() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    assert!(m.tick(t0 + secs(299)).is_empty(), "not yet");
    let outs = m.tick(t0 + secs(300));
    let req = only_send(&outs);
    assert_eq!(req.kind, RequestKind::Refresh);
    assert_eq!(req.peer, None);
    let msg = decoded(req);
    assert_eq!(msg.method, Method::Refresh.code());
    let expected = build_refresh(&msg.txn_id, USER, REALM, N1, &key(REALM), 600);
    assert_eq!(req.bytes, expected);
}

#[test]
fn a_lifetime_of_zero_does_not_make_the_refresh_fire_on_every_tick() {
    let t0 = Instant::now();
    let mut m = machine_with_lifetime(t0, 0);
    let first = m.tick(t0 + secs(1));
    only_send(&first);
    let again = m.tick(t0 + secs(1));
    assert!(again.is_empty(), "the next refresh is a second away, not now");
}

// ── 438 on CreatePermission ──────────────────────────────────────────────────────────

#[test]
fn a_438_on_create_permission_is_resent_once_with_the_new_nonce_a_new_txn_and_valid_integrity() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let first = txn(&req);

    let outs = m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, first, 438, Some(N2), Some(REALM)),
        t0 + ms(20),
    );
    let resent = only_send(&outs);
    assert!(failures(&outs).is_empty(), "a recovered 438 is not reported");
    assert_ne!(txn(resent), first, "a new transaction ID");
    assert_eq!(nonce_of(&decoded(resent)), N2);
    assert_create_permission_is(resent, peer1(), REALM, N2);
    assert_eq!(resent.peer, Some(peer1()));
    assert_eq!(m.nonce(), N2, "the new nonce is stored");
    assert_eq!(m.next_deadline(), t0 + ms(520), "the resend has its own first timeout");

    // The old transaction is closed: an echo of the same 438 changes nothing.
    let echo = m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, first, 438, Some("n3"), Some(REALM)),
        t0 + ms(30),
    );
    assert!(echo.is_empty());
    assert_eq!(m.nonce(), N2);
}

#[test]
fn the_next_refresh_after_a_438_carries_the_new_nonce() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, txn(&req), 438, Some(N2), Some(REALM)),
        t0 + ms(20),
    );
    let outs = m.tick(t0 + secs(300));
    let refresh = sends(&outs).into_iter().find(|r| r.kind == RequestKind::Refresh).expect("a refresh is due");
    let msg = decoded(refresh);
    assert_eq!(nonce_of(&msg), N2);
    assert_eq!(refresh.bytes, build_refresh(&msg.txn_id, USER, REALM, N2, &key(REALM), 600));
}

#[test]
fn a_438_that_changes_the_realm_derives_the_key_again() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let outs = m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, txn(&req), 438, Some(N2), Some("r2")),
        t0 + ms(20),
    );
    let resent = only_send(&outs);
    assert_eq!(realm_of(&decoded(resent)), "r2");
    assert_create_permission_is(resent, peer1(), "r2", N2);
    assert_ne!(key("r2"), key(REALM), "the test is meaningful: the keys differ");

    // And the refresh that follows uses the new realm's key too.
    let later = m.tick(t0 + secs(300));
    let refresh = sends(&later).into_iter().find(|r| r.kind == RequestKind::Refresh).unwrap();
    let msg = decoded(refresh);
    assert_eq!(refresh.bytes, build_refresh(&msg.txn_id, USER, "r2", N2, &key("r2"), 600));
}

#[test]
fn a_438_without_a_realm_keeps_the_realm() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let outs = m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, txn(&req), 438, Some(N2), None),
        t0,
    );
    assert_create_permission_is(only_send(&outs), peer1(), REALM, N2);
}

#[test]
fn a_438_without_a_nonce_is_an_error_not_a_resend() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let outs = m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, txn(&req), 438, None, Some(REALM)),
        t0,
    );
    assert!(sends(&outs).is_empty(), "nothing to resend with");
    let f = failures(&outs);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].cause, Cause::ErrorResponse { code: 438, reason: "reason".into() });
    assert_eq!(m.nonce(), N1, "the nonce is untouched");
}

#[test]
fn repeated_438_stops_at_the_cap_and_reports_once() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let mut req = ask(&mut m, peer1(), t0);
    for i in 0..MAX_STALE_RETRIES {
        let outs = m.handle_packet(
            server(),
            &error_response(Method::CreatePermission, txn(&req), 438, Some(&format!("m{i}")), Some(REALM)),
            t0 + ms(10 * (i as u64 + 1)),
        );
        assert!(failures(&outs).is_empty(), "resend {i} is not yet the end");
        req = only_send(&outs).clone();
    }
    let last = m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, txn(&req), 438, Some("last"), Some(REALM)),
        t0 + ms(100),
    );
    assert!(sends(&last).is_empty(), "no resend past the cap");
    let f = failures(&last);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].cause, Cause::StaleNonceLimit);
    assert_eq!(f[0].kind, RequestKind::CreatePermission);
    assert_eq!(f[0].peer, Some(peer1()));

    // Nothing is left to wake for, and a late echo does not report again.
    assert!(m.next_deadline() >= t0 + secs(200));
    let echo = m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, txn(&req), 438, Some("late"), Some(REALM)),
        t0 + ms(110),
    );
    assert!(echo.is_empty());
}

// ── 438 on Refresh ───────────────────────────────────────────────────────────────────

#[test]
fn a_438_on_refresh_is_resent_with_the_new_nonce() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let outs = m.tick(t0 + secs(300));
    let refresh = only_send(&outs).clone();
    let outs = m.handle_packet(
        server(),
        &error_response(Method::Refresh, txn(&refresh), 438, Some(N2), Some(REALM)),
        t0 + secs(301),
    );
    let resent = only_send(&outs);
    assert_eq!(resent.kind, RequestKind::Refresh);
    let msg = decoded(resent);
    assert_ne!(msg.txn_id, txn(&refresh));
    assert_eq!(resent.bytes, build_refresh(&msg.txn_id, USER, REALM, N2, &key(REALM), 600));
}

#[test]
fn repeated_438_on_refresh_stops_at_the_cap_and_reports_once() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let mut req = only_send(&m.tick(t0 + secs(300))).clone();
    for _ in 0..MAX_STALE_RETRIES {
        let outs = m.handle_packet(
            server(),
            &error_response(Method::Refresh, txn(&req), 438, Some(N2), Some(REALM)),
            t0 + secs(301),
        );
        req = only_send(&outs).clone();
    }
    let last = m.handle_packet(
        server(),
        &error_response(Method::Refresh, txn(&req), 438, Some(N2), Some(REALM)),
        t0 + secs(302),
    );
    let f = failures(&last);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].kind, RequestKind::Refresh);
    assert_eq!(f[0].peer, None);
    assert_eq!(f[0].cause, Cause::StaleNonceLimit);

    // The next one comes after the cooldown, well before the allocation ends at 600 s.
    assert!(m.tick(t0 + secs(361)).is_empty());
    only_send(&m.tick(t0 + secs(302) + FAILED_COOLDOWN));
}

#[test]
fn a_refresh_in_flight_is_not_sent_again_and_a_success_ends_it_quietly() {
    let t0 = Instant::now();
    // Lifetime 2 s: a refresh every second.
    let mut m = machine_with_lifetime(t0, 2);
    let refresh = only_send(&m.tick(t0 + secs(1))).clone();
    // The next one is due at 2 s, but the first has no answer yet: what goes out is only the
    // first one's retransmission, never a second Refresh.
    let outs = m.tick(t0 + secs(2));
    assert_eq!(sends(&outs).len(), 1);
    assert_eq!(only_send(&outs).bytes, refresh.bytes);
    let ok = m.handle_packet(server(), &success_response(Method::Refresh, txn(&refresh)), t0 + ms(2100));
    assert!(ok.is_empty());
    // Answered: the cadence goes on from the moment the last one was sent.
    assert!(m.tick(t0 + ms(2999)).is_empty());
    only_send(&m.tick(t0 + secs(3)));
}

// ── no answer ────────────────────────────────────────────────────────────────────────

#[test]
fn a_lost_request_is_retransmitted_on_the_rfc_8489_schedule_and_then_reported_once() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);

    assert!(m.tick(t0 + ms(499)).is_empty(), "before the first timeout");
    assert_eq!(m.next_deadline(), t0 + ms(500), "the loop wakes for the retransmission");

    // Transmissions 2 to 5 at 0.5 s, 1.5 s, 3.5 s, 7.5 s: same bytes, doubling gaps.
    for at in [500u64, 1500, 3500, 7500] {
        let outs = m.tick(t0 + ms(at));
        let again = only_send(&outs);
        assert_eq!(again.bytes, req.bytes, "a retransmission is the same request, same txn");
        assert!(failures(&outs).is_empty());
    }
    assert!(m.tick(t0 + ms(15_499)).is_empty(), "the last wait is 8 s");

    let end = m.tick(t0 + ms(15_500));
    assert!(sends(&end).is_empty());
    let f = failures(&end);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].cause, Cause::NoAnswer);
    assert_eq!(f[0].peer, Some(peer1()));
    assert_eq!(MAX_TRANSMISSIONS, 5, "the schedule above is five transmissions");

    assert!(m.tick(t0 + secs(20)).is_empty(), "reported once");
    assert!(m.next_deadline() >= t0 + secs(200));
}

#[test]
fn a_refresh_without_an_answer_is_reported_once() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    only_send(&m.tick(t0 + secs(300)));
    let mut reports = 0;
    let mut sent = 1;
    let mut now = t0 + secs(300);
    for _ in 0..30 {
        now += secs(2);
        let outs = m.tick(now);
        sent += sends(&outs).len();
        reports += failures(&outs).iter().filter(|f| f.kind == RequestKind::Refresh && f.cause == Cause::NoAnswer).count();
        if now > t0 + secs(330) {
            break;
        }
    }
    assert_eq!(reports, 1);
    assert_eq!(sent, MAX_TRANSMISSIONS as usize);
}

#[test]
fn the_answer_to_a_retransmission_is_the_answer() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    m.tick(t0 + ms(500));
    let outs = m.handle_packet(server(), &success_response(Method::CreatePermission, txn(&req)), t0 + ms(600));
    assert!(outs.is_empty());
    assert!(m.is_permitted(ip(peer1()), t0 + ms(600)));
    assert!(m.tick(t0 + ms(1500)).is_empty(), "nothing is retransmitted once answered");
}

// ── errors that are not retried ──────────────────────────────────────────────────────

#[test]
fn a_403_a_437_and_any_other_error_are_not_retried_and_are_reported() {
    for code in [401u16, 403, 437, 500, 441] {
        let t0 = Instant::now();
        let mut m = machine(t0);
        let req = ask(&mut m, peer1(), t0);
        let outs = m.handle_packet(
            server(),
            &error_response(Method::CreatePermission, txn(&req), code, Some(N2), Some(REALM)),
            t0 + ms(5),
        );
        assert!(sends(&outs).is_empty(), "{code} is not retried");
        let f = failures(&outs);
        assert_eq!(f.len(), 1, "{code} is reported once");
        assert_eq!(f[0].cause, Cause::ErrorResponse { code, reason: "reason".into() });
        assert_eq!(f[0].kind, RequestKind::CreatePermission);
        assert_eq!(m.nonce(), N1, "{code} does not touch the nonce");
        assert!(!m.is_permitted(ip(peer1()), t0 + ms(5)));
        assert!(m.next_deadline() >= t0 + secs(200), "{code}: nothing left to wait for");
    }
}

#[test]
fn an_error_response_without_an_error_code_is_reported_as_code_zero() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let bare = MessageBuilder::new(Method::CreatePermission, Class::Error, txn(&req)).build_raw();
    let outs = m.handle_packet(server(), &bare, t0);
    assert_eq!(failures(&outs)[0].cause, Cause::ErrorResponse { code: 0, reason: String::new() });
}

#[test]
fn a_403_on_a_refresh_is_reported_and_the_cadence_goes_on() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = only_send(&m.tick(t0 + secs(300))).clone();
    let outs = m.handle_packet(
        server(),
        &error_response(Method::Refresh, txn(&req), 403, None, None),
        t0 + secs(301),
    );
    assert_eq!(failures(&outs)[0].kind, RequestKind::Refresh);
    only_send(&m.tick(t0 + secs(600)));
}

// ── what is ignored ──────────────────────────────────────────────────────────────────

#[test]
fn a_response_with_an_unknown_transaction_id_changes_nothing() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let deadline = m.next_deadline();
    for stray in [
        error_response(Method::CreatePermission, [9; 12], 438, Some(N2), Some("r2")),
        success_response(Method::CreatePermission, [9; 12]),
        error_response(Method::CreatePermission, [9; 12], 403, None, None),
    ] {
        assert!(m.handle_packet(server(), &stray, t0 + ms(10)).is_empty());
    }
    assert_eq!(m.nonce(), N1);
    assert!(!m.is_permitted(ip(peer1()), t0 + ms(10)));
    assert_eq!(m.next_deadline(), deadline);
    // The real request is still outstanding and still answerable.
    m.handle_packet(server(), &success_response(Method::CreatePermission, txn(&req)), t0 + ms(20));
    assert!(m.is_permitted(ip(peer1()), t0 + ms(20)));
}

#[test]
fn a_response_from_another_source_is_ignored_even_with_the_right_transaction_id() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let forged = error_response(Method::CreatePermission, txn(&req), 438, Some("evil"), Some("evil"));
    assert!(m.handle_packet(stranger(), &forged, t0 + ms(5)).is_empty());
    assert_eq!(m.nonce(), N1, "a packet not from the relay cannot change the nonce");
    let ok = success_response(Method::CreatePermission, txn(&req));
    assert!(m.handle_packet(stranger(), &ok, t0 + ms(6)).is_empty());
    assert!(!m.is_permitted(ip(peer1()), t0 + ms(6)), "nor grant a permission");
    // The same port on another IP, and the same IP on another port, are other sources.
    let same_ip_other_port: SocketAddr = "203.0.113.7:3479".parse().unwrap();
    assert!(m.handle_packet(same_ip_other_port, &ok, t0 + ms(7)).is_empty());
    assert!(!m.is_permitted(ip(peer1()), t0 + ms(7)));
}

#[test]
fn a_response_of_another_method_with_the_right_transaction_id_is_ignored() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let wrong = success_response(Method::Refresh, txn(&req));
    assert!(m.handle_packet(server(), &wrong, t0).is_empty());
    assert!(!m.is_permitted(ip(peer1()), t0));
}

#[test]
fn garbage_and_indications_are_ignored() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    assert!(m.handle_packet(server(), &[1, 2, 3], t0).is_empty());
    let mut b = MessageBuilder::new(Method::CreatePermission, Class::Indication, txn(&req));
    b.add_nonce("x");
    assert!(m.handle_packet(server(), &b.build_raw(), t0).is_empty());
    let request_class = MessageBuilder::new(Method::CreatePermission, Class::Request, txn(&req)).build_raw();
    assert!(m.handle_packet(server(), &request_class, t0).is_empty());
    let unknown_method = {
        // method 0x00e is not one of ours; a Success of it is not an answer to anything.
        let mut raw = success_response(Method::CreatePermission, txn(&req));
        raw[1] = 0x0e;
        raw
    };
    assert!(m.handle_packet(server(), &unknown_method, t0).is_empty());
    assert_eq!(m.nonce(), N1);
}

// ── permitted only after success ─────────────────────────────────────────────────────

#[test]
fn an_ip_is_not_permitted_until_its_success_arrives_and_not_after_the_lifetime() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    assert!(!m.is_permitted(ip(peer1()), t0), "never asked");
    let req = ask(&mut m, peer1(), t0);
    assert!(!m.is_permitted(ip(peer1()), t0 + ms(1)), "asked but not answered");
    m.handle_packet(server(), &success_response(Method::CreatePermission, txn(&req)), t0 + secs(1));
    assert!(m.is_permitted(ip(peer1()), t0 + secs(1)));
    assert!(m.is_permitted(ip(peer1()), t0 + secs(300)));
    assert!(!m.is_permitted(ip(peer1()), t0 + secs(301)), "300 s after the grant it is gone");
    assert!(!m.is_permitted(ip(peer2()), t0 + secs(1)), "another IP is another permission");
}

#[test]
fn a_permission_is_per_ip_not_per_port() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    permit(&mut m, peer1(), t0, t0);
    let other_port = SocketAddr::new(ip(peer1()), 7777);
    assert!(m.want_permission(other_port, t0 + secs(1)).is_empty(), "same IP: already permitted");
    assert!(m.is_permitted(ip(other_port), t0 + secs(1)));
}

// ── no storm ─────────────────────────────────────────────────────────────────────────

#[test]
fn packets_to_a_peer_whose_request_is_outstanding_do_not_ask_again() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    ask(&mut m, peer1(), t0);
    for i in 1..50u64 {
        assert!(m.want_permission(peer1(), t0 + ms(i)).is_empty(), "packet {i}");
    }
}

#[test]
fn packets_to_a_permitted_peer_do_not_ask_again() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    permit(&mut m, peer1(), t0, t0);
    for i in 1..50u64 {
        assert!(m.want_permission(peer1(), t0 + secs(i)).is_empty());
    }
}

#[test]
fn after_a_final_failure_packets_do_not_ask_again_until_the_cooldown_has_passed() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    m.handle_packet(server(), &error_response(Method::CreatePermission, txn(&req), 403, None, None), t0);
    for i in 1..50u64 {
        assert!(m.want_permission(peer1(), t0 + ms(i * 100)).is_empty(), "packet {i}");
    }
    assert!(m.want_permission(peer1(), t0 + FAILED_COOLDOWN - ms(1)).is_empty());
    let again = m.want_permission(peer1(), t0 + FAILED_COOLDOWN);
    assert_create_permission_is(only_send(&again), peer1(), REALM, N1);
    // And that one is outstanding again: no second.
    assert!(m.want_permission(peer1(), t0 + FAILED_COOLDOWN + ms(1)).is_empty());
}

#[test]
fn after_a_final_no_answer_packets_do_not_ask_again_either() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    ask(&mut m, peer1(), t0);
    for at in [500u64, 1500, 3500, 7500, 15_500] {
        m.tick(t0 + ms(at));
    }
    assert!(m.want_permission(peer1(), t0 + secs(16)).is_empty());
}

#[test]
fn one_438_can_answer_three_outstanding_requests_and_each_recovers_without_a_storm() {
    let t0 = Instant::now();
    // Lifetime 2 s: the Refresh goes out at 1 s, while the two permission requests (asked at
    // 0.9 s, first retransmission at 1.4 s) are still waiting for their first answer.
    let mut m = machine_with_lifetime(t0, 2);
    let a = ask(&mut m, peer1(), t0 + ms(900));
    let b = ask(&mut m, peer2(), t0 + ms(900));
    let r = only_send(&m.tick(t0 + secs(1))).clone();

    let mut resent = Vec::new();
    for (kind_method, original) in [
        (Method::CreatePermission, &a),
        (Method::CreatePermission, &b),
        (Method::Refresh, &r),
    ] {
        let outs = m.handle_packet(
            server(),
            &error_response(kind_method, txn(original), 438, Some(N2), Some(REALM)),
            t0 + ms(1100),
        );
        assert!(failures(&outs).is_empty());
        resent.push(only_send(&outs).clone());
    }
    assert_create_permission_is(&resent[0], peer1(), REALM, N2);
    assert_create_permission_is(&resent[1], peer2(), REALM, N2);
    let msg = decoded(&resent[2]);
    assert_eq!(resent[2].bytes, build_refresh(&msg.txn_id, USER, REALM, N2, &key(REALM), 2));

    // Each got its own new transaction.
    let ids: Vec<_> = resent.iter().map(txn).collect();
    assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);

    // All three succeed: both peers are permitted, nothing more is sent by the next packets.
    for req in &resent {
        let method = decoded(req).method;
        let m_enum = if method == Method::Refresh.code() { Method::Refresh } else { Method::CreatePermission };
        assert!(m.handle_packet(server(), &success_response(m_enum, txn(req)), t0 + ms(1200)).is_empty());
    }
    assert!(m.is_permitted(ip(peer1()), t0 + ms(1200)));
    assert!(m.is_permitted(ip(peer2()), t0 + ms(1200)));
    assert!(m.want_permission(peer1(), t0 + ms(1300)).is_empty());
    assert!(m.want_permission(peer2(), t0 + ms(1300)).is_empty());
}

// ── refreshing permissions ───────────────────────────────────────────────────────────

#[test]
fn a_permission_still_in_use_is_asked_for_again_at_240_s_and_one_not_in_use_is_not() {
    let t0 = Instant::now();
    // A long allocation lifetime keeps the allocation refresh out of this test.
    let mut m = machine_with_lifetime(t0, 100_000);
    permit(&mut m, peer1(), t0, t0 + ms(100));
    permit(&mut m, peer2(), t0, t0 + ms(100));
    // Only peer1 carries packets after its grant.
    assert!(m.want_permission(peer1(), t0 + secs(100)).is_empty());
    assert!(m.want_permission(peer1(), t0 + secs(239)).is_empty());

    assert!(m.tick(t0 + secs(240)).is_empty(), "240 s after the request is not yet 240 s after the grant");
    assert_eq!(m.next_deadline(), t0 + ms(100) + secs(240));
    assert!(m.tick(t0 + ms(100) + secs(239)).is_empty());

    let outs = m.tick(t0 + ms(100) + secs(240));
    let req = only_send(&outs);
    assert_eq!(req.peer, Some(peer1()), "only the IP in use");
    assert_create_permission_is(req, peer1(), REALM, N1);

    // It is granted again: valid for a fresh 300 s, and the other IP is not refreshed ever.
    let granted = t0 + secs(342);
    assert!(!m.is_permitted(ip(peer1()), granted), "the first grant ran out at 300.1 s, the refresh is not answered yet");
    m.handle_packet(server(), &success_response(Method::CreatePermission, txn(req)), granted);
    assert!(m.is_permitted(ip(peer1()), granted + secs(299)));
    assert!(!m.is_permitted(ip(peer2()), t0 + secs(342)), "peer2 lapsed: nothing kept it");

    // peer1 stays in use: the next refresh is 240 s after the second grant.
    assert!(m.want_permission(peer1(), granted + secs(10)).is_empty());
    assert!(m.tick(granted + secs(239)).is_empty());
    let next = m.tick(granted + secs(240));
    assert_eq!(only_send(&next).peer, Some(peer1()));
}

#[test]
fn an_ip_that_lapsed_is_asked_for_again_on_its_next_packet() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    permit(&mut m, peer2(), t0, t0);
    m.tick(t0 + secs(240));
    let outs = m.want_permission(peer2(), t0 + secs(250));
    assert_create_permission_is(only_send(&outs), peer2(), REALM, N1);
}

#[test]
fn a_permission_that_ran_out_before_its_refresh_was_answered_is_asked_for_again() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    permit(&mut m, peer1(), t0, t0);
    m.want_permission(peer1(), t0 + secs(100));
    // The refresh goes out and is lost for good: all its transmissions pass.
    only_send(&m.tick(t0 + secs(240)));
    // The relay never answered. Past the 300 s the permission is gone and a packet asks again,
    // once the unanswered refresh has been given up.
    for at in [500u64, 1500, 3500, 7500, 15_500] {
        m.tick(t0 + secs(240) + ms(at));
    }
    assert!(!m.is_permitted(ip(peer1()), t0 + secs(301)));
    assert!(m.want_permission(peer1(), t0 + secs(277)).is_empty(), "not per packet");
    only_send(&m.want_permission(peer1(), t0 + secs(278)));
}

#[test]
fn a_permission_past_its_lifetime_with_no_failure_on_record_is_asked_for_again() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    permit(&mut m, peer1(), t0, t0);
    // No tick ran in between (the loop was busy): the first packet after the 300 s asks again.
    let outs = m.want_permission(peer1(), t0 + secs(301));
    assert_create_permission_is(only_send(&outs), peer1(), REALM, N1);
}

#[test]
fn a_438_on_a_permission_refresh_is_resent_and_the_ip_stays_permitted_meanwhile() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    permit(&mut m, peer1(), t0, t0);
    m.want_permission(peer1(), t0 + secs(10));
    let req = only_send(&m.tick(t0 + secs(240))).clone();
    assert!(m.is_permitted(ip(peer1()), t0 + secs(241)));
    let outs = m.handle_packet(
        server(),
        &error_response(Method::CreatePermission, txn(&req), 438, Some(N2), Some(REALM)),
        t0 + secs(241),
    );
    let resent = only_send(&outs);
    assert_create_permission_is(resent, peer1(), REALM, N2);
    assert!(m.want_permission(peer1(), t0 + secs(242)).is_empty(), "no second request while one is out");
    m.handle_packet(server(), &success_response(Method::CreatePermission, txn(resent)), t0 + secs(243));
    assert!(m.is_permitted(ip(peer1()), t0 + secs(243) + secs(299)));
}

// ── the loop's wake-up ───────────────────────────────────────────────────────────────

#[test]
fn next_deadline_is_the_earliest_of_the_allocation_refresh_the_retransmission_and_the_permission_refresh() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    assert_eq!(m.next_deadline(), t0 + secs(300), "the allocation refresh");

    let req = ask(&mut m, peer1(), t0 + secs(1));
    assert_eq!(m.next_deadline(), t0 + secs(1) + ms(500), "the retransmission is sooner");

    m.handle_packet(server(), &success_response(Method::CreatePermission, txn(&req)), t0 + secs(2));
    assert_eq!(m.next_deadline(), t0 + secs(242), "the permission refresh is sooner than 300 s");

    m.tick(t0 + secs(242)); // peer1 was not used after its request: it lapses
    assert_eq!(m.next_deadline(), t0 + secs(300));
}

#[test]
fn next_deadline_while_a_permission_refresh_is_outstanding_is_its_retransmission_not_the_past() {
    let t0 = Instant::now();
    let mut m = machine_with_lifetime(t0, 100_000);
    permit(&mut m, peer1(), t0, t0);
    m.want_permission(peer1(), t0 + secs(10));
    only_send(&m.tick(t0 + secs(240)));
    assert_eq!(m.next_deadline(), t0 + secs(240) + ms(500), "no busy loop on the permission's past refresh time");
}

#[test]
fn attributes_the_machine_does_not_know_in_an_error_response_are_skipped() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let req = ask(&mut m, peer1(), t0);
    let mut b = MessageBuilder::new(Method::CreatePermission, Class::Error, txn(&req));
    b.add_software("coturn");
    b.add_raw_attr(0x0009, &encode_error_code(438, "Stale Nonce"));
    b.add_nonce(N2);
    let outs = m.handle_packet(server(), &b.build_raw(), t0);
    assert_create_permission_is(only_send(&outs), peer1(), REALM, N2);
}

#[test]
fn after_the_stale_nonce_cap_the_ip_waits_out_the_cooldown_and_is_then_asked_for_again() {
    let t0 = Instant::now();
    let mut m = machine(t0);
    let mut req = ask(&mut m, peer1(), t0);
    for _ in 0..MAX_STALE_RETRIES {
        let outs = m.handle_packet(server(), &error_response(Method::CreatePermission, txn(&req), 438, Some(N2), None), t0);
        req = only_send(&outs).clone();
    }
    m.handle_packet(server(), &error_response(Method::CreatePermission, txn(&req), 438, Some(N2), None), t0);
    assert!(m.want_permission(peer1(), t0 + FAILED_COOLDOWN - ms(1)).is_empty());
    only_send(&m.want_permission(peer1(), t0 + FAILED_COOLDOWN));
}

#[test]
fn while_a_permission_refresh_is_out_packets_and_ticks_make_no_second_request_even_past_the_expiry() {
    let t0 = Instant::now();
    let mut m = machine_with_lifetime(t0, 100_000);
    permit(&mut m, peer1(), t0, t0);
    m.want_permission(peer1(), t0 + secs(10));
    // The tick is late (a busy loop): the request goes out just before the 300 s are over.
    let req = only_send(&m.tick(t0 + ms(299_900))).clone();
    assert!(m.want_permission(peer1(), t0 + ms(300_100)).is_empty(), "past the expiry, but one is out");
    let outs = m.tick(t0 + ms(300_400));
    assert_eq!(only_send(&outs).bytes, req.bytes, "only its retransmission");
}

#[test]
fn an_ip_used_before_a_refresh_but_not_after_it_lapses_at_the_next_one() {
    let t0 = Instant::now();
    let mut m = machine_with_lifetime(t0, 100_000);
    permit(&mut m, peer1(), t0, t0);
    m.want_permission(peer1(), t0 + secs(10));
    let req = only_send(&m.tick(t0 + secs(240))).clone();
    m.handle_packet(server(), &success_response(Method::CreatePermission, txn(&req)), t0 + secs(240));
    assert!(m.tick(t0 + secs(480)).is_empty(), "no packet since the second request");
}

#[test]
fn a_refresh_that_fails_just_before_the_expiry_is_not_asked_for_again_in_a_burst() {
    let t0 = Instant::now();
    let mut m = machine_with_lifetime(t0, 100_000);
    permit(&mut m, peer1(), t0, t0);
    m.want_permission(peer1(), t0 + secs(10));
    let req = only_send(&m.tick(t0 + secs(240))).clone();
    // The relay refuses the refresh 100 ms before the grant ends.
    let at = t0 + ms(299_900);
    let outs = m.handle_packet(server(), &error_response(Method::CreatePermission, txn(&req), 403, None, None), at);
    assert!(outs.iter().any(|o| matches!(o, Out::Failed(_))));
    assert!(m.want_permission(peer1(), at + FAILED_RETRY_FLOOR - ms(1)).is_empty(), "the floor holds");
    only_send(&m.want_permission(peer1(), at + FAILED_RETRY_FLOOR));
}
