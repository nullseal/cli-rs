//! Async TURN client — drives the pure `nullseal-turn` AllocateMachine over UDP.
//!
//! This module owns only the socket I/O + timers. All message encoding/decoding
//! and state transitions live in the `nullseal-turn` crate (task 007).

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use nullseal_turn::allocate::{Action, AllocateMachine, Credentials, new_txn_id};

/// Result of a successful TURN allocation.
#[derive(Debug, Clone)]
pub struct TurnAllocation {
    /// The relay address allocated by the TURN server.
    pub relayed: SocketAddr,
    /// Server-reflexive address (our public IP as seen by the TURN server).
    pub srflx: SocketAddr,
    /// Lifetime in seconds.
    pub lifetime: u32,
    /// The realm and nonce the Allocate used: the control machine starts from them.
    pub realm: String,
    pub nonce: String,
}

/// UDP recv timeout for TURN messages.
const RECV_TIMEOUT: Duration = Duration::from_secs(3);
/// Max retransmissions in one Allocate exchange (UDP loss), counted over both of its messages;
/// each sends again the datagram sent last, byte for byte (RFC 8489: the same transaction ID).
const MAX_RETRANSMITS: u8 = 3;

/// Perform a TURN allocation against the given server.
///
/// Drives the pure `AllocateMachine` from `nullseal-turn` over the provided UDP socket.
/// Captures realm/nonce from the 401 challenge for use in refresh/permission calls.
/// Returns the allocation details on success.
pub async fn allocate(
    socket: &UdpSocket,
    server: SocketAddr,
    creds: Credentials,
) -> Result<TurnAllocation> {
    let txn_id = new_txn_id();
    let (mut machine, initial_msg) = AllocateMachine::start(creds.clone(), txn_id);

    socket.send_to(&initial_msg, server).await?;
    // What a missing answer makes us send again: the last message sent.
    let mut last_sent = initial_msg;

    let mut buf = [0u8; 2048];
    let mut retransmits = 0u8;
    // Track realm/nonce from the 401 challenge
    let mut captured_realm = String::new();
    let mut captured_nonce = String::new();

    loop {
        let recv_result = timeout(RECV_TIMEOUT, socket.recv_from(&mut buf)).await;

        match recv_result {
            Ok(Ok((len, _src))) => {
                // Sniff realm/nonce from 401 responses before passing to machine
                if let Some(parsed) = nullseal_turn::message::decode(&buf[..len]) {
                    for attr in &parsed.attrs {
                        match attr {
                            nullseal_turn::attr::Attribute::Realm(r) => {
                                captured_realm = r.clone();
                            }
                            nullseal_turn::attr::Attribute::Nonce(n) => {
                                captured_nonce = n.clone();
                            }
                            _ => {}
                        }
                    }
                }

                let actions = machine.handle(&buf[..len]);
                for action in actions {
                    match action {
                        Action::SendDatagram(data) => {
                            socket.send_to(&data, server).await?;
                            last_sent = data;
                        }
                        Action::Allocated(alloc) => {
                            return Ok(TurnAllocation {
                                relayed: alloc.relayed,
                                srflx: alloc.srflx,
                                lifetime: alloc.lifetime,
                                realm: captured_realm,
                                nonce: captured_nonce,
                            });
                        }
                        Action::Error(e) => {
                            return Err(anyhow!("TURN allocate failed: {}", e));
                        }
                    }
                }
            }
            Ok(Err(e)) => {
                return Err(anyhow!("UDP recv error: {}", e));
            }
            Err(_timeout) => {
                retransmits += 1;
                if retransmits > MAX_RETRANSMITS {
                    return Err(anyhow!("TURN allocate timed out after {} retransmits", MAX_RETRANSMITS));
                }
                socket.send_to(&last_sent, server).await?;
            }
        }
    }
}

/// Parse a TURN URI (e.g. "turn:host:port") into a SocketAddr.
pub fn parse_turn_uri(uri: &str) -> Result<SocketAddr> {
    let stripped = uri
        .strip_prefix("turn:")
        .or_else(|| uri.strip_prefix("turns:"))
        .unwrap_or(uri);
    // Handle "host:port" or "host:port?transport=udp"
    let addr_part = stripped.split('?').next().unwrap_or(stripped);
    addr_part
        .parse::<SocketAddr>()
        .or_else(|_| {
            // Try resolving as hostname:port
            use std::net::ToSocketAddrs;
            addr_part
                .to_socket_addrs()
                .map_err(|e| anyhow!("failed to resolve TURN URI '{}': {}", uri, e))?
                .next()
                .ok_or_else(|| anyhow!("no addresses resolved for TURN URI '{}'", uri))
        })
}

// ── Integration test (gated with #[ignore]) ─────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_turn_uri_ip_port() {
        let addr = parse_turn_uri("turn:127.0.0.1:3478").unwrap();
        assert_eq!(addr, "127.0.0.1:3478".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_turn_uri_bare_ip_port() {
        let addr = parse_turn_uri("127.0.0.1:3478").unwrap();
        assert_eq!(addr, "127.0.0.1:3478".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_turn_uri_with_query() {
        let addr = parse_turn_uri("turn:127.0.0.1:3478?transport=udp").unwrap();
        assert_eq!(addr, "127.0.0.1:3478".parse::<SocketAddr>().unwrap());
    }

    // ── a lost datagram (task 311, row 136) ──

    use nullseal_turn::attr::{encode_error_code, encode_xor_address, Attribute};
    use nullseal_turn::message::{decode, Class, MessageBuilder, Method};

    /// Run `allocate` against a relay that answers the `n`th request it receives (from 0) only if
    /// `answers(n, authenticated)` says so; request number `stale`, if answered, gets a 438 with a
    /// new nonce. Returns the result, every datagram the relay received and how long `allocate`
    /// took. The clock runs in real time, except that the client's wait for a dropped request is
    /// passed at once.
    async fn allocate_against(
        answers: fn(usize, bool) -> bool,
        stale: Option<usize>,
    ) -> (Result<TurnAllocation>, Vec<Vec<u8>>, Duration) {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = relay.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let creds = Credentials { username: "user".into(), password: "pass".into() };
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let serving = async {
            let mut buf = [0u8; 2048];
            loop {
                let (n, from) = relay.recv_from(&mut buf).await.unwrap();
                let msg = decode(&buf[..n]).unwrap();
                let authenticated = msg.attrs.iter().any(|a| matches!(a, Attribute::MessageIntegrity(_)));
                seen.push(buf[..n].to_vec());
                if !answers(seen.len() - 1, authenticated) {
                    // Lost: let the client's wait pass at once. The clock is stopped only here,
                    // never while a datagram is on its way.
                    tokio::time::pause();
                    tokio::time::advance(RECV_TIMEOUT).await;
                    tokio::time::resume();
                    continue;
                }
                let txn = msg.txn_id;
                let is_stale = stale == Some(seen.len() - 1);
                let class = if authenticated && !is_stale { Class::Success } else { Class::Error };
                let mut b = MessageBuilder::new(Method::Allocate, class, txn);
                if is_stale {
                    b.add_raw_attr(0x0009, &encode_error_code(438, ""));
                    b.add_realm("realm");
                    b.add_nonce("new-nonce");
                } else if authenticated {
                    b.add_raw_attr(0x0016, &encode_xor_address(&"192.0.2.50:49152".parse().unwrap(), &txn));
                    b.add_raw_attr(0x0020, &encode_xor_address(&from, &txn));
                    b.add_lifetime(600);
                } else {
                    b.add_raw_attr(0x0009, &encode_error_code(401, ""));
                    b.add_realm("realm");
                    b.add_nonce("nonce");
                }
                relay.send_to(&b.build_raw(), from).await.unwrap();
            }
        };
        let started = tokio::time::Instant::now();
        let result = tokio::select! {
            result = allocate(&socket, server, creds) => result,
            () = serving => unreachable!("the relay serves until the allocation ends"),
        };
        (result, seen, started.elapsed())
    }

    fn assert_about(took: Duration, seconds: u64) {
        let expected = Duration::from_secs(seconds);
        assert!(took >= expected && took < expected + Duration::from_secs(1), "took {took:?}, not {seconds} s");
    }

    #[tokio::test]
    async fn a_lost_authenticated_allocate_is_sent_again_byte_for_byte() {
        // Request 0 is answered with the 401, request 1 (authenticated) is lost.
        let (result, seen, took) = allocate_against(|n, _| n != 1, None).await;
        result.expect("allocated on the second authenticated Allocate");
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[1], seen[2], "the same bytes, transaction ID included");
        assert_about(took, 3);
    }

    #[tokio::test]
    async fn a_lost_401_is_recovered_by_sending_the_first_message_again() {
        let (result, seen, took) = allocate_against(|n, _| n != 0, None).await;
        result.expect("allocated");
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0], seen[1]);
        assert_about(took, 3);
    }

    #[tokio::test]
    async fn a_relay_that_never_answers_fails_after_four_sends_and_12_s() {
        let (result, seen, took) = allocate_against(|_, _| false, None).await;
        assert_eq!(result.unwrap_err().to_string(), "TURN allocate timed out after 3 retransmits");
        assert_eq!(seen.len(), 4);
        assert_about(took, 12);
    }

    #[tokio::test]
    async fn the_retransmissions_are_counted_over_the_whole_exchange() {
        // Two 401s are lost (6 s), then no authenticated Allocate is answered: one
        // retransmission is left.
        let (result, seen, took) = allocate_against(|n, authenticated| !authenticated && n == 2, None).await;
        assert!(result.is_err());
        assert_eq!(seen.len(), 5, "three unauthenticated, two authenticated");
        assert_eq!(seen[3], seen[4]);
        assert_about(took, 12);
    }

    #[tokio::test]
    async fn after_a_438_the_allocate_with_the_new_nonce_is_the_one_sent_again() {
        // 401, then 438 to the authenticated Allocate; the one with the new nonce is lost once.
        let (result, seen, took) = allocate_against(|n, _| n != 2, Some(1)).await;
        assert_eq!(result.expect("allocated").nonce, "new-nonce");
        assert_eq!(seen.len(), 4);
        assert_ne!(seen[1], seen[2], "the 438 is answered with a new message");
        assert_eq!(seen[2], seen[3], "which is the one sent again");
        assert_about(took, 3);
    }

    /// Integration test against a running coturn server.
    ///
    /// **Prerequisites:**
    /// 1. Start coturn with TURN enabled (not stun-only):
    ///    ```
    ///    docker compose -f docker-compose.coturn.yml up -d
    ///    ```
    ///    The compose file must be configured with `--lt-cred-mech` and a test user.
    ///    See `docs/guides/setup.md` for the required coturn configuration.
    ///
    /// 2. Run this test:
    ///    ```
    ///    cargo test -p nullseal turn_integration -- --ignored
    ///    ```
    #[tokio::test]
    #[ignore]
    async fn turn_integration_allocate_against_coturn() {
        // These match the coturn config in docker-compose.coturn.yml
        let server: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        let creds = Credentials {
            username: "nullseal".to_string(),
            password: "nullseal-turn-test".to_string(),
        };

        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let alloc = allocate(&socket, server, creds).await.unwrap();

        println!("=== TURN Allocation Succeeded ===");
        println!("  Relayed address: {}", alloc.relayed);
        println!("  Server-reflexive: {}", alloc.srflx);
        println!("  Lifetime: {}s", alloc.lifetime);
        println!("  Realm: {}", alloc.realm);
        println!("  Nonce: {}", alloc.nonce);

        assert_ne!(alloc.relayed.port(), 0);
        assert_ne!(alloc.srflx.port(), 0);
        assert!(alloc.lifetime > 0);

        // CreatePermission and Refresh are the control machine's job (`nullseal_turn::control`,
        // task 288), tested there with a fake clock and here only through the event loop.
        println!("=== TURN allocation verified ===");
    }
}
