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
/// Max retransmissions for the initial unauthenticated Allocate (UDP loss).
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
                socket.send_to(&initial_msg, server).await?;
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
