/// Embedded Socket.IO v4 server + minimal single-session P2P relay for local mode.
///
/// Mirrors the core gateway's `/p2p` namespace semantics (join, both-ready, relay,
/// peer-disconnected) without DB/auth/rate-limit — just enough for two LAN peers
/// to find each other.
///
/// Since task 128 both `--local` flows (single payload and `--sync`) carry their
/// data on a TCP connection of their own, so the relay's whole job is: pair the
/// two peers (`join`, `both-ready`), pass the recipient's transport marker to the
/// sender, relay the sender's data-port announcement (`p2p:metadata`) and the
/// completion handshake. No offer, answer, ICE, progress or acknowledgement
/// counter crosses it any more.

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::json;
use socketioxide::extract::{Data, SocketRef};
use socketioxide::SocketIo;
use tokio::sync::Mutex;

// ── Session state ─────────────────────────────────────────────────────────────

#[derive(Default)]
struct Relay {
    generation: u64,
    sender_present: bool,
    recipient_present: bool,
    /// "(re-)joined since the last both-ready". both-ready only fires once BOTH
    /// have joined, then both are cleared, so a peer that joins again waits for
    /// the other to join again before the pair is announced a second time.
    sender_armed: bool,
    recipient_armed: bool,
    /// The recipient's `localData` join marker (naming the TCP data transport and
    /// its version), handed to the sender inside `p2p:both-ready` so it can refuse
    /// a recipient that does not speak it. `None` = the join carried no marker.
    recipient_local_data: Option<serde_json::Value>,
    /// role of each socket id
    roles: std::collections::HashMap<String, String>,
    /// Test-only: every event the relay RECEIVES from a peer, with the role that
    /// sent it and the payload as sent (not what it forwards).
    #[cfg(test)]
    received: Option<Received>,
}

/// What a recording relay heard: `(role, event, payload)` in arrival order.
#[cfg(test)]
pub(crate) type Received = Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>>;

/// Note an event the relay received (test builds record it; see `received`).
#[cfg(test)]
async fn heard(state: &RelayState, socket: &SocketRef, event: &str, payload: &serde_json::Value) {
    let relay = state.lock().await;
    if let Some(received) = &relay.received {
        let role = if event == "p2p:join" {
            payload["role"].as_str().unwrap_or("").to_owned()
        } else {
            relay.roles.get(&socket.id.to_string()).cloned().unwrap_or_default()
        };
        received.lock().unwrap().push((role, event.to_owned(), payload.clone()));
    }
}

/// Production builds record nothing.
#[cfg(not(test))]
async fn heard(_state: &RelayState, _socket: &SocketRef, _event: &str, _payload: &serde_json::Value) {}

type RelayState = Arc<Mutex<Relay>>;

const ROOM: &str = "session";

// ── Public API ────────────────────────────────────────────────────────────────

/// Start the local Socket.IO server on an ephemeral port and return the bound address.
/// The returned `JoinHandle` runs until dropped/aborted.
pub async fn start(ip: &str) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)> {
    start_with(ip, Arc::new(Mutex::new(Relay::default()))).await
}

/// [`start`], also returning a record of everything the relay receives.
#[cfg(test)]
pub(crate) async fn start_recording(
    ip: &str,
) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>, Received)> {
    let received: Received = Default::default();
    let relay = Relay { received: Some(received.clone()), ..Relay::default() };
    start_with(ip, Arc::new(Mutex::new(relay))).await.map(|(addr, handle)| (addr, handle, received))
}

async fn start_with(
    ip: &str,
    relay: RelayState,
) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)> {
    let (layer, io) = SocketIo::new_layer();

    let state = relay.clone();
    io.ns("/p2p", move |socket: SocketRef| {
        let state = state.clone();
        register_handlers(socket, state);
        async {}
    });

    let app = axum::Router::new().layer(layer);

    let listener = tokio::net::TcpListener::bind(format!("{ip}:0")).await?;
    let addr = listener.local_addr()?;
    crate::commands::log::step(&format!("Local relay server on {addr}"));

    // Spawned as a bare future: it never finishes until aborted.
    let handle = tokio::spawn(axum::serve(listener, app).into_future());

    Ok((addr, handle))
}

// ── Handler registration ──────────────────────────────────────────────────────

fn register_handlers(socket: SocketRef, state: RelayState) {
    // p2p:join
    {
        let st = state.clone();
        socket.on("p2p:join", move |socket: SocketRef, Data(payload): Data<serde_json::Value>| {
            let st = st.clone();
            async move {
                let role = payload["role"].as_str().unwrap_or("").to_owned();
                heard(&st, &socket, "p2p:join", &payload).await;
                let sid = socket.id.to_string();
                socket.join(ROOM);

                let mut relay = st.lock().await;
                relay.roles.insert(sid, role.clone());
                match role.as_str() {
                    "sender" => { relay.sender_present = true; relay.sender_armed = true; }
                    "recipient" => {
                        relay.recipient_present = true;
                        relay.recipient_armed = true;
                        relay.recipient_local_data = payload.get("localData").cloned();
                    }
                    _ => return,
                }

                let _ = socket.emit("p2p:joined", &json!({
                    "state": "JOINED",
                    "generation": relay.generation,
                    "senderConnected": relay.sender_present,
                    "recipientConnected": relay.recipient_present,
                }));

                // both-ready only once BOTH peers have (re-)joined since the last
                // negotiation, then disarm — so a re-joining sender waits for the
                // recipient to re-arm before re-offering (resume race fix).
                if relay.sender_armed && relay.recipient_armed {
                    relay.generation += 1;
                    relay.sender_armed = false;
                    relay.recipient_armed = false;
                    let gen = relay.generation;
                    let marker = relay.recipient_local_data.clone();
                    drop(relay);
                    let _ = socket
                        .within(ROOM)
                        .emit("p2p:both-ready", &json!({ "generation": gen, "recipientLocalData": marker }))
                        .await;
                }
            }
        });
    }

    // The sender's data-port announcement: forward to the other peer.
    {
        let st = state.clone();
        socket.on("p2p:metadata", move |socket: SocketRef, Data(payload): Data<serde_json::Value>| {
            let st = st.clone();
            async move {
                heard(&st, &socket, "p2p:metadata", &payload).await;
                let _ = socket.to(ROOM).emit("p2p:metadata", &payload).await;
            }
        });
    }

    // p2p:complete
    {
        let st = state.clone();
        socket.on("p2p:complete", move |socket: SocketRef, Data(payload): Data<serde_json::Value>| {
            let st = st.clone();
            async move {
                heard(&st, &socket, "p2p:complete", &payload).await;
                let _ = socket.to(ROOM).emit("p2p:complete", &payload).await;
                let _ = socket.within(ROOM).emit("p2p:both-completed", &json!({})).await;
            }
        });
    }

    // p2p:delete
    {
        let st = state.clone();
        socket.on("p2p:delete", move |socket: SocketRef, Data(payload): Data<serde_json::Value>| {
            let st = st.clone();
            async move {
                heard(&st, &socket, "p2p:delete", &payload).await;
                let _ = socket.within(ROOM).emit("p2p:deleted", &json!({})).await;
            }
        });
    }

    // Test-only: record every event no handler above takes, so a regression that
    // makes a peer emit one (an acknowledgement counter, an offer) is seen by the
    // tests that assert the exact set of events a transfer puts on the relay. The
    // relay still forwards nothing for them.
    #[cfg(test)]
    {
        use socketioxide::extract::{Event, TryData};
        let st = state.clone();
        socket.on_fallback(move |socket: SocketRef, Event(event): Event, TryData(payload): TryData<serde_json::Value>| {
            let st = st.clone();
            async move {
                heard(&st, &socket, &event, &payload.unwrap_or(serde_json::Value::Null)).await;
            }
        });
    }

    // Disconnect
    {
        let st = state.clone();
        socket.on_disconnect(move |socket: SocketRef| {
            let st = st.clone();
            async move {
                let sid = socket.id.to_string();
                let mut relay = st.lock().await;
                if let Some(role) = relay.roles.remove(&sid) {
                    match role.as_str() {
                        "sender" => { relay.sender_present = false; relay.sender_armed = false; }
                        "recipient" => {
                            relay.recipient_present = false;
                            relay.recipient_armed = false;
                        }
                        _ => {}
                    }
                    drop(relay);
                    let _ = socket.to(ROOM).emit("p2p:peer-disconnected", &json!({ "role": role })).await;
                }
            }
        });
    }
}

/// A client of the relay (`join` as `role`, no proof), shared with the tests of
/// the flows that talk to it.
#[cfg(test)]
pub(crate) async fn connect_client(
    addr: SocketAddr,
    role: &str,
) -> nullseal_p2p_control::control::P2PControl<nullseal_p2p_control::transport::SocketIoTransport> {
    use nullseal_p2p_control::control::P2PControl;
    use nullseal_p2p_control::transport::SocketIoTransport;
    use nullseal_socketio::transport::TungsteniteWs;
    let ws_url = format!("ws://{addr}/socket.io/?EIO=4&transport=websocket");
    let ws = TungsteniteWs::connect(&ws_url).await.unwrap();
    let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
    let control = P2PControl::new(transport, evts);
    control.join("local", role, None).unwrap();
    control
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use nullseal_p2p_control::control::{P2PControl, Role};
    use nullseal_p2p_control::transport::SocketIoTransport;
    use nullseal_socketio::transport::TungsteniteWs;
    use tokio::sync::mpsc::UnboundedReceiver;

    async fn recv_timeout<U>(rx: &mut UnboundedReceiver<U>) -> Option<U> {
        tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .ok()
            .flatten()
    }

    /// Drives the relay with two loopback crate-B clients: join sender + recipient
    /// → both receive both-ready; relay one announcement → only the other peer gets it;
    /// drop one → the other gets peer-disconnected.
    #[tokio::test]
    async fn relay_routes_both_ready_announcement_and_disconnect() {
        let (addr, _handle) = start("127.0.0.1").await.unwrap();

        // Sender joins first.
        let mut sender = connect_client(addr, "sender").await;
        recv_timeout(&mut sender.events.joined)
            .await
            .expect("sender joined");

        // Recipient joins → both-ready fires for both peers.
        let mut recipient = connect_client(addr, "recipient").await;
        recv_timeout(&mut recipient.events.joined)
            .await
            .expect("recipient joined");

        assert!(
            recv_timeout(&mut sender.events.both_ready).await.is_some(),
            "sender must receive both-ready"
        );
        assert!(
            recv_timeout(&mut recipient.events.both_ready).await.is_some(),
            "recipient must receive both-ready"
        );

        // Sender relays its data-port announcement → only the recipient gets it.
        sender
            .metadata(&json!({ "type": "localTcp", "host": "127.0.0.1", "port": 1 }))
            .unwrap();
        assert!(
            recv_timeout(&mut recipient.events.metadata).await.is_some(),
            "recipient must receive the relayed announcement"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(400), sender.events.metadata.recv())
                .await
                .is_err(),
            "sender must not receive its own announcement"
        );

        // Drop the sender → recipient gets peer-disconnected.
        drop(sender);
        let ev = recv_timeout(&mut recipient.events.peer_disconnected)
            .await
            .expect("recipient must receive peer-disconnected");
        assert_eq!(ev["role"], "sender");
    }

    // ── the relayed announcement, the join marker, complete / delete (task 095:
    //    the relay's handlers had no test; task 128 trimmed them to what the
    //    TCP data transports still use) ───────────────────────────────────

    /// A sender and a recipient, both joined and both-ready.
    async fn paired(addr: SocketAddr) -> (P2PControl<SocketIoTransport>, P2PControl<SocketIoTransport>) {
        let mut sender = connect_client(addr, "sender").await;
        recv_timeout(&mut sender.events.joined).await.expect("sender joined");
        let mut recipient = connect_client(addr, "recipient").await;
        recv_timeout(&mut recipient.events.joined).await.expect("recipient joined");
        recv_timeout(&mut sender.events.both_ready).await.expect("both-ready");
        (sender, recipient)
    }

    #[tokio::test]
    async fn the_relay_passes_the_recipients_join_marker_to_the_sender_in_both_ready() {
        use nullseal_p2p_control::transport::ControlTransport;
        let (addr, _handle) = start("127.0.0.1").await.unwrap();
        let mut sender = connect_client(addr, "sender").await;
        recv_timeout(&mut sender.events.joined).await.expect("sender joined");

        let ws_url = format!("ws://{addr}/socket.io/?EIO=4&transport=websocket");
        let ws = TungsteniteWs::connect(&ws_url).await.unwrap();
        let (recipient, mut recipient_events) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
        recipient.emit("p2p:join", &crate::commands::local_tcp::recipient_join()).unwrap();
        let joined = recv_timeout(&mut recipient_events.joined).await.expect("recipient joined");
        assert!(joined.get("lastChunkOffset").is_none(), "the relay keeps no resume checkpoint any more");

        let ready = recv_timeout(&mut sender.events.both_ready).await.expect("both-ready");
        assert_eq!(ready["recipientLocalData"], crate::commands::local_tcp::join_marker());
        crate::commands::local_tcp::check_recipient(&ready).unwrap();
    }

    #[tokio::test]
    async fn a_recipient_that_joined_without_a_marker_is_reported_to_the_sender_as_unsupported() {
        let (addr, _handle) = start("127.0.0.1").await.unwrap();
        let mut sender = connect_client(addr, "sender").await;
        recv_timeout(&mut sender.events.joined).await.expect("sender joined");
        let _old_recipient = connect_client(addr, "recipient").await;
        let ready = recv_timeout(&mut sender.events.both_ready).await.expect("both-ready");
        assert!(ready["recipientLocalData"].is_null());
        assert_eq!(crate::commands::local_tcp::check_recipient(&ready).unwrap_err().to_string(), crate::commands::local_tcp::OLD_RECIPIENT);
    }

    #[tokio::test]
    async fn only_the_announcement_completion_and_deletion_are_relayed_not_webrtc_negotiation() {
        let (addr, _handle) = start("127.0.0.1").await.unwrap();
        let (sender, mut recipient) = paired(addr).await;

        sender.offer(&json!({"type": "offer", "sdp": "v=0"})).unwrap();
        sender.answer(&json!({"sdp": "a"})).unwrap();
        sender.ice(&json!({"candidate": "c"})).unwrap();
        sender.progress(Role::Sender).unwrap();
        sender.ack(7).unwrap();
        sender.request(4).unwrap();
        sender.dc_status(true).unwrap();
        sender.metadata(&json!({"type": "localTcp", "host": "127.0.0.1", "port": 9})).unwrap();

        // The announcement arrives, and it is the first and only thing that does.
        assert_eq!(recv_timeout(&mut recipient.events.metadata).await.unwrap()["port"], 9);
        let quiet = Duration::from_millis(300);
        assert!(tokio::time::timeout(quiet, recipient.events.offer.recv()).await.is_err());
        assert!(tokio::time::timeout(quiet, recipient.events.answer.recv()).await.is_err());
        assert!(tokio::time::timeout(quiet, recipient.events.ice.recv()).await.is_err());
        assert!(tokio::time::timeout(quiet, recipient.events.progress.recv()).await.is_err());
        assert!(tokio::time::timeout(quiet, recipient.events.ack.recv()).await.is_err());
        assert!(tokio::time::timeout(quiet, recipient.events.request.recv()).await.is_err());
        assert!(tokio::time::timeout(quiet, recipient.events.dc_status.recv()).await.is_err());
    }

    #[tokio::test]
    async fn complete_is_relayed_and_announced_to_both_and_delete_reaches_both() {
        let (addr, _handle) = start("127.0.0.1").await.unwrap();
        let (mut sender, mut recipient) = paired(addr).await;

        recipient.complete(Role::Recipient).unwrap();
        assert_eq!(recv_timeout(&mut sender.events.complete).await.unwrap()["role"], "recipient");
        assert!(recv_timeout(&mut sender.events.both_completed).await.is_some());
        assert!(recv_timeout(&mut recipient.events.both_completed).await.is_some());

        sender.delete().unwrap();
        assert!(recv_timeout(&mut sender.events.deleted).await.is_some());
        assert!(recv_timeout(&mut recipient.events.deleted).await.is_some());
    }

    #[tokio::test]
    async fn a_socket_that_never_joined_or_joined_with_an_unknown_role_leaves_quietly() {
        let (addr, _handle) = start("127.0.0.1").await.unwrap();
        let (mut sender, _recipient) = paired(addr).await;

        // Connected but never joined: nothing to clean up on disconnect.
        let ws_url = format!("ws://{addr}/socket.io/?EIO=4&transport=websocket");
        let ws = TungsteniteWs::connect(&ws_url).await.unwrap();
        let (transport, _evts) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
        drop(transport);
        // An unknown role is remembered but matches neither peer slot.
        drop(connect_client(addr, "observer").await);

        // Only the socket that had joined (with its unknown role) is announced, as
        // the relay has always done; the one that never joined leaves no trace.
        let ev = recv_timeout(&mut sender.events.peer_disconnected).await.unwrap();
        assert_eq!(ev["role"], "observer");
        assert!(
            tokio::time::timeout(Duration::from_millis(400), sender.events.peer_disconnected.recv()).await.is_err(),
            "exactly one announcement"
        );
    }

    /// The relay forwards whatever a joined peer sends, unchanged: a recipient's
    /// `{role, checksum}` complete reaches the sender as sent, and both sides are
    /// told both-completed. (A sender refuses a recipient without the join
    /// marker at both-ready, so this is the relay's behaviour, not a transfer
    /// flow; see docs/architecture/logic/cli-signaling.md for how the CLI reads
    /// the event.)
    #[tokio::test]
    async fn a_complete_with_a_checksum_from_a_joined_recipient_is_relayed_unchanged() {
        use nullseal_p2p_control::transport::ControlTransport;
        let (addr, _handle) = start("127.0.0.1").await.unwrap();
        let mut sender = connect_client(addr, "sender").await;
        recv_timeout(&mut sender.events.joined).await.unwrap();

        let ws_url = format!("ws://{addr}/socket.io/?EIO=4&transport=websocket");
        let ws = TungsteniteWs::connect(&ws_url).await.unwrap();
        let (old_recipient, mut old_recipient_events) = {
            let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
            (transport, evts)
        };
        old_recipient.emit("p2p:join", &json!({"sessionId": "local", "role": "recipient"})).unwrap();
        recv_timeout(&mut old_recipient_events.joined).await.unwrap();
        old_recipient.emit("p2p:complete", &json!({"role": "recipient", "checksum": "unknown-sum"})).unwrap();

        let relayed = recv_timeout(&mut sender.events.complete).await.unwrap();
        assert_eq!(relayed, json!({"role": "recipient", "checksum": "unknown-sum"}), "relayed unchanged");
        assert!(recv_timeout(&mut sender.events.both_completed).await.is_some());
        assert!(recv_timeout(&mut old_recipient_events.both_completed).await.is_some());
    }

    /// The recording relay hears the events it has a handler for and, through
    /// the test-only fallback, every other one a peer emits — with the role that
    /// sent it and the payload as sent — and forwards the unhandled ones nowhere.
    #[tokio::test]
    async fn the_recording_relay_hears_handled_and_unhandled_events_per_role() {
        let (addr, _handle, received) = start_recording("127.0.0.1").await.unwrap();
        let (sender, mut recipient) = paired(addr).await;

        sender.metadata(&json!({"type": "localTcp", "host": "127.0.0.1", "port": 9})).unwrap();
        sender.ack(7).unwrap();
        recipient.request(4).unwrap();
        recipient.complete(Role::Recipient).unwrap();
        sender.delete().unwrap();
        assert!(recv_timeout(&mut recipient.events.deleted).await.is_some());
        assert!(recv_timeout(&mut recipient.events.metadata).await.is_some());
        assert!(
            tokio::time::timeout(Duration::from_millis(300), recipient.events.ack.recv()).await.is_err(),
            "an unhandled event is recorded, not forwarded"
        );

        // Handlers of one peer may run side by side, so give them a moment and
        // compare the sets, not the arrival order.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let recorded = received.lock().unwrap().len();
        assert_eq!(recorded, 7, "every event was recorded");
        let heard: Vec<(String, String)> = received.lock().unwrap().iter().map(|(r, e, _)| (r.clone(), e.clone())).collect();
        let said_by = |role: &str| -> Vec<&str> {
            let mut events: Vec<&str> = heard.iter().filter(|(r, _)| r == role).map(|(_, e)| e.as_str()).collect();
            events.sort_unstable();
            events
        };
        assert_eq!(said_by("sender"), ["p2p:ack", "p2p:delete", "p2p:join", "p2p:metadata"]);
        assert_eq!(said_by("recipient"), ["p2p:complete", "p2p:join", "p2p:request"]);
        let log = received.lock().unwrap();
        assert!(log.iter().any(|(r, e, p)| r == "sender" && e == "p2p:ack" && p.to_string().contains('7')), "the payload is recorded as sent: {log:?}");
    }

    #[tokio::test]
    async fn a_join_with_an_unknown_role_is_ignored() {
        let (addr, _handle) = start("127.0.0.1").await.unwrap();
        let mut stranger = connect_client(addr, "observer").await;
        assert!(
            tokio::time::timeout(Duration::from_millis(400), stranger.events.joined.recv()).await.is_err(),
            "no joined for a role the relay does not know"
        );
    }

    #[tokio::test]
    async fn starting_on_an_address_that_cannot_be_bound_is_an_error() {
        assert!(start("203.0.113.1").await.is_err());
    }
}
