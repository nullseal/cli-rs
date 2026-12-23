//! What a relay-only session offers, and that two of them really connect through a relay
//! (task 311, row 132). The relay here is a fake TURN server on 127.0.0.1 that forwards: each
//! allocation has a UDP port of its own, reachable by the addresses it has permitted.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tokio::net::UdpSocket;

use nullseal_turn::allocate::new_txn_id;
use nullseal_turn::attr::{encode_error_code, encode_xor_address, Attribute};
use nullseal_turn::message::{decode, Class, MessageBuilder, Method};

use super::event_loop::test_trace;
use super::ice_log::parse_sdp_candidates;
use super::{build_rtc, build_rtc_relay_only, setup_turn, LoopEvent, ReceiverPeer, SenderPeer, SessionMode};
use crate::api::IceServer as ApiIceServer;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// The address a client appears to have from outside, as behind a NAT: the fake relay shows the
/// client's datagrams as coming from here and delivers what is addressed here to `127.0.0.1`. It
/// differs from the client's own address (so a server-reflexive candidate is not also a host
/// candidate) and from the relay's (so a permission for one is not a permission for the other).
const NAT_PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

/// The server-reflexive address a relay that only has to be listed reports (a documentation
/// address, so it shows in an SDP beside the host candidate). Nothing is ever sent to it.
const DOC_SRFLX: &str = "192.0.2.7:41000";

struct Allocation {
    socket: Arc<UdpSocket>,
    permitted: Arc<Mutex<HashSet<IpAddr>>>,
}

/// The real addresses of the clients that hold an allocation.
type Clients = Arc<Mutex<HashSet<SocketAddr>>>;

/// Start a fake relay. `srflx` is what it reports as the client's address; `None` reports the
/// client's address outside its NAT ([`NAT_PUBLIC`]), which is what a relay would see.
async fn fake_relay(srflx: Option<SocketAddr>) -> Vec<ApiIceServer> {
    let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = server.local_addr().unwrap();
    tokio::spawn(serve(server, srflx));
    vec![ApiIceServer {
        urls: json!([format!("turn:{addr}")]),
        username: Some("user".into()),
        credential: Some("pass".into()),
    }]
}

async fn serve(server: Arc<UdpSocket>, srflx: Option<SocketAddr>) {
    let mut allocations: HashMap<SocketAddr, Allocation> = HashMap::new();
    let clients = Clients::default();
    let mut buf = vec![0u8; 65_535];
    loop {
        let Ok((n, client)) = server.recv_from(&mut buf).await else { return };
        let Some(msg) = decode(&buf[..n]) else { continue };
        let peer = msg.attrs.iter().find_map(|a| match a {
            Attribute::XorPeerAddress(p) => Some(*p),
            _ => None,
        });
        let reply = match (Method::from_code(msg.method), msg.class) {
            (Some(Method::Allocate), Class::Request) => {
                if !msg.attrs.iter().any(|a| matches!(a, Attribute::MessageIntegrity(_))) {
                    let mut b = MessageBuilder::new(Method::Allocate, Class::Error, msg.txn_id);
                    b.add_raw_attr(0x0009, &encode_error_code(401, ""));
                    b.add_realm("realm");
                    b.add_nonce("nonce");
                    b.build_raw()
                } else {
                    let allocation = match allocations.entry(client) {
                        Entry::Occupied(known) => known.into_mut(),
                        Entry::Vacant(new) => {
                            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                            let permitted = Arc::new(Mutex::new(HashSet::new()));
                            clients.lock().unwrap().insert(client);
                            tokio::spawn(to_client(socket.clone(), permitted.clone(), clients.clone(), server.clone(), client));
                            new.insert(Allocation { socket, permitted })
                        }
                    };
                    let relayed = allocation.socket.local_addr().unwrap();
                    let mut b = MessageBuilder::new(Method::Allocate, Class::Success, msg.txn_id);
                    b.add_raw_attr(0x0016, &encode_xor_address(&relayed, &msg.txn_id));
                    b.add_raw_attr(0x0020, &encode_xor_address(&srflx.unwrap_or(SocketAddr::new(NAT_PUBLIC, client.port())), &msg.txn_id));
                    b.add_lifetime(600);
                    b.build_raw()
                }
            }
            (Some(Method::CreatePermission), Class::Request) => {
                let (Some(peer), Some(a)) = (peer, allocations.get(&client)) else { continue };
                a.permitted.lock().unwrap().insert(peer.ip());
                MessageBuilder::new(Method::CreatePermission, Class::Success, msg.txn_id).build_raw()
            }
            (Some(Method::Send), Class::Indication) => {
                let data = msg.attrs.iter().find_map(|a| match a {
                    Attribute::Data(d) => Some(d),
                    _ => None,
                });
                let (Some(peer), Some(data), Some(a)) = (peer, data, allocations.get(&client)) else { continue };
                // The relay itself or a client behind its NAT, both on loopback: a candidate that
                // names anything else gets nothing.
                if [LOOPBACK, NAT_PUBLIC].contains(&peer.ip()) && a.permitted.lock().unwrap().contains(&peer.ip()) {
                    let _ = a.socket.send_to(data, (LOOPBACK, peer.port())).await;
                }
                continue;
            }
            _ => continue,
        };
        let _ = server.send_to(&reply, client).await;
    }
}

/// What arrives on an allocation's port goes to its client as a Data indication, if the source
/// has been permitted.
async fn to_client(
    socket: Arc<UdpSocket>,
    permitted: Arc<Mutex<HashSet<IpAddr>>>,
    clients: Clients,
    server: Arc<UdpSocket>,
    client: SocketAddr,
) {
    let mut buf = vec![0u8; 65_535];
    loop {
        let Ok((n, mut src)) = socket.recv_from(&mut buf).await else { return };
        // From a client's own socket: seen from the NAT's side. From another allocation: as it is.
        if clients.lock().unwrap().contains(&src) {
            src.set_ip(NAT_PUBLIC);
        }
        if !permitted.lock().unwrap().contains(&src.ip()) {
            continue;
        }
        let mut b = MessageBuilder::new(Method::Data, Class::Indication, new_txn_id());
        b.add_xor_peer_address(&src);
        b.add_raw_attr(0x0013, &buf[..n]);
        let _ = server.send_to(&b.build_raw(), client).await;
    }
}

/// The type of each candidate line in an SDP, in order.
fn candidate_types(sdp: &serde_json::Value) -> Vec<String> {
    sdp["sdp"]
        .as_str()
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("a=candidate:"))
        .map(|c| c.split_whitespace().skip_while(|w| *w != "typ").nth(1).unwrap().to_owned())
        .collect()
}

async fn gathered_types(relay_only: bool) -> Vec<String> {
    let servers = fake_relay(Some(DOC_SRFLX.parse().unwrap())).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = socket.local_addr().unwrap();
    let (mut rtc, mut gathered) = if relay_only {
        build_rtc_relay_only(local, SessionMode::Online).unwrap()
    } else {
        build_rtc(local, SessionMode::Online).unwrap()
    };
    setup_turn(&socket, local, &servers, &mut rtc, &mut gathered, relay_only)
        .await
        .expect("allocated");
    gathered.iter().map(|c| c.describe().split(' ').next().unwrap().to_owned()).collect()
}

#[tokio::test]
async fn a_relay_only_setup_gathers_the_relay_candidate_and_nothing_else() {
    assert_eq!(gathered_types(true).await, ["relay"]);
}

#[tokio::test]
async fn a_setup_that_is_not_relay_only_gathers_host_relay_and_srflx_in_that_order() {
    assert_eq!(gathered_types(false).await, ["host", "relay", "srflx"]);
}

#[tokio::test]
async fn a_relay_only_offer_and_answer_hold_no_host_and_no_srflx_candidate() {
    let servers = fake_relay(Some(DOC_SRFLX.parse().unwrap())).await;
    let sender = SenderPeer::new_relay_only(servers.clone(), Some(LOOPBACK), SessionMode::Online).await.unwrap();
    assert_eq!(candidate_types(&sender.offer_sdp_json()), ["relay"], "the offer");
    let receiver = ReceiverPeer::from_offer_relay_only(sender.offer_sdp_json(), servers, Some(LOOPBACK), SessionMode::Online)
        .await
        .unwrap();
    assert_eq!(candidate_types(&receiver.answer_sdp_json()), ["relay"], "the answer");
    sender.abandon();
    receiver.abandon();
}

#[tokio::test]
async fn an_offer_and_answer_that_are_not_relay_only_hold_host_relay_and_srflx() {
    let servers = fake_relay(Some(DOC_SRFLX.parse().unwrap())).await;
    let sender = SenderPeer::new(servers.clone(), Some(LOOPBACK), SessionMode::Online).await.unwrap();
    assert_eq!(candidate_types(&sender.offer_sdp_json()), ["host", "relay", "srflx"], "the offer");
    // The recipient is given an offer without candidates, so that it sends no check to the
    // documentation address the sender's offer names.
    let mut offer = sender.offer_sdp_json();
    let without: Vec<&str> =
        offer["sdp"].as_str().unwrap().lines().filter(|l| !l.starts_with("a=candidate:")).collect();
    offer["sdp"] = json!(format!("{}\r\n", without.join("\r\n")));
    let receiver = ReceiverPeer::from_offer(offer, servers, Some(LOOPBACK), SessionMode::Online).await.unwrap();
    assert_eq!(candidate_types(&receiver.answer_sdp_json()), ["host", "relay", "srflx"], "the answer");
    sender.abandon();
    receiver.abandon();
}

/// A relay-only sender and a relay-only recipient, one relay between them: sealed chunks sent on
/// the channel arrive whole. Both sides run the real peers and event loops. Each names the pair its
/// data uses once, relay to relay (task 312).
#[tokio::test]
async fn two_relay_only_peers_move_a_sealed_payload_through_the_relay() {
    use crate::crypto::{StreamCipher, StreamDecryptor, STREAM_CHUNK_SIZE};
    use crate::p2p::codec::{decode as decode_frame, seal_chunk, Frame};

    const PASSWORD: &str = "relay-flow-password";
    let payload: Vec<u8> = (0..80 * 1024u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let mut cipher = StreamCipher::new(PASSWORD, payload.len() as u64);
    let mut decryptor = StreamDecryptor::from_metadata(&cipher.metadata(), PASSWORD).unwrap();

    let _trace = test_trace::on();
    let _ = crate::commands::log::take_captured();

    let transfer = async {
        let servers = fake_relay(None).await;
        let mut sender = SenderPeer::new_relay_only(servers.clone(), Some(LOOPBACK), SessionMode::Online).await.unwrap();
        let mut receiver =
            ReceiverPeer::from_offer_relay_only(sender.offer_sdp_json(), servers, Some(LOOPBACK), SessionMode::Online)
                .await
                .unwrap();
        // Each side's one candidate is the address the relay gave it.
        let relayed = |sdp: serde_json::Value| parse_sdp_candidates(sdp["sdp"].as_str().unwrap())[0].addr.clone();
        let (ours, theirs) = (relayed(sender.offer_sdp_json()), relayed(receiver.answer_sdp_json()));
        sender.handle_answer(receiver.answer_sdp_json()).await.unwrap();
        assert!(matches!(sender.next_event().await, Some(LoopEvent::ChannelOpen)), "the sender's channel opens");
        assert!(matches!(receiver.next_event().await, Some(LoopEvent::ChannelOpen)), "the recipient's channel opens");

        for (index, chunk) in payload.chunks(STREAM_CHUNK_SIZE).enumerate() {
            let sealed = seal_chunk(index as u64, cipher.encrypt_chunk(chunk).unwrap());
            sender.send_binary(sealed).await.unwrap();
        }
        let mut got = Vec::new();
        while got.len() < payload.len() {
            match receiver.next_event().await {
                Some(LoopEvent::BinaryData(frame)) => match decode_frame(&frame).unwrap() {
                    Frame::Chunk { index, payload } => got.extend(decryptor.decrypt_chunk_at(payload, index).unwrap()),
                    other => panic!("only chunks were sent, got {other:?}"),
                },
                other => panic!("the channel ended after {} bytes: {}", got.len(), other.is_some()),
            }
        }
        sender.abandon();
        receiver.abandon();
        (got, ours, theirs)
    };
    let (got, ours, theirs) =
        tokio::time::timeout(Duration::from_secs(20), transfer).await.expect("the payload arrives within 20 s");
    assert!(got == payload, "the payload arrives whole ({} bytes)", got.len());

    // Each captured line starts with the log's own mark.
    let mut said: Vec<String> = crate::commands::log::take_captured()
        .iter()
        .filter_map(|line| line.find("ICE selected pair:").map(|at| line[at..].to_owned()))
        .collect();
    said.sort();
    let line = |local: &str, remote: &str| format!("ICE selected pair: local relay udp {local} \u{2194} remote relay udp {remote}");
    let mut expected = [line(&ours, &theirs), line(&theirs, &ours)];
    expected.sort();
    assert_eq!(said, expected);
}
