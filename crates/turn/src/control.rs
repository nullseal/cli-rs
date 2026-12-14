//! Pure TURN control machine (sans-I/O): CreatePermission and Refresh after Allocate.
//!
//! `AllocateMachine` ends when the allocation exists. From then on the client must keep it
//! alive and permit each peer IP, and the relay may answer any of these requests with
//! `438 Stale Nonce` (RFC 8489 section 9.2.5: take NONCE and REALM from the error,
//! derive the key again, resend with a new transaction ID). This machine does that, and:
//!
//! - records every outstanding CreatePermission and Refresh by transaction ID, and accepts an
//!   answer only from the relay's own address, for a transaction it has outstanding, of the
//!   method it asked;
//! - retransmits an unanswered request on the RFC 8489 schedule (500 ms, doubling,
//!   `MAX_TRANSMISSIONS` in all), then reports it once;
//! - gives up on 403, 437 or any other error, and reports it once;
//! - marks a peer IP permitted only when its success arrives, for 300 s;
//! - asks again, 240 s after the grant, for each IP that carried a packet since its request;
//! - sends the allocation Refresh at half its lifetime.
//!
//! No sockets and no clock: every call takes `now`, and `next_deadline` says when to call
//! `tick` next. The driver sends what `Out::Send` carries (to the relay) and reports what
//! `Out::Failed` carries. Nothing here logs; the NONCE, USERNAME, key and password never leave
//! the machine except inside the requests it builds, which MESSAGE-INTEGRITY authenticates.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::allocate::{build_create_permission, build_refresh, new_txn_id, Credentials};
use crate::attr::Attribute;
use crate::auth;
use crate::message::{self, Class, Method};

/// A permission lives 300 s at the relay (RFC 8656 section 9).
pub const PERMISSION_LIFETIME: Duration = Duration::from_secs(300);
/// A permission still in use is asked for again this long after it was granted.
pub const PERMISSION_REFRESH_AFTER: Duration = Duration::from_secs(240);
/// First retransmission timeout (RFC 8489 section 6.2.1).
pub const INITIAL_RTO: Duration = Duration::from_millis(500);
/// Transmissions of one request, the first included, before it is reported as unanswered.
pub const MAX_TRANSMISSIONS: u8 = 5;
/// Stale-nonce (438) resends one request may take before it is reported.
pub const MAX_STALE_RETRIES: u8 = 3;
/// After a final failure for a peer IP, no new request for it before this has passed.
pub const FAILED_COOLDOWN: Duration = Duration::from_secs(60);

/// The shortest wait before a permission whose refresh failed is asked for again.
pub const FAILED_RETRY_FLOOR: Duration = Duration::from_secs(1);

/// Which request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    CreatePermission,
    Refresh,
}

impl RequestKind {
    fn method(self) -> Method {
        match self {
            RequestKind::CreatePermission => Method::CreatePermission,
            RequestKind::Refresh => Method::Refresh,
        }
    }
}

/// Why a request was given up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// The relay answered with an error that is not recoverable (403, 437, ...).
    ErrorResponse { code: u16, reason: String },
    /// 438 again and again: `MAX_STALE_RETRIES` resends did not help.
    StaleNonceLimit,
    /// `MAX_TRANSMISSIONS` transmissions got no answer.
    NoAnswer,
}

/// A request given up, to be reported once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub kind: RequestKind,
    pub peer: Option<SocketAddr>,
    pub cause: Cause,
}

/// A datagram for the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub bytes: Vec<u8>,
    pub kind: RequestKind,
    pub peer: Option<SocketAddr>,
}

/// What the machine asks of the driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    Send(Request),
    Failed(Failure),
}

/// One request waiting for its answer.
struct Pending {
    txn_id: [u8; 12],
    kind: RequestKind,
    peer: Option<SocketAddr>,
    bytes: Vec<u8>,
    transmissions: u8,
    rto: Duration,
    deadline: Instant,
    stale_retries: u8,
}

impl Pending {
    fn request(&self) -> Request {
        Request { bytes: self.bytes.clone(), kind: self.kind, peer: self.peer }
    }
}

enum PeerState {
    /// Asked for, not granted yet (a request is outstanding).
    Pending,
    /// Granted: valid until `expires`, to be asked for again at `refresh_at` if still in use.
    Permitted { expires: Instant, refresh_at: Instant },
    /// Given up; no new request before `retry_at`.
    Failed { retry_at: Instant },
}

struct Peer {
    /// An address of this IP seen in a packet, used to build the request.
    addr: SocketAddr,
    state: PeerState,
    /// A packet went to this IP since its last request was made.
    used: bool,
}

/// The machine.
pub struct TurnControl {
    creds: Credentials,
    server: SocketAddr,
    realm: String,
    nonce: String,
    key: [u8; 16],
    lifetime: u32,
    refresh_interval: Duration,
    next_refresh: Instant,
    pending: Vec<Pending>,
    peers: HashMap<IpAddr, Peer>,
}

impl TurnControl {
    /// Start after a successful Allocate: `realm` and `nonce` are the ones its request used,
    /// `lifetime` is the allocation's, in seconds. `server` is the relay's address, the only
    /// source an answer is accepted from.
    pub fn new(
        creds: Credentials,
        server: SocketAddr,
        realm: &str,
        nonce: &str,
        lifetime: u32,
        now: Instant,
    ) -> Self {
        let key = auth::long_term_key(&creds.username, realm, &creds.password);
        // Half the lifetime; never zero, so a bad lifetime cannot make the refresh fire in a loop.
        let refresh_interval = Duration::from_secs((lifetime / 2).max(1) as u64);
        Self {
            creds,
            server,
            realm: realm.to_string(),
            nonce: nonce.to_string(),
            key,
            lifetime,
            refresh_interval,
            next_refresh: now + refresh_interval,
            pending: Vec::new(),
            peers: HashMap::new(),
        }
    }

    /// A packet is about to go out through the relay to `peer`. Returns the request that asks
    /// for its permission, when one is due: not while one is outstanding, not while the IP is
    /// permitted, and not during the cooldown after a final failure.
    pub fn want_permission(&mut self, peer: SocketAddr, now: Instant) -> Vec<Out> {
        let ip = peer.ip();
        let permission_outstanding = self.has_pending_permission(ip);
        let due = match self.peers.get_mut(&ip) {
            None => true,
            Some(p) => {
                p.used = true;
                match p.state {
                    PeerState::Pending => false,
                    PeerState::Permitted { expires, .. } => now >= expires && !permission_outstanding,
                    PeerState::Failed { retry_at } => now >= retry_at,
                }
            }
        };
        if !due {
            return Vec::new();
        }
        let peer_entry = self.peer_entry(peer);
        peer_entry.state = PeerState::Pending;
        peer_entry.used = false;
        vec![Out::Send(self.start(RequestKind::CreatePermission, Some(peer), now, 0))]
    }

    /// Whether the relay has granted `peer` a permission that still holds at `now`.
    pub fn is_permitted(&self, peer: IpAddr, now: Instant) -> bool {
        matches!(
            self.peers.get(&peer),
            Some(Peer { state: PeerState::Permitted { expires, .. }, .. }) if now < *expires
        )
    }

    /// The nonce the next request will carry.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// A datagram arrived from `from`. Only an answer from the relay to a request outstanding
    /// is used; everything else changes nothing.
    pub fn handle_packet(&mut self, from: SocketAddr, data: &[u8], now: Instant) -> Vec<Out> {
        if from != self.server {
            return Vec::new();
        }
        let Some(msg) = message::decode(data) else {
            return Vec::new();
        };
        if msg.class != Class::Success && msg.class != Class::Error {
            return Vec::new();
        }
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.txn_id == msg.txn_id && p.kind.method().code() == msg.method)
        else {
            return Vec::new();
        };
        let pending = self.pending.remove(index);
        if msg.class == Class::Success {
            if let Some(peer) = pending.peer {
                let granted = PeerState::Permitted {
                    expires: now + PERMISSION_LIFETIME,
                    refresh_at: now + PERMISSION_REFRESH_AFTER,
                };
                self.peer_entry(peer).state = granted;
            }
            return Vec::new();
        }
        self.handle_error(pending, &msg.attrs, now)
    }

    /// Time has passed: retransmit, give up, refresh permissions in use, refresh the allocation.
    pub fn tick(&mut self, now: Instant) -> Vec<Out> {
        let mut outs = Vec::new();

        // Retransmissions and requests out of tries.
        let mut kept = Vec::new();
        for mut p in std::mem::take(&mut self.pending) {
            if p.deadline > now {
                kept.push(p);
            } else if p.transmissions >= MAX_TRANSMISSIONS {
                outs.push(self.fail(&p, Cause::NoAnswer, now));
            } else {
                p.transmissions += 1;
                p.rto *= 2;
                p.deadline = now + p.rto;
                outs.push(Out::Send(p.request()));
                kept.push(p);
            }
        }
        self.pending = kept;

        // Permissions: ask again for the ones in use, let the others lapse.
        let mut due: Vec<IpAddr> = self
            .peers
            .iter()
            .filter(|(ip, p)| {
                matches!(p.state, PeerState::Permitted { refresh_at, .. } if refresh_at <= now)
                    && !self.has_pending_permission(**ip)
            })
            .map(|(ip, _)| *ip)
            .collect();
        due.sort();
        for ip in due {
            let peer = self.peers.get_mut(&ip).expect("collected from the table a moment ago");
            if peer.used {
                peer.used = false;
                let addr = peer.addr;
                outs.push(Out::Send(self.start(RequestKind::CreatePermission, Some(addr), now, 0)));
            } else {
                self.peers.remove(&ip);
            }
        }

        // The allocation: due means one request, unless the last is still out (then it is
        // skipped; the cadence goes on).
        if now >= self.next_refresh {
            self.next_refresh = now + self.refresh_interval;
            if !self.pending.iter().any(|p| p.kind == RequestKind::Refresh) {
                outs.push(Out::Send(self.start(RequestKind::Refresh, None, now, 0)));
            }
        }
        outs
    }

    /// When `tick` must run next: the earliest retransmission, permission refresh or
    /// allocation refresh.
    pub fn next_deadline(&self) -> Instant {
        let mut next = self.next_refresh;
        for p in &self.pending {
            next = next.min(p.deadline);
        }
        for (ip, p) in &self.peers {
            if let PeerState::Permitted { refresh_at, .. } = p.state {
                if !self.has_pending_permission(*ip) {
                    next = next.min(refresh_at);
                }
            }
        }
        next
    }

    // ── internals ──────────────────────────────────────────────────────────────────

    fn has_pending_permission(&self, ip: IpAddr) -> bool {
        self.pending
            .iter()
            .any(|p| p.kind == RequestKind::CreatePermission && p.peer.map(|a| a.ip()) == Some(ip))
    }

    fn peer_entry(&mut self, addr: SocketAddr) -> &mut Peer {
        self.peers
            .entry(addr.ip())
            .or_insert(Peer { addr, state: PeerState::Pending, used: false })
    }

    /// Build a request with the current nonce, realm and key, and record it as outstanding.
    fn start(&mut self, kind: RequestKind, peer: Option<SocketAddr>, now: Instant, stale_retries: u8) -> Request {
        let txn_id = new_txn_id();
        let (user, realm, nonce) = (&self.creds.username, &self.realm, &self.nonce);
        let bytes = match peer {
            Some(addr) => build_create_permission(&txn_id, user, realm, nonce, &self.key, &addr),
            None => build_refresh(&txn_id, user, realm, nonce, &self.key, self.lifetime),
        };
        let pending = Pending {
            txn_id,
            kind,
            peer,
            bytes,
            transmissions: 1,
            rto: INITIAL_RTO,
            deadline: now + INITIAL_RTO,
            stale_retries,
        };
        let request = pending.request();
        self.pending.push(pending);
        request
    }

    fn handle_error(&mut self, pending: Pending, attrs: &[Attribute], now: Instant) -> Vec<Out> {
        let mut code = 0;
        let mut reason = String::new();
        let mut nonce = None;
        let mut realm = None;
        for a in attrs {
            match a {
                Attribute::ErrorCode { code: c, reason: r } => {
                    code = *c;
                    reason = r.clone();
                }
                Attribute::Nonce(n) => nonce = Some(n.clone()),
                Attribute::Realm(r) => realm = Some(r.clone()),
                _ => {}
            }
        }
        if code == 438 {
            if let Some(nonce) = nonce {
                if pending.stale_retries >= MAX_STALE_RETRIES {
                    return vec![self.fail(&pending, Cause::StaleNonceLimit, now)];
                }
                // Adopt the relay's nonce for every later request, and derive the key again:
                // it depends on the realm, which a 438 may change.
                self.nonce = nonce;
                if let Some(realm) = realm {
                    self.realm = realm;
                }
                self.key = auth::long_term_key(&self.creds.username, &self.realm, &self.creds.password);
                let request = self.start(pending.kind, pending.peer, now, pending.stale_retries + 1);
                return vec![Out::Send(request)];
            }
        }
        vec![self.fail(&pending, Cause::ErrorResponse { code, reason }, now)]
    }

    /// Give a request up: its peer (if any) waits out the cooldown, the failure is reported.
    fn fail(&mut self, pending: &Pending, cause: Cause, now: Instant) -> Out {
        match pending.peer {
            Some(peer) => {
                let entry = self.peer_entry(peer);
                // A grant that still holds is asked for again before it ends, but never sooner
                // than `FAILED_RETRY_FLOOR`: a failed Refresh leaves the peer `Failed`, so
                // the next failure waits the full cooldown, and the floor keeps this one from
                // being a burst as the expiry nears.
                let wait = match entry.state {
                    PeerState::Permitted { expires, .. } if expires > now => {
                        FAILED_COOLDOWN.min((expires - now) / 2).max(FAILED_RETRY_FLOOR)
                    }
                    _ => FAILED_COOLDOWN,
                };
                entry.state = PeerState::Failed { retry_at: now + wait };
            }
            // At half the lifetime the next Refresh would come after the allocation expired.
            None => self.next_refresh = self.next_refresh.min(now + FAILED_COOLDOWN),
        }
        Out::Failed(Failure { kind: pending.kind, peer: pending.peer, cause })
    }
}
