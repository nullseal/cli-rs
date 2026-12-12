//! IDs as the user sees and types them (task 095).
//!
//! Core mints short, typeable IDs (an upload share ID of 8, 9, 10 or 12
//! characters, a 6-character P2P session ID). **The CLI never writes any ID
//! with a dash** (owner's rule, task 119): upload share IDs and session codes are
//! printed plain, and a dash someone types or pastes is still accepted and
//! stripped. This module is the one place the CLI decides what a typed code
//! means (a code of any other length is not a code at all) and what link and
//! hint go with an ID.
//!
//! [`normalize_id`] (display, and the routing of a 6-character session code) never
//! rewrites letters: it only removes what a person adds when typing a code (case,
//! dashes, spaces). An **upload share** is different (task 191, contract
//! `docs/tasks/share-binding/CONTRACT.md` §1): the ID the CLI sends to core and
//! compares with the one sealed in the content is [`canonical_share_id`], which
//! applies core's look-alike rule (`o` for `0`, `i`/`l` for `1`) and refuses anything
//! that is not a valid share ID. The CLI also *draws* the ID of a share it creates
//! ([`generate_share_id`]).

/// Lengths of an upload share ID, without separators: core picks one from the
/// share's expiry (8, 9 or 10) or 12 for a share that never expires.
const SHARE_ID_LENS: [usize; 4] = [8, 9, 10, 12];
/// Length of a P2P session ID, without separators.
const SESSION_ID_LEN: usize = 6;
/// The alphabet of an upload share ID: Crockford, lower case (no `i`, `l`, `o`, `u`).
pub const SHARE_ID_ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// The lengths at which core applies the look-alike rule (a session code's 6 and the four
/// share lengths), the contract's step 4 of the canonical form.
const ALIAS_LENS: [usize; 5] = [6, 8, 9, 10, 12];
/// The margin the creator adds to a lifetime before choosing a length (contract §1): an hour.
const MARGIN_MS: u64 = 3_600_000;

/// What a normalised ID's length says it is.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum IdKind {
    /// 8, 9, 10 or 12 characters: an upload share.
    UploadShare,
    /// 6 characters: a P2P (or sync) session.
    P2pSession,
}

/// Where `nullseal get <bare code>` goes first.
#[derive(Debug, PartialEq, Eq)]
pub enum BareRoute {
    /// Straight to the upload flow with this normalised ID.
    Upload(String),
    /// Straight to the P2P flow with this normalised ID.
    P2p(String),
}

/// Trim, lowercase, and remove dashes and whitespace. Letters are not aliased.
pub fn normalize_id(input: &str) -> String {
    input
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .collect()
}

/// The canonical form of a typed or linked ID, core's `normalizeId` (contract §1): trim, lower
/// case, remove every dash and whitespace character, then **only if** the result has 6, 8, 9, 10
/// or 12 characters, `o` becomes `0` and `i` and `l` become `1`. `char::is_whitespace` and JS's
/// `\s` differ only on U+0085 and U+FEFF, which the contract tolerates: a client sends only a
/// valid share ID and compares exactly what it sent, so the difference can only make one client
/// find no share, never open another.
pub fn canonical_id(input: &str) -> String {
    let stripped = normalize_id(input);
    if !ALIAS_LENS.contains(&stripped.chars().count()) {
        return stripped;
    }
    stripped
        .chars()
        .map(|c| match c {
            'o' => '0',
            'i' | 'l' => '1',
            other => other,
        })
        .collect()
}

/// A valid upload share ID: 8, 9, 10 or 12 characters, all from [`SHARE_ID_ALPHABET`]. Nothing
/// else is one (6 and 7 are never share IDs).
pub fn is_share_id(id: &str) -> bool {
    SHARE_ID_LENS.contains(&id.len()) && id.bytes().all(|b| SHARE_ID_ALPHABET.contains(&b))
}

/// The **canonical share ID** of an input: its [`canonical_id`] when that is a valid share ID,
/// else `None`. Every ID the CLI sends to core for an upload share is one of these (task 191);
/// an input that has none is handled like a share that does not exist, with no request.
pub fn canonical_share_id(input: &str) -> Option<String> {
    let canonical = canonical_id(input);
    is_share_id(&canonical).then_some(canonical)
}

/// The length core requires for a share that lives `lifetime_ms` milliseconds (`None`: it never
/// expires): 12; else 8 up to 512 hours, 9 up to 16,384 hours, 10 beyond. A lifetime exactly on a
/// boundary takes the shorter length.
pub fn share_id_length_for(lifetime_ms: Option<u64>) -> usize {
    const HOUR_MS: u64 = 3_600_000;
    match lifetime_ms {
        None => 12,
        Some(ms) if ms <= 512 * HOUR_MS => 8,
        Some(ms) if ms <= 16_384 * HOUR_MS => 9,
        Some(_) => 10,
    }
}

/// The length the creator proposes: core's rule for the lifetime **plus one hour**, so a clock that
/// runs up to an hour ahead never proposes an ID that is too short. Never expiring: 12.
pub fn proposed_share_id_length(lifetime_ms: Option<u64>) -> usize {
    share_id_length_for(lifetime_ms.map(|ms| ms.saturating_add(MARGIN_MS)))
}

/// Why no ID was made.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdSourceError {
    /// The source filled a different number of bytes than were asked for.
    #[error("The system's random source gave {got} bytes where {asked} were needed, so no share ID was made. Nothing was sent.")]
    WrongFill { asked: usize, got: usize },
}

/// Fill `buf` from the operating system's CSPRNG; the number of bytes filled (a failure is 0).
fn fill_from_the_os(buf: &mut [u8]) -> usize {
    use rand::TryRng;
    let len = buf.len();
    filled_count(rand::rngs::SysRng.try_fill_bytes(buf), len)
}

/// The count a fill reports: all `len` bytes when it worked, none when it failed.
fn filled_count<E>(result: Result<(), E>, len: usize) -> usize {
    match result {
        Ok(()) => len,
        Err(_) => 0,
    }
}

/// One ID of `len` characters from `fill`'s bytes: one byte per character, `alphabet[byte & 31]`
/// (unbiased). A source that fills any other number of bytes is an error and no ID is made. This is
/// the seam the vectors drive; [`generate_share_id`] gives it the operating system's generator.
pub(crate) fn share_id_from(len: usize, fill: &mut dyn FnMut(&mut [u8]) -> usize) -> Result<String, IdSourceError> {
    let mut bytes = vec![0u8; len];
    let got = fill(&mut bytes);
    if got != len {
        return Err(IdSourceError::WrongFill { asked: len, got });
    }
    Ok(bytes.iter().map(|b| char::from(SHARE_ID_ALPHABET[usize::from(b & 31)])).collect())
}

/// A fresh upload share ID of `len` characters from the operating system's CSPRNG. Never a
/// seeded or non-cryptographic generator.
pub fn generate_share_id(len: usize) -> Result<String, IdSourceError> {
    #[cfg(test)]
    if let Some(bytes) = TEST_SOURCE.with(|q| q.borrow_mut().pop_front()) {
        return share_id_from(len, &mut |buf: &mut [u8]| {
            if bytes.len() == buf.len() {
                buf.copy_from_slice(&bytes);
            }
            bytes.len()
        });
    }
    share_id_from(len, &mut fill_from_the_os)
}

#[cfg(test)]
thread_local! {
    /// Test seam: the byte strings the next draws on this thread use, one per draw, instead of the
    /// operating system's generator (an entry of the wrong length is a short fill). Empty in the
    /// shipping binary: nothing writes it.
    static TEST_SOURCE: std::cell::RefCell<std::collections::VecDeque<Vec<u8>>> = const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

/// Make the next draws on this thread come from these byte strings, in order (tests only).
#[cfg(test)]
pub(crate) fn draw_from_for_test(sources: Vec<Vec<u8>>) {
    TEST_SOURCE.with(|q| *q.borrow_mut() = sources.into());
}

/// Classify an ID by the length of its normalised form; `None` for any length no
/// share or session has.
pub fn classify_id(input: &str) -> Option<IdKind> {
    let len = normalize_id(input).chars().count();
    if SHARE_ID_LENS.contains(&len) {
        Some(IdKind::UploadShare)
    } else if len == SESSION_ID_LEN {
        Some(IdKind::P2pSession)
    } else {
        None
    }
}

/// Route a bare typed code by its length; `None` when the length is no code's, or when it is a
/// share's but the input is not a valid share ID (an `u`, say): nothing is sent for it. An upload
/// share's ID is its [`canonical_share_id`] (task 191); a session code keeps [`normalize_id`] (it is
/// not aliased: session codes are outside the share binding, contract §"Scope").
pub fn route_bare(input: &str) -> Option<BareRoute> {
    Some(match classify_id(input)? {
        IdKind::UploadShare => BareRoute::Upload(canonical_share_id(input)?),
        IdKind::P2pSession => BareRoute::P2p(normalize_id(input)),
    })
}

/// The ID to put on the wire for a **session** code the user typed or pasted: its normalised
/// form, or `None` when its length is not a 6-, 8-, 9-, 10- or 12-character ID's. An upload share
/// does not use it: its ID is [`canonical_share_id`].
pub fn wire_id(input: &str) -> Option<String> {
    classify_id(input).map(|_| normalize_id(input))
}

/// What a core-built session link points at; each kind has its own path segment. (An upload
/// share's link is [`upload_share_link`], built from the ID the CLI drew.)
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum LinkKind {
    /// A P2P session: `/p2p/<id>`.
    P2p,
    /// A folder-sync session: `/sync/<id>`.
    Sync,
}

impl LinkKind {
    fn segment(self) -> &'static str {
        match self {
            LinkKind::P2p => "p2p",
            LinkKind::Sync => "sync",
        }
    }
}

/// The link to show for a share or session. With a configured site URL the CLI
/// builds it from the ID, which is written as it is; without one it shows what
/// core returned, with the dashes of its ID part removed (core still returns
/// `…/s/k7m2-9xqp-4tna` and `…/p2p/k7m-9xq` for some kinds). The host and the
/// path prefix are never touched.
pub fn share_link(kind: LinkKind, site_url: Option<&str>, id: &str, core_url: &str) -> String {
    match site_url {
        Some(site) => format!("{}/{}/{id}", site.trim_end_matches('/'), kind.segment()),
        None => without_dashes_in_id_part(core_url),
    }
}

/// The link the CLI prints for an upload share it just created (task 191, contract §2 step 4):
/// `<base>/s/<proposal>`, built here from the ID the CLI drew. `<base>` is the configured site;
/// without one, the **origin** (scheme, host and port) of core's `shareUrl`, when that parses as
/// an absolute `http` or `https` URL. Nothing else of core's URL is ever used (not its path, query
/// or fragment, not its user info), so a dishonest core cannot point the link at another share.
/// `None` when there is no such base: the ID, the owner code and the `get` hint still print.
pub fn upload_share_link(site_url: Option<&str>, proposal: &str, core_url: Option<&str>) -> Option<String> {
    let base = match site_url {
        Some(site) => site.trim_end_matches('/').to_owned(),
        None => {
            let parsed = url::Url::parse(core_url?).ok()?;
            matches!(parsed.scheme(), "http" | "https").then(|| parsed.origin().ascii_serialization())?
        }
    };
    Some(format!("{base}/s/{proposal}"))
}

/// The path markers after which an ID part follows.
const ID_MARKERS: [&str; 3] = ["/s/", "/p2p/", "/sync/"];

/// `https://host/s/k7m2-9xqp-4tna?x=1` → `https://host/s/k7m29xqp4tna?x=1`.
///
/// Only the path segment that follows the first `/s/`, `/p2p/` or `/sync/` of the
/// path loses its dashes. The query and fragment are split off first and returned
/// as given, the host (everything up to the path) is never searched, and a link
/// with no such marker is returned as given. A trailing slash after the ID part
/// stays where it is.
fn without_dashes_in_id_part(url: &str) -> String {
    let tail_at = url.find(['?', '#']).unwrap_or(url.len());
    let (before, tail) = url.split_at(tail_at);
    // The path starts after the authority; a link with no scheme is all path.
    let path_at = match before.find("://") {
        Some(i) => before[i + 3..].find('/').map_or(before.len(), |j| i + 3 + j),
        None => 0,
    };
    let path = &before[path_at..];
    let Some((marker_at, marker)) = ID_MARKERS
        .iter()
        .filter_map(|m| path.find(m).map(|i| (i, *m)))
        .min_by_key(|(i, _)| *i)
    else {
        return url.to_owned();
    };
    let id_start = path_at + marker_at + marker.len();
    let id_end = before[id_start..].find('/').map_or(before.len(), |j| id_start + j);
    format!(
        "{}{}{}{tail}",
        &before[..id_start],
        before[id_start..id_end].replace('-', ""),
        &before[id_end..]
    )
}

/// An ID exactly as a server wrote it, with every dash and whitespace removed:
/// what the CLI prints in an `ID:` row whatever core put in the field. Letters
/// and case are left alone.
pub fn plain_id(id: &str) -> String {
    id.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect()
}

/// An owner code `shareId@secret` as it is printed: the ID part before the first
/// `@` is written plain (task 120), the secret after it is left exactly as core
/// made it. A code with no `@` is returned as given.
pub fn plain_owner_code(code: &str) -> String {
    match code.split_once('@') {
        Some((id, secret)) => format!("{}@{secret}", plain_id(id)),
        None => code.to_owned(),
    }
}

/// The `nullseal get …` hint for a share or session: the bare code, plain (it
/// routes by length, and is what the user is meant to type).
pub fn get_hint(id: &str) -> String {
    format!("nullseal get {id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── normalize_id ─────────────────────────────────────────────────────

    #[test]
    fn normalize_id_removes_dashes_spaces_and_case() {
        assert_eq!(normalize_id("K7M2-9XQP-4TNA"), "k7m29xqp4tna");
        assert_eq!(normalize_id("k7m 9xq"), "k7m9xq");
        assert_eq!(normalize_id("  k7m - 9xq \t"), "k7m9xq");
    }

    #[test]
    fn normalize_id_does_not_alias_letters() {
        assert_eq!(normalize_id("O1Il-0"), "o1il0");
    }

    #[test]
    fn normalize_id_of_nothing_is_empty() {
        assert_eq!(normalize_id(""), "");
        assert_eq!(normalize_id(" - - "), "");
    }

    #[test]
    fn normalize_id_is_idempotent() {
        let once = normalize_id("K7M-9XQ");
        assert_eq!(normalize_id(&once), once);
    }

    // ── classify_id ──────────────────────────────────────────────────────

    #[test]
    fn classify_id_by_normalised_length() {
        assert_eq!(classify_id("k7m9xq"), Some(IdKind::P2pSession));
        for share in ["k7m9xq2p", "k7m9xq2pd", "k7m9xq2pdh", "k7m29xqp4tna"] {
            assert_eq!(classify_id(share), Some(IdKind::UploadShare), "{share}");
        }
        for other in ["", "abc12", "k7m9xq2", "k7m9xq2pdh4", "k7m29xqp4tna1", "abcdefghijklmno"] {
            assert_eq!(classify_id(other), None, "{other}");
        }
    }

    #[test]
    fn classify_id_ignores_dashes_spaces_and_case() {
        assert_eq!(classify_id("K7M2-9XQP-4TNA"), Some(IdKind::UploadShare));
        assert_eq!(classify_id("k7m 9xq"), Some(IdKind::P2pSession));
        assert_eq!(classify_id(" K7M-9XQ "), Some(IdKind::P2pSession));
    }

    // ── route_bare ───────────────────────────────────────────────────────

    #[test]
    fn route_bare_sends_each_share_length_to_upload_however_it_was_typed() {
        assert_eq!(route_bare("K7M2-9XQP-4TNA"), Some(BareRoute::Upload("k7m29xqp4tna".into())));
        assert_eq!(route_bare("K7M9 XQ2P"), Some(BareRoute::Upload("k7m9xq2p".into())));
        assert_eq!(route_bare("k7m9xq2pd"), Some(BareRoute::Upload("k7m9xq2pd".into())));
        assert_eq!(route_bare("K7M9-XQ2P-DH"), Some(BareRoute::Upload("k7m9xq2pdh".into())));
    }

    #[test]
    fn route_bare_sends_six_characters_to_p2p() {
        assert_eq!(route_bare("k7m 9xq"), Some(BareRoute::P2p("k7m9xq".into())));
        assert_eq!(
            route_bare("K7M-9XQ"),
            Some(BareRoute::P2p("k7m9xq".into())),
            "a dashed code typed by a person is still read"
        );
    }

    #[test]
    fn route_bare_refuses_every_other_length() {
        for other in ["", "abcde", "k7m9xq2", "k7m9xq2pdh4", "k7m29xqp4tna1", "abcdefghijklmno", "Sess-1"] {
            assert_eq!(route_bare(other), None, "{other}");
        }
    }

    // ── wire_id ──────────────────────────────────────────────────────────

    #[test]
    fn wire_id_normalises_a_code_and_refuses_any_other_length() {
        assert_eq!(wire_id("K7M-9XQ").as_deref(), Some("k7m9xq"));
        assert_eq!(wire_id("K7M2 9XQP 4TNA").as_deref(), Some("k7m29xqp4tna"));
        assert_eq!(wire_id("K7M9-XQ2P").as_deref(), Some("k7m9xq2p"));
        assert_eq!(wire_id("K7M9XQ2PD").as_deref(), Some("k7m9xq2pd"));
        assert_eq!(wire_id("K7M9-XQ2P-DH").as_deref(), Some("k7m9xq2pdh"));
        for other in ["K7M9XQ2", "abcdefghijklmno", "Sess-1", ""] {
            assert_eq!(wire_id(other), None, "{other}");
        }
    }

    // ── share_link ───────────────────────────────────────────────────────

    #[test]
    fn share_link_with_a_site_url_has_the_plain_id_and_the_kind_segment() {
        for (kind, id, want) in [
            (LinkKind::P2p, "k7m9xq", "https://nullseal.com/p2p/k7m9xq"),
            (LinkKind::Sync, "k7m9xq", "https://nullseal.com/sync/k7m9xq"),
        ] {
            assert_eq!(share_link(kind, Some("https://nullseal.com/"), id, "ignored"), want);
        }
    }

    #[test]
    fn no_link_has_a_dash_in_its_id_part_for_any_kind_or_length() {
        for kind in [LinkKind::P2p, LinkKind::Sync] {
            for id in ["k7m9xq", "k7m9xq2p", "k7m9xq2pd", "k7m9xq2pdh", "k7m29xqp4tna"] {
                let seg = kind.segment();
                let with_site = share_link(kind, Some("https://my-site.test"), id, "ignored");
                assert_eq!(with_site, format!("https://my-site.test/{seg}/{id}"));
                let from_core = share_link(kind, None, id, &format!("https://my-core.test/{seg}/{id}"));
                assert_eq!(from_core, format!("https://my-core.test/{seg}/{id}"));
            }
        }
    }

    #[test]
    fn a_dashed_link_from_core_loses_the_dashes_of_its_id_part_only() {
        for (kind, dashed, want) in [
            (LinkKind::P2p, "https://my-core.test/p2p/k7m-9xq", "https://my-core.test/p2p/k7m9xq"),
            (LinkKind::Sync, "http://core-1.test:3000/api-v1/sync/k7m-9xq", "http://core-1.test:3000/api-v1/sync/k7m9xq"),
            (LinkKind::P2p, "http://core-1.test/api-v1/s/k7m2-9xqp-4tna?from=a-b#x-y", "http://core-1.test/api-v1/s/k7m29xqp4tna?from=a-b#x-y"),
            (LinkKind::P2p, "no-slash-at-all", "no-slash-at-all"),
        ] {
            assert_eq!(share_link(kind, None, "x", dashed), want);
        }
    }

    #[test]
    fn a_link_from_core_is_cut_only_at_the_id_part_after_its_marker() {
        for (dashed, want) in [
            // a host with a dash and no path, and a host with a dash and an ID
            ("https://core-host.example", "https://core-host.example"),
            ("https://core-host.example/", "https://core-host.example/"),
            ("https://core-host.example/s/k7m2-9xqp-4tna", "https://core-host.example/s/k7m29xqp4tna"),
            // a fragment with no query, a `/` inside the query or the fragment
            ("https://my-core.test/s/k7m2-9xqp#a-b/c-d", "https://my-core.test/s/k7m29xqp#a-b/c-d"),
            ("https://my-core.test/s/k7m2-9xqp?next=/a-b/c#x", "https://my-core.test/s/k7m29xqp?next=/a-b/c#x"),
            ("https://my-core.test/p2p/k7m-9xq?x=/y-z", "https://my-core.test/p2p/k7m9xq?x=/y-z"),
            // a trailing slash stays; only the segment before it is cleaned
            ("https://my-core.test/s/k7m2-9xqp/", "https://my-core.test/s/k7m29xqp/"),
            // the first marker wins; nothing after the ID segment is touched
            ("https://my-core.test/sync/k7m-9xq/s/a-b", "https://my-core.test/sync/k7m9xq/s/a-b"),
            ("https://my-core.test/a-b/p2p/k7m-9xq/s/a-b", "https://my-core.test/a-b/p2p/k7m9xq/s/a-b"),
            // a host named like a marker is not a marker; no marker, no change
            ("https://s/s/k7m-9xq", "https://s/s/k7m9xq"),
            ("https://my-core.test/other/k7m-9xq", "https://my-core.test/other/k7m-9xq"),
            // no scheme: all path
            ("/s/k7m2-9xqp", "/s/k7m29xqp"),
        ] {
            assert_eq!(share_link(LinkKind::P2p, None, "x", dashed), want, "{dashed}");
        }
    }

    // ── plain_id ─────────────────────────────────────────────────────────

    #[test]
    fn plain_id_removes_dashes_and_whitespace_and_nothing_else() {
        assert_eq!(plain_id("k7m2-9xqp-4tna"), "k7m29xqp4tna");
        assert_eq!(plain_id(" K7M 9XQ-\t"), "K7M9XQ");
        assert_eq!(plain_id("k7m9xq2p"), "k7m9xq2p");
        assert_eq!(plain_id(""), "");
    }

    // ── plain_owner_code ─────────────────────────────────────────────────

    #[test]
    fn an_owner_code_is_printed_with_a_plain_id_part_and_an_untouched_secret() {
        assert_eq!(plain_owner_code("k7m2-9xqp-4tna@se-cr-et"), "k7m29xqp4tna@se-cr-et");
        assert_eq!(plain_owner_code("k7m9xq2p@secret"), "k7m9xq2p@secret");
        assert_eq!(plain_owner_code("k7m9-xq2p@a@b-c"), "k7m9xq2p@a@b-c", "only the first @ splits");
        assert_eq!(plain_owner_code("no-at-sign"), "no-at-sign");
    }

    // ── task 191: the canonical share ID, the proposal and the generator ──────

    use serde_json::Value;

    /// The leader's ID vectors (`docs/tasks/share-binding/id-vectors.json`), copied byte for byte.
    const ID_VECTORS_JSON: &str = include_str!("../tests/fixtures/share-binding-id-vectors.json");

    fn id_vectors() -> Value {
        serde_json::from_str(ID_VECTORS_JSON).unwrap()
    }

    #[test]
    fn the_copy_of_the_id_vectors_is_byte_identical_to_the_leaders_when_the_leaders_exists() {
        let leaders = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/tasks/share-binding/id-vectors.json");
        match std::fs::read(leaders) {
            Ok(original) => assert_eq!(original, ID_VECTORS_JSON.as_bytes(), "tests/fixtures/share-binding-id-vectors.json drifted from {leaders}"),
            Err(_) => eprintln!("SKIPPED the byte comparison: {leaders} does not exist (a checkout of cli-rs alone); the fixture is used as is"),
        }
    }

    #[test]
    fn the_constants_of_the_vectors_are_the_ones_the_cli_uses() {
        let v = id_vectors();
        assert_eq!(v["alphabet"].as_str().unwrap().as_bytes(), SHARE_ID_ALPHABET);
        let lens: Vec<usize> = v["shareIdLengths"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as usize).collect();
        assert_eq!(lens, SHARE_ID_LENS);
        assert_eq!(v["sessionCodeLength"].as_u64().unwrap() as usize, SESSION_ID_LEN);
        assert_eq!(v["marginMs"].as_u64().unwrap(), MARGIN_MS);
    }

    #[test]
    fn every_canonical_row_gives_its_form_and_its_kind() {
        for row in id_vectors()["canonical"].as_array().unwrap() {
            let (typed, want) = (row["typed"].as_str().unwrap(), row["canonical"].as_str().unwrap());
            assert_eq!(canonical_id(typed), want, "{typed:?}");
            let kind = row["kind"].as_str().unwrap();
            // A share ID is a fixed point; a session code and `none` have no canonical share ID.
            let share = canonical_share_id(typed);
            assert_eq!(share.as_deref(), (kind == "share").then_some(want), "{typed:?}");
            assert_eq!(is_share_id(want), kind == "share", "{typed:?}");
            assert_eq!(want.len() == 6 && want.bytes().all(|b| SHARE_ID_ALPHABET.contains(&b)), kind == "session", "{typed:?}");
            if let Some(id) = share {
                assert_eq!(canonical_id(&id), id, "a valid share ID is a fixed point of the rule");
            }
        }
    }

    #[test]
    fn the_look_alike_rule_applies_only_at_the_lengths_core_applies_it_at() {
        assert_eq!(canonical_id("o-i-l-o-i-l"), "011011");
        assert_eq!(canonical_id("k7m29xo"), "k7m29xo", "7 characters are left as typed");
        assert_eq!(canonical_id("k7m29xqp4to"), "k7m29xqp4to", "11 characters too");
        assert_eq!(canonical_id("K7M2 9XQP 4TNO"), "k7m29xqp4tn0");
        // `normalize_id` still never aliases (it is for display and the session codes).
        assert_eq!(normalize_id("O1Il-0"), "o1il0");
    }

    #[test]
    fn a_share_id_is_eight_nine_ten_or_twelve_alphabet_characters_and_nothing_else() {
        for ok in ["k7m29xqp", "k7m29xqp4", "k7m29xqp4t", "k7m29xqp4tna", "01234567", "zzzzzzzz"] {
            assert!(is_share_id(ok), "{ok}");
        }
        for bad in ["", "k7m29x", "k7m29xq", "k7m29xqp4tn", "k7m29xqp4tnaa", "K7M29XQP", "k7m2-9xq", "k7m29xqi", "k7m29xql", "k7m29xqo", "k7m29xqu", "k7m29xqé", "k7m29xq "] {
            assert!(!is_share_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_look_alike_spelling_of_a_share_id_has_the_canonical_share_id_and_other_input_has_none() {
        for typed in ["H7K0M2N1", "h7ko-m2nl", "H7KO M2NL", " h7k0m2n1\n", "h7kom2ni"] {
            assert_eq!(canonical_share_id(typed).as_deref(), Some("h7k0m2n1"), "{typed:?}");
        }
        for none in ["k7m9xq", "k7m29xqu", "", "k7m29xqp4tnaa", "h7k0m2n"] {
            assert_eq!(canonical_share_id(none), None, "{none:?}");
        }
    }

    #[test]
    fn every_length_row_gives_core_s_length_and_the_one_the_creator_proposes() {
        for row in id_vectors()["lengthByLifetime"].as_array().unwrap() {
            let label = row["label"].as_str().unwrap();
            let ms = row["lifetimeMs"].as_u64();
            assert_eq!(share_id_length_for(ms), row["required"].as_u64().unwrap() as usize, "{label}: required");
            assert_eq!(proposed_share_id_length(ms), row["proposed"].as_u64().unwrap() as usize, "{label}: proposed");
        }
    }

    #[test]
    fn the_proposal_adds_an_hour_without_overflowing() {
        assert_eq!(proposed_share_id_length(Some(u64::MAX)), 10);
        assert_eq!(proposed_share_id_length(None), 12);
        assert_eq!(share_id_length_for(Some(0)), 8);
    }

    #[test]
    fn every_from_bytes_row_makes_its_id_through_the_generator() {
        for row in id_vectors()["fromBytes"].as_array().unwrap() {
            let bytes: Vec<u8> = (0..row["bytesHex"].as_str().unwrap().len()).step_by(2).map(|i| u8::from_str_radix(&row["bytesHex"].as_str().unwrap()[i..i + 2], 16).unwrap()).collect();
            let want = row["id"].as_str().unwrap();
            assert_eq!(want.len(), bytes.len());
            // The seam `generate_share_id` draws through, with these bytes in place of the OS's.
            draw_from_for_test(vec![bytes.clone()]);
            assert_eq!(generate_share_id(bytes.len()).unwrap(), want);
            assert_eq!(share_id_from(bytes.len(), &mut |buf: &mut [u8]| { buf.copy_from_slice(&bytes); buf.len() }).unwrap(), want);
        }
    }

    #[test]
    fn a_source_that_fills_another_number_of_bytes_makes_no_id() {
        for got in [0usize, 7, 9, 100] {
            let err = share_id_from(8, &mut |_: &mut [u8]| got).unwrap_err();
            assert_eq!(err, IdSourceError::WrongFill { asked: 8, got });
            assert!(err.to_string().contains("no share ID was made") && err.to_string().contains("Nothing was sent"));
        }
        // Through the seam of `generate_share_id`: a string of bytes of the wrong length is a short fill.
        draw_from_for_test(vec![vec![1, 2, 3]]);
        assert_eq!(generate_share_id(8).unwrap_err(), IdSourceError::WrongFill { asked: 8, got: 3 });
    }

    #[test]
    fn the_operating_system_s_generator_makes_ids_of_the_asked_length_in_the_alphabet_and_new_each_time() {
        draw_from_for_test(Vec::new());
        let mut seen = std::collections::HashSet::new();
        for len in SHARE_ID_LENS {
            for _ in 0..20 {
                let id = generate_share_id(len).unwrap();
                assert_eq!(id.len(), len);
                assert!(is_share_id(&id), "{id}");
                seen.insert(id);
            }
        }
        assert!(seen.len() > 70, "the draws are not constant: {} distinct of 80", seen.len());
        let mut buf = [0u8; 16];
        assert_eq!(fill_from_the_os(&mut buf), 16);
        assert_ne!(buf, [0u8; 16], "the system source filled the buffer");
    }

    #[test]
    fn a_failed_fill_counts_no_bytes_and_makes_no_id() {
        assert_eq!(filled_count(Ok::<(), ()>(()), 8), 8);
        assert_eq!(filled_count(Err(()), 8), 0);
        assert_eq!(share_id_from(8, &mut |buf: &mut [u8]| filled_count(Err(()), buf.len())), Err(IdSourceError::WrongFill { asked: 8, got: 0 }));
    }

    #[test]
    fn no_non_cryptographic_generator_is_in_the_id_path() {
        // A positive scan of the PRODUCTION part (the text before the test module) of this file and of
        // the create: every `rand::` path is one of the two allowed, and the fill uses `SysRng`.
        const ALLOWED: [&str; 2] = ["rand::TryRng", "rand::rngs::SysRng"];
        fn rand_paths(production: &str) -> Vec<String> {
            let mut found = Vec::new();
            let mut rest = production;
            while let Some(at) = rest.find("rand::") {
                let tail = &rest[at..];
                let end = tail.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':')).unwrap_or(tail.len());
                found.push(tail[..end].to_owned());
                rest = &tail["rand::".len()..];
            }
            found
        }
        let split = |source: &'static str| source.split("#[cfg(test)]\nmod tests").next().unwrap();
        let ids = split(include_str!("ids.rs"));
        let create = split(include_str!("commands/share_create.rs"));
        for path in rand_paths(ids) {
            assert!(ALLOWED.contains(&path.as_str()), "ids.rs production uses {path}");
        }
        assert!(rand_paths(create).is_empty(), "share_create.rs production uses a rand path: {:?}", rand_paths(create));
        let fill_start = ids.find("fn fill_from_the_os").expect("the OS fill exists");
        let fill = &ids[fill_start..];
        let fill = &fill[..fill.find("\n}\n").unwrap()];
        assert!(fill.contains("rand::rngs::SysRng.try_fill_bytes(buf)"), "the fill uses SysRng: {fill}");
    }

    #[test]
    fn every_create_answer_row_gives_the_link_the_cli_prints_built_from_the_proposal() {
        for row in id_vectors()["createAnswers"].as_array().unwrap() {
            let label = row["label"].as_str().unwrap();
            let proposal = row["proposal"].as_str().unwrap();
            let link = upload_share_link(None, proposal, row["answer"]["shareUrl"].as_str());
            // A link is printed only for an answer whose IDs were accepted (the other rows print nothing at all).
            if row["idsAccepted"].as_bool().unwrap() {
                assert_eq!(link.as_deref(), row["link"].as_str(), "{label}");
            } else {
                assert_eq!(row["link"], Value::Null, "{label}");
            }
        }
    }

    #[test]
    fn a_configured_site_makes_the_link_whatever_core_s_url_says() {
        assert_eq!(upload_share_link(Some("https://nullseal.com/"), "k7m29xqp", Some("https://evil.test/s/h7k9m2np")).as_deref(), Some("https://nullseal.com/s/k7m29xqp"));
        assert_eq!(upload_share_link(Some("http://localhost:3000"), "k7m29xqp", None).as_deref(), Some("http://localhost:3000/s/k7m29xqp"));
    }

    #[test]
    fn without_a_site_only_the_origin_of_an_http_or_https_url_is_used() {
        for (core, want) in [
            ("https://core.test/s/other?x=1#y", Some("https://core.test/s/k7m29xqp")),
            ("http://core.test:8080/api/s/other", Some("http://core.test:8080/s/k7m29xqp")),
            ("https://user:pw@core.test/s/other", Some("https://core.test/s/k7m29xqp")),
            ("ftp://core.test/s/other", None),
            ("javascript:alert(1)", None),
            ("/s/other", None),
            ("not a url", None),
            ("", None),
        ] {
            assert_eq!(upload_share_link(None, "k7m29xqp", Some(core)).as_deref(), want, "{core}");
        }
        assert_eq!(upload_share_link(None, "k7m29xqp", None), None);
    }

    // ── get_hint ─────────────────────────────────────────────────────────

    #[test]
    fn get_hint_prints_every_share_and_session_id_plain() {
        for id in ["k7m9xq", "k7m9xq2p", "k7m9xq2pd", "k7m9xq2pdh", "k7m29xqp4tna"] {
            assert_eq!(get_hint(id), format!("nullseal get {id}"));
        }
    }
}
