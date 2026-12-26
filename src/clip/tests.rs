//! Tests of the web clip (task 364), against the leader's three data files, copied byte for byte into
//! `tests/fixtures/html-share/`.

use serde_json::Value;

pub(crate) const ALLOW_LIST_JSON: &str = include_str!("../../tests/fixtures/html-share/allow-list.json");
pub(crate) const FRAGMENTS_JSON: &str = include_str!("../../tests/fixtures/html-share/fragments.json");
pub(crate) const VECTORS_JSON: &str = include_str!("../../tests/fixtures/html-share/vectors.json");
/// The file the code embeds (the release builds copy `src/` only, so it cannot sit under `tests/`).
const EMBEDDED_ALLOW_LIST: &str = include_str!("allow-list.json");

// ── The data files ───────────────────────────────────────────────────────────

#[test]
fn the_copies_of_the_data_files_have_the_hashes_of_their_readme() {
    for (name, copy, hash) in [
        ("allow-list.json", ALLOW_LIST_JSON, "5e3e44e620819101388527c02853ceb7ce612dc40e65a46e211234c659f75082"),
        ("fragments.json", FRAGMENTS_JSON, "46a1a82e041f507c9c287ac32781403af130d02351fa39e0ccb770b4da7a544c"),
        ("vectors.json", VECTORS_JSON, "0a65ff168a3dbaee380e33f776f4975185389e99b40999375410c3af925465da"),
    ] {
        assert_eq!(crate::crypto::sha256_bytes(copy.as_bytes()), hash, "{name}");
    }
    assert_eq!(EMBEDDED_ALLOW_LIST, ALLOW_LIST_JSON, "the embedded copy is the same file");
}

// ── Helpers for the flow tests ───────────────────────────────────────────────

/// The bodies of the `open` requests a fake core saw, in order.
pub(crate) async fn open_bodies(server: &wiremock::MockServer) -> Vec<Value> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().ends_with("/open"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}
