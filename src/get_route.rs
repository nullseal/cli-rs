//! Where `nullseal get <input>` goes, and what the link led the user to expect
//! (task 095). Pure decisions, so the flows in `commands/get.rs` only dispatch.

use crate::commands::get::ParsedUrl;
use crate::ids::{canonical_share_id, route_bare, wire_id, BareRoute};

/// The first flow `get` runs.
#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// The upload flow with this ID.
    Server(String),
    /// The P2P / sync session flow. `expect_sync` is what the link said:
    /// `Some(true)` for a `/sync/` link, `Some(false)` for a `/p2p/` link,
    /// `None` for a bare typed code (no expectation to check).
    P2p { id: String, expect_sync: Option<bool> },
}

/// What `get` says to an argument whose ID has no length a share or a session
/// has. Nothing is sent to core for it.
pub const NOT_A_CODE: &str =
    "This is not a valid code. A session code has 6 characters and a share code 8, 9, 10 or 12.";

/// Route a parsed argument. A session ID is normalised on the way out (`wire_id`); an upload
/// share's ID is its canonical share ID (task 191: core's look-alike rule, and it must be a valid
/// share ID), which is also the ID `get` later compares with the one sealed in the content. An ID
/// of any length other than 6, 8, 9, 10 or 12, or a share's with a character no share ID has, is
/// refused here, before any request ([`NOT_A_CODE`]).
pub fn route(parsed: ParsedUrl) -> Result<Route, &'static str> {
    let wire = |id: &str| wire_id(id).ok_or(NOT_A_CODE);
    Ok(match parsed {
        ParsedUrl::Server { id } => Route::Server(canonical_share_id(&id).ok_or(NOT_A_CODE)?),
        ParsedUrl::P2p { id } => Route::P2p { id: wire(&id)?, expect_sync: Some(false) },
        ParsedUrl::Sync { id } => Route::P2p { id: wire(&id)?, expect_sync: Some(true) },
        ParsedUrl::BareId { id } => match route_bare(&id).ok_or(NOT_A_CODE)? {
            BareRoute::Upload(id) => Route::Server(id),
            BareRoute::P2p(id) => Route::P2p { id, expect_sync: None },
        },
    })
}

/// The sender sent a plain transfer: warn when the link said `/sync/`.
pub fn plain_transfer_notice(expect_sync: Option<bool>, content_type: &str) -> Option<String> {
    (expect_sync == Some(true)).then(|| {
        format!(
            "This /sync/ link points at a plain {} transfer — following the sender.",
            crate::transfer::engine::escape_name(content_type)
        )
    })
}

/// The sender is doing a folder sync: warn when the link said `/p2p/`.
pub fn sync_transfer_notice(expect_sync: Option<bool>) -> Option<&'static str> {
    (expect_sync == Some(false)).then_some(
        "The sender is doing a folder sync (this link is not a /sync/ one) — following the sender.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bare(id: &str) -> ParsedUrl {
        ParsedUrl::BareId { id: id.into() }
    }

    #[test]
    fn a_bare_twelve_character_code_goes_to_the_upload_flow_normalised() {
        assert_eq!(route(bare("K7M2-9XQP-4TNA")), Ok(Route::Server("k7m29xqp4tna".into())));
    }

    #[test]
    fn a_bare_six_character_code_goes_to_the_session_flow_with_no_expectation() {
        assert_eq!(route(bare("k7m 9xq")), Ok(Route::P2p { id: "k7m9xq".into(), expect_sync: None }));
    }

    #[test]
    fn a_bare_code_of_any_other_length_is_refused() {
        for other in ["Sess-1", "abcdefghijklmno", "k7m9xq2", "k7m9xq2pdh4", ""] {
            assert_eq!(route(bare(other)), Err(NOT_A_CODE), "{other}");
        }
    }

    #[test]
    fn a_p2p_link_expects_a_plain_session_and_a_sync_link_a_sync_one() {
        assert_eq!(
            route(ParsedUrl::P2p { id: "K7M-9XQ".into() }),
            Ok(Route::P2p { id: "k7m9xq".into(), expect_sync: Some(false) })
        );
        assert_eq!(
            route(ParsedUrl::Sync { id: "K7M-9XQ".into() }),
            Ok(Route::P2p { id: "k7m9xq".into(), expect_sync: Some(true) })
        );
    }

    #[test]
    fn prefixed_forms_normalise_a_code_and_refuse_any_other_length() {
        assert_eq!(
            route(ParsedUrl::Server { id: "K7M2-9XQP-4TNA".into() }),
            Ok(Route::Server("k7m29xqp4tna".into()))
        );
        assert_eq!(route(ParsedUrl::Server { id: "Sess-1".into() }), Err(NOT_A_CODE));
        assert_eq!(route(ParsedUrl::P2p { id: "Sess-1".into() }), Err(NOT_A_CODE));
        assert_eq!(route(ParsedUrl::Sync { id: "Sess-1".into() }), Err(NOT_A_CODE));
    }

    #[test]
    fn a_plain_transfer_warns_only_behind_a_sync_link() {
        assert_eq!(
            plain_transfer_notice(Some(true), "text").unwrap(),
            "This /sync/ link points at a plain text transfer — following the sender."
        );
        assert_eq!(plain_transfer_notice(Some(false), "text"), None);
        assert_eq!(plain_transfer_notice(None, "text"), None);
    }

    #[test]
    fn a_sync_transfer_warns_only_behind_a_plain_p2p_link() {
        assert!(sync_transfer_notice(Some(false)).unwrap().contains("not a /sync/ one"));
        assert_eq!(sync_transfer_notice(Some(true)), None);
        assert_eq!(sync_transfer_notice(None), None);
    }

    #[test]
    fn a_content_type_the_sender_chose_is_shown_escaped_in_the_notice() {
        let notice = plain_transfer_notice(Some(true), "te\u{1b}[2Jxt\u{202e}").unwrap();
        assert_eq!(notice, "This /sync/ link points at a plain te\\u{1b}[2Jxt\\u{202e} transfer \u{2014} following the sender.");
    }
}
