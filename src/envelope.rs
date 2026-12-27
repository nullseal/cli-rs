//! The upload share's ID, name and type inside the encrypted content (tasks 165, 191).
//!
//! An upload share's plaintext is not the raw content but
//!
//! ```text
//! "NSH1" | L (2 bytes, big-endian, 2..=900) | header (L bytes of UTF-8 JSON) | body
//! ```
//!
//! so that the recipient takes the content type and, for a file, its name and MIME
//! type from what the sender *sealed*, and compares them with what the server
//! reported in the clear. Since task 191 the header also holds the `shareId` the
//! content was sealed for, and the recipient refuses content sealed for any other
//! ID. The specifications are `docs/tasks/sealed-name/CONTRACT.md` and
//! `docs/tasks/share-binding/CONTRACT.md` (which amends it).
//!
//! This is the one place the envelope is built ([`build`]), parsed ([`open`]) and
//! compared ([`Opened::check_against`]). It is used by the upload create and the
//! owner's replace, and by `get <id>`; `--p2p`, `--local` and `--sync` do not use
//! it and keep sending the raw content.
//!
//! The AES-GCM encryption is not touched: the envelope is only the plaintext that
//! `crypto::encrypt_bytes` seals, so nothing here can put plaintext on a wire.

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

const MAGIC: &[u8; 4] = b"NSH1";
/// The length field follows the magic: two bytes, big-endian.
const PREFIX_LEN: usize = 6;
/// The longest header either side accepts: it keeps a file of the maximum size
/// inside core's ceiling (max + 1,024 decoded bytes: 6 + 900 + 16 = 922).
pub const MAX_HEADER_LEN: usize = 900;
/// The shortest header: `{}` (which is still refused as damaged, having no keys).
const MIN_HEADER_LEN: usize = 2;

/// Why an envelope could not be made, or why a share was refused. Each of the
/// receive refusals is a distinct error: they mean different things.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Sender: the header (name and type, as JSON) is over [`MAX_HEADER_LEN`].
    #[error(
        "The file name is too long to share: its header would be {len} bytes and the limit is {MAX_HEADER_LEN}. Rename the file and share it again. Nothing was sent."
    )]
    HeaderTooLong { len: usize },
    /// Sender: there is no name to seal.
    #[error("The file has no name to share. Rename it and share it again. Nothing was sent.")]
    NoName,
    /// Recipient: the content does not start with the envelope.
    #[error(
        "This share was made with an older version of NullSeal and cannot be opened. Ask the sender to share it again."
    )]
    OldFormat,
    /// Recipient: the envelope is there but not in the documented form.
    #[error(
        "The share's content is not in the expected form, so nothing was saved. Ask the sender to share it again."
    )]
    Damaged,
    /// Recipient: what the server reported is not what the sender sealed.
    #[error(
        "The name or type the server reported is not the one the sender sealed, so nothing was saved. Ask the sender to share it again."
    )]
    Changed,
    /// Recipient (task 191): the content was sealed for another share, not for the ID
    /// that was asked for.
    #[error(
        "The content the server sent was sealed for another share, not for this link, so nothing was saved. Ask the sender to share it again."
    )]
    WrongShare,
}

/// What a share is, as the sender sealed it. For a file, its name and MIME type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Text,
    Password,
    File { filename: String, mime_type: String },
    /// A web clip (task 364): the content is the container `NSC1` (`crate::clip`). The CLI opens
    /// such a share and never makes one.
    Html,
}

impl Kind {
    /// The `contentType` the share has on the wire.
    pub fn content_type(&self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Password => "password",
            Kind::File { .. } => "file",
            Kind::Html => "html",
        }
    }

    /// The kind of an upload the sender is about to make, from the `contentType` it puts
    /// on the wire (`resolve_content_type`: only `text`, `password` or `file` reach an
    /// upload) and its `fileMetadata` name and MIME type. A name and type make a `File`;
    /// without them it is a `Password` when the type says so and `Text` otherwise, so a
    /// `file` cannot be written without its name. [`build`] and [`check_fits`] take the
    /// kind, so this is the one place the wire strings become a [`Kind`] on the sending side.
    pub fn of_upload(content_type: &str, file: Option<(&str, &str)>) -> Kind {
        match file {
            Some((filename, mime_type)) => Kind::File { filename: filename.to_owned(), mime_type: mime_type.to_owned() },
            None if content_type == "password" => Kind::Password,
            None => Kind::Text,
        }
    }
}

/// The header as it is written: keys in this order, no whitespace, a key only
/// when the content type has it.
#[derive(Serialize)]
struct HeaderOut<'a> {
    #[serde(rename = "contentType")]
    content_type: &'a str,
    #[serde(rename = "shareId")]
    share_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    filename: Option<&'a str>,
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
}

/// The longest header a sender builds: [`MAX_HEADER_LEN`]. Tests may lower it on their
/// own thread (through [`lower_sender_limit_for_test`], the only way to change it), to
/// reach the build step's refusal where a file name cannot be made long enough on a
/// real file system. In the shipping binary nothing writes it.
fn sender_limit() -> usize {
    LIMIT.with(std::cell::Cell::get)
}

thread_local! {
    static LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_HEADER_LEN) };
}

/// Restores the sender's limit when dropped.
#[cfg(test)]
pub(crate) struct LimitGuard;

#[cfg(test)]
impl Drop for LimitGuard {
    fn drop(&mut self) {
        LIMIT.with(|l| l.set(MAX_HEADER_LEN));
    }
}

/// Lower the sender's header limit to `to` bytes on this thread until the guard drops.
#[cfg(test)]
pub(crate) fn lower_sender_limit_for_test(to: usize) -> LimitGuard {
    LIMIT.with(|l| l.set(to));
    LimitGuard
}

/// The header bytes for a share of this kind sealed for `share_id` (a valid share ID: every
/// caller draws it with `ids::generate_share_id` or takes it from `ids::canonical_share_id`),
/// refusing one over the limit.
fn header_bytes(kind: &Kind, share_id: &str) -> Result<Vec<u8>, EnvelopeError> {
    let file = match kind {
        Kind::File { filename, mime_type } => {
            if filename.is_empty() || mime_type.is_empty() {
                return Err(EnvelopeError::NoName);
            }
            Some((filename.as_str(), mime_type.as_str()))
        }
        Kind::Text | Kind::Password | Kind::Html => None,
    };
    let header = HeaderOut {
        content_type: kind.content_type(),
        share_id,
        filename: file.map(|(name, _)| name),
        mime_type: file.map(|(_, mime)| mime),
    };
    let bytes = serde_json::to_vec(&header).expect("a header of strings always serialises");
    if bytes.len() > sender_limit() {
        return Err(EnvelopeError::HeaderTooLong { len: bytes.len() });
    }
    Ok(bytes)
}

/// Refuse a name that would not fit the header, with no content in hand: the
/// sender runs it before any request. The ID counts toward the limit, so `share_id` is one of
/// the length the share will have (an ID of that length fits exactly when the real one does).
pub fn check_fits(kind: &Kind, share_id: &str) -> Result<(), EnvelopeError> {
    header_bytes(kind, share_id).map(|_| ())
}

/// The plaintext of an upload share sealed for `share_id`: the envelope around `body`.
pub fn build(kind: &Kind, share_id: &str, body: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    let header = header_bytes(kind, share_id)?;
    let mut out = Vec::with_capacity(PREFIX_LEN + header.len() + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(header.len() as u16).to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(body);
    Ok(out)
}

/// A string that must be a JSON string when the key is present (`null` is not
/// "absent"); an absent key stays `None` through `#[serde(default)]`.
fn present_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// The header as it is read: exactly these keys (`deny_unknown_fields`), none twice
/// (serde refuses a duplicate field).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderIn {
    #[serde(rename = "contentType")]
    content_type: String,
    #[serde(default, rename = "shareId", deserialize_with = "present_string")]
    share_id: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    filename: Option<String>,
    #[serde(default, rename = "mimeType", deserialize_with = "present_string")]
    mime_type: Option<String>,
}

/// An opened envelope: what the sender sealed, and the content.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened {
    pub kind: Kind,
    pub body: Vec<u8>,
}

/// Steps 1 to 3 of the share-binding contract §5: the plaintext starts with the envelope, the
/// envelope is well formed (its `shareId` is present for every content type and is a valid share
/// ID: a header without one is damaged, with **no fallback**), and the sealed `shareId` equals
/// `compared_id` as an exact string. `compared_id` is the canonical share ID the CLI sent to
/// `access` and `open`, never a value core gave. Does not look at what the server reported
/// in the clear (that is [`Opened::check_against`], the last step).
pub fn open(plaintext: &[u8], compared_id: &str) -> Result<Opened, EnvelopeError> {
    if plaintext.len() < MAGIC.len() || &plaintext[..MAGIC.len()] != MAGIC {
        return Err(EnvelopeError::OldFormat);
    }
    if plaintext.len() < PREFIX_LEN {
        return Err(EnvelopeError::Damaged);
    }
    let len = usize::from(u16::from_be_bytes([plaintext[4], plaintext[5]]));
    if !(MIN_HEADER_LEN..=MAX_HEADER_LEN).contains(&len) || plaintext.len() < PREFIX_LEN + len {
        return Err(EnvelopeError::Damaged);
    }
    let header = std::str::from_utf8(&plaintext[PREFIX_LEN..PREFIX_LEN + len]).map_err(|_| EnvelopeError::Damaged)?;
    // A struct also reads from a JSON array: only an object is the documented shape.
    if !header.trim_start().starts_with('{') {
        return Err(EnvelopeError::Damaged);
    }
    let parsed: HeaderIn = serde_json::from_str(header).map_err(|_| EnvelopeError::Damaged)?;
    let sealed_id = parsed.share_id.filter(|id| crate::ids::is_share_id(id)).ok_or(EnvelopeError::Damaged)?;
    let kind = match (parsed.content_type.as_str(), parsed.filename, parsed.mime_type) {
        ("text", None, None) => Kind::Text,
        ("password", None, None) => Kind::Password,
        ("html", None, None) => Kind::Html,
        ("file", Some(filename), Some(mime_type)) if !filename.is_empty() && !mime_type.is_empty() => {
            Kind::File { filename, mime_type }
        }
        _ => return Err(EnvelopeError::Damaged),
    };
    // The binding, before the label: content for another share and relabelled gets this refusal.
    if sealed_id != compared_id {
        return Err(EnvelopeError::WrongShare);
    }
    Ok(Opened { kind, body: plaintext[PREFIX_LEN + len..].to_vec() })
}

impl Opened {
    /// The last step (the label): what the server reported in the clear equals what the
    /// sender sealed, as exact strings. `clear_file` is the reported `filename` and
    /// `mimeType`, `None` when the answer had no `fileMetadata`. The clear `size`
    /// and `extension` are not compared and not used.
    pub fn check_against(&self, clear_content_type: &str, clear_file: Option<(&str, &str)>) -> Result<(), EnvelopeError> {
        let same = match (&self.kind, clear_file) {
            (Kind::File { filename, mime_type }, Some((clear_name, clear_mime))) => {
                clear_content_type == "file" && filename == clear_name && mime_type == clear_mime
            }
            (Kind::File { .. }, None) => false,
            (Kind::Text | Kind::Password | Kind::Html, None) => clear_content_type == self.kind.content_type(),
            (Kind::Text | Kind::Password | Kind::Html, Some(_)) => false,
        };
        if same {
            Ok(())
        } else {
            Err(EnvelopeError::Changed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use serde_json::Value;

    /// The ID most tests seal for and compare with.
    const SID: &str = "k7m29xqp";

    /// A `file` kind.
    fn f(name: &str, mime: &str) -> Kind {
        Kind::File { filename: name.into(), mime_type: mime.into() }
    }

    // The vectors are the leader's (`docs/tasks/share-binding/vectors.json`, and the task 165
    // `docs/tasks/sealed-name/vectors.json`), made with `node:crypto`; each fixture is a
    // byte-for-byte copy (a test compares them), and the encryption here is composed from the
    // `pbkdf2` and `aes-gcm` crates directly, never through `encrypt_bytes`.
    fn vectors() -> Value {
        serde_json::from_str(BINDING_VECTORS_JSON).unwrap()
    }

    /// The share-binding vectors (task 188), copied byte for byte into this repository so a checkout
    /// of the CLI alone builds and tests.
    const BINDING_VECTORS_JSON: &str = include_str!("../tests/fixtures/share-binding-vectors.json");
    /// The task 165 vectors: each payload is still good, and is now refused as damaged.
    const SEALED_NAME_VECTORS_JSON: &str = include_str!("../tests/fixtures/sealed-name-vectors.json");

    /// What the byte comparison of a fixture with the leader's file came to.
    #[derive(Debug, PartialEq, Eq)]
    enum Comparison {
        /// The leader's file exists and is identical.
        Identical,
        /// There is no such file (a checkout of cli-rs alone): the sentence that says so.
        Skipped(String),
    }

    /// Compare `fixture` with the leader's file at `leaders`.
    fn compare_with_the_leaders_file(leaders: &str, fixture: &str) -> Comparison {
        match std::fs::read(leaders) {
            Ok(original) => {
                assert_eq!(original, fixture.as_bytes(), "a fixture under tests/fixtures/ drifted from {leaders}");
                Comparison::Identical
            }
            Err(_) => Comparison::Skipped(format!("SKIPPED the byte comparison: {leaders} does not exist (a checkout of cli-rs alone); the fixture is used as is")),
        }
    }

    /// The one place the skip is said: only the real comparison prints it (the skip-path self-test
    /// writes it to a buffer instead, so no "SKIPPED" line is printed for a comparison that was made).
    fn say_if_skipped(comparison: &Comparison, out: &mut dyn std::io::Write) {
        if let Comparison::Skipped(sentence) = comparison {
            writeln!(out, "{sentence}").unwrap();
        }
    }

    #[test]
    fn the_copies_of_the_vectors_are_byte_identical_to_the_leaders_when_the_leaders_exist() {
        // In the full repository the leader's files are there and must be identical; in a checkout
        // of cli-rs alone they are not, and the test says so and passes (the next test covers both
        // branches whatever the tree).
        for (leaders, fixture) in [
            ("docs/tasks/share-binding/vectors.json", BINDING_VECTORS_JSON),
            ("docs/tasks/sealed-name/vectors.json", SEALED_NAME_VECTORS_JSON),
        ] {
            let path = format!("{}/../{leaders}", env!("CARGO_MANIFEST_DIR"));
            say_if_skipped(&compare_with_the_leaders_file(&path, fixture), &mut std::io::stderr());
        }
    }

    #[test]
    fn the_byte_comparison_of_the_vectors_compares_a_file_that_exists_and_skips_with_a_sentence_one_that_does_not() {
        let missing = concat!(env!("CARGO_MANIFEST_DIR"), "/no/such/dir/vectors.json");
        let skipped = compare_with_the_leaders_file(missing, BINDING_VECTORS_JSON);
        assert_eq!(skipped, Comparison::Skipped(format!("SKIPPED the byte comparison: {missing} does not exist (a checkout of cli-rs alone); the fixture is used as is")));
        let mut said = Vec::new();
        say_if_skipped(&skipped, &mut said);
        assert!(String::from_utf8(said).unwrap().starts_with("SKIPPED the byte comparison: "));
        let mut quiet = Vec::new();
        say_if_skipped(&Comparison::Identical, &mut quiet);
        assert!(quiet.is_empty(), "a comparison that was made says nothing");
        // A file that exists: the fixture against a copy of itself, whatever else the tree holds.
        let copy = std::env::temp_dir().join(format!("nullseal-share-binding-vectors-{}.json", std::process::id()));
        std::fs::write(&copy, BINDING_VECTORS_JSON).unwrap();
        let compared = compare_with_the_leaders_file(copy.to_str().unwrap(), BINDING_VECTORS_JSON);
        std::fs::remove_file(&copy).unwrap();
        assert_eq!(compared, Comparison::Identical);
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn vector_cipher(v: &Value) -> Aes256Gcm {
        let salt = B64.decode(v["saltB64"].as_str().unwrap()).unwrap();
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
            v["password"].as_str().unwrap().as_bytes(),
            &salt,
            v["iterations"].as_u64().unwrap() as u32,
            &mut key,
        );
        Aes256Gcm::new_from_slice(&key).unwrap()
    }

    fn seal_with_vector_inputs(v: &Value, plaintext: &[u8]) -> String {
        let iv = B64.decode(v["ivB64"].as_str().unwrap()).unwrap();
        B64.encode(vector_cipher(v).encrypt(&Nonce::try_from(&iv[..]).unwrap(), plaintext).unwrap())
    }

    fn unseal_with_vector_inputs(v: &Value, payload_b64: &str) -> Vec<u8> {
        let iv = B64.decode(v["ivB64"].as_str().unwrap()).unwrap();
        vector_cipher(v).decrypt(&Nonce::try_from(&iv[..]).unwrap(), B64.decode(payload_b64).unwrap().as_slice()).unwrap()
    }

    fn file_of(case: &Value) -> Option<(String, String)> {
        let h = &case["header"];
        (h["contentType"] == "file")
            .then(|| (h["filename"].as_str().unwrap().to_owned(), h["mimeType"].as_str().unwrap().to_owned()))
    }

    #[test]
    fn every_vector_is_built_byte_for_byte_and_sealed_to_its_encrypted_payload() {
        let v = vectors();
        for (name, case) in v["cases"].as_object().unwrap() {
            let file = file_of(case);
            let body = unhex(case["bodyHex"].as_str().unwrap());
            let content_type = case["header"]["contentType"].as_str().unwrap();
            let kind = Kind::of_upload(content_type, file.as_ref().map(|(n, m)| (n.as_str(), m.as_str())));
            let built = build(&kind, case["shareId"].as_str().unwrap(), &body).unwrap();
            assert_eq!(built, unhex(case["plaintextHex"].as_str().unwrap()), "{name}: the plaintext");
            assert_eq!(
                &built[PREFIX_LEN..PREFIX_LEN + case["headerBytes"].as_u64().unwrap() as usize],
                case["headerJson"].as_str().unwrap().as_bytes(),
                "{name}: the header bytes"
            );
            assert_eq!(seal_with_vector_inputs(&v, &built), case["encryptedPayloadB64"].as_str().unwrap(), "{name}: sealed");
        }
    }

    #[test]
    fn every_vector_opens_for_its_own_share_id_to_its_header_and_body_and_matches_its_own_clear_values() {
        let v = vectors();
        for (name, case) in v["cases"].as_object().unwrap() {
            let opened = open(&unhex(case["plaintextHex"].as_str().unwrap()), case["shareId"].as_str().unwrap()).unwrap();
            assert_eq!(opened.body, unhex(case["bodyHex"].as_str().unwrap()), "{name}: body");
            let content_type = case["header"]["contentType"].as_str().unwrap();
            assert_eq!(opened.kind.content_type(), content_type, "{name}");
            let file = file_of(case);
            let want = match &file {
                Some((filename, mime_type)) => Kind::File { filename: filename.clone(), mime_type: mime_type.clone() },
                None if content_type == "text" => Kind::Text,
                None => Kind::Password,
            };
            assert_eq!(opened.kind, want, "{name}");
            opened.check_against(content_type, file.as_ref().map(|(n, m)| (n.as_str(), m.as_str()))).unwrap();
        }
    }

    #[test]
    fn the_vectors_are_the_five_the_contract_names_with_ids_of_every_length() {
        let v = vectors();
        let mut names: Vec<&String> = v["cases"].as_object().unwrap().keys().collect();
        names.sort();
        assert_eq!(names, ["emptyFile", "file", "folder", "password", "text"]);
        let mut lens: Vec<usize> = v["cases"].as_object().unwrap().values().map(|c| c["shareId"].as_str().unwrap().len()).collect();
        lens.sort_unstable();
        assert_eq!(lens, [8, 8, 9, 10, 12]);
    }

    /// The contract's `recipient` rows: a recipient's verdict for given content, clear label and
    /// compared ID. Each row's payload is the plaintext, sealed.
    #[test]
    fn every_recipient_row_gives_the_verdict_the_contract_names() {
        let v = vectors();
        let rows = v["recipient"].as_array().unwrap();
        assert!(rows.len() >= 30, "{} rows", rows.len());
        for row in rows {
            let name = row["name"].as_str().unwrap();
            let plaintext = unhex(row["plaintextHex"].as_str().unwrap());
            assert_eq!(unseal_with_vector_inputs(&v, row["encryptedPayloadB64"].as_str().unwrap()), plaintext, "{name}: the payload is the plaintext, sealed");
            // The compared ID is the canonical share ID of what the recipient typed (the row's `typed`) or linked.
            let compared = row["comparedId"].as_str().unwrap();
            if let Some(typed) = row["typed"].as_str() {
                assert_eq!(crate::ids::canonical_share_id(typed).as_deref(), Some(compared), "{name}: typed");
            }
            let clear_type = row["clear"]["contentType"].as_str().unwrap();
            let clear_file = row["clear"]["fileMetadata"]
                .as_object()
                .map(|m| (m["filename"].as_str().unwrap().to_owned(), m["mimeType"].as_str().unwrap().to_owned()));
            let outcome = open(&plaintext, compared).and_then(|opened| opened.check_against(clear_type, clear_file.as_ref().map(|(n, m)| (n.as_str(), m.as_str()))));
            let verdicts: [(&str, Result<(), EnvelopeError>); 5] = [
                ("oldFormat", Err(EnvelopeError::OldFormat)),
                ("damaged", Err(EnvelopeError::Damaged)),
                ("anotherShare", Err(EnvelopeError::WrongShare)),
                ("changed", Err(EnvelopeError::Changed)),
                ("opens", Ok(())),
            ];
            let want = row["expect"].as_str().unwrap();
            let expected = verdicts.into_iter().find(|(n, _)| *n == want).expect("a known verdict name").1;
            assert_eq!(outcome, expected, "{name}: expected {want}");
        }
    }

    #[test]
    fn the_longest_name_that_fits_is_built_for_an_eight_and_a_twelve_character_id_and_one_more_is_refused() {
        let v = vectors();
        let limits = v["headerLimit"].as_array().unwrap();
        assert_eq!(limits.len(), 2);
        let ids: Vec<usize> = limits.iter().map(|l| l["shareId"].as_str().unwrap().len()).collect();
        assert_eq!(ids, [8, 12]);
        for limit in limits {
            let (id, mime) = (limit["shareId"].as_str().unwrap(), limit["mimeType"].as_str().unwrap());
            let fits = f(limit["fitsFilename"].as_str().unwrap(), mime);
            let over = f(limit["overFilename"].as_str().unwrap(), mime);
            let built = build(&fits, id, b"x").unwrap();
            assert_eq!(usize::from(u16::from_be_bytes([built[4], built[5]])), limit["fitsHeaderBytes"].as_u64().unwrap() as usize);
            check_fits(&fits, id).unwrap();
            assert_eq!(
                build(&over, id, b"x").unwrap_err(),
                EnvelopeError::HeaderTooLong { len: limit["overHeaderBytes"].as_u64().unwrap() as usize }
            );
            assert!(check_fits(&over, id).is_err());
        }
    }

    #[test]
    fn the_task_165_vectors_still_decrypt_to_their_plaintext_and_are_now_refused_as_damaged_having_no_share_id() {
        let v: Value = serde_json::from_str(SEALED_NAME_VECTORS_JSON).unwrap();
        let cases = v["cases"].as_object().unwrap();
        assert_eq!(cases.len(), 5);
        for (name, case) in cases {
            let plaintext = unhex(case["plaintextHex"].as_str().unwrap());
            assert_eq!(unseal_with_vector_inputs(&v, case["encryptedPayloadB64"].as_str().unwrap()), plaintext, "{name}: still decrypts");
            for compared in [SID, "h7k0m2n1", "k7m29xqp4tna"] {
                assert_eq!(open(&plaintext, compared).unwrap_err(), EnvelopeError::Damaged, "{name}: no fallback, whatever the ID");
            }
        }
    }

    // ── refusals (one test per rule of the contract's steps 1 and 2) ─────────

    /// A well-formed envelope around `header` (the bytes are the caller's).
    fn wrap(header: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = b"NSH1".to_vec();
        out.extend_from_slice(&(header.len() as u16).to_be_bytes());
        out.extend_from_slice(header);
        out.extend_from_slice(body);
        out
    }

    fn damaged(plaintext: &[u8]) {
        assert_eq!(open(plaintext, SID).unwrap_err(), EnvelopeError::Damaged);
    }

    #[test]
    fn a_raw_payload_is_the_old_format() {
        for raw in [&b"just the old content"[..], b"", b"NSH", b"NSH2\x00\x02{}", b"nsh1\x00\x02{}", b"\x00NSH1"] {
            assert_eq!(open(raw, SID).unwrap_err(), EnvelopeError::OldFormat, "{raw:?}");
        }
    }

    #[test]
    fn a_magic_without_its_two_length_bytes_is_damaged() {
        damaged(b"NSH1");
        damaged(b"NSH1\x00");
    }

    #[test]
    fn a_header_length_of_zero_or_one_is_damaged() {
        for len in [0u16, 1] {
            let mut p = b"NSH1".to_vec();
            p.extend_from_slice(&len.to_be_bytes());
            p.extend_from_slice(br#"{"contentType":"text","shareId":"k7m29xqp"}"#);
            damaged(&p);
        }
    }

    #[test]
    fn a_header_length_of_two_is_read_and_is_damaged_only_for_what_it_holds() {
        // `{}` has the right length and is an object with no keys.
        damaged(&wrap(b"{}", b"body"));
    }

    #[test]
    fn a_header_length_of_901_is_damaged_and_900_is_the_limit_even_when_the_bytes_are_there() {
        let mut p = b"NSH1".to_vec();
        p.extend_from_slice(&901u16.to_be_bytes());
        p.extend_from_slice(&vec![b' '; 901]);
        damaged(&p);

        // A 900-byte header that is padded with spaces after a valid object is read.
        let mut header = br#"{"contentType":"text","shareId":"k7m29xqp"}"#.to_vec();
        header.resize(900, b' ');
        assert_eq!(open(&wrap(&header, b"x"), SID).unwrap().kind, Kind::Text);
        header.push(b' ');
        damaged(&wrap(&header, b"x"));
    }

    #[test]
    fn a_header_length_past_the_end_of_the_plaintext_is_damaged() {
        let mut p = b"NSH1".to_vec();
        p.extend_from_slice(&80u16.to_be_bytes());
        p.extend_from_slice(br#"{"contentType":"text","shareId":"k7m29xqp"}"#); // 42 of the 80 promised bytes
        damaged(&p);
    }

    #[test]
    fn a_header_that_is_not_utf8_is_damaged() {
        let mut header = br#"{"contentType":"text","shareId":"k7m29xqp","x":""#.to_vec();
        header.extend_from_slice(&[0xff, 0xfe]);
        header.extend_from_slice(b"\"}");
        damaged(&wrap(&header, b""));
        damaged(&wrap(&[0xff, 0xff, 0xff], b""));
    }

    #[test]
    fn invalid_utf8_inside_a_value_is_damaged_and_never_replaced_with_a_lossy_character() {
        let mut header = br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a"#.to_vec();
        header.push(0xff);
        header.extend_from_slice(br#"b","mimeType":"m"}"#);
        damaged(&wrap(&header, b"body"));
        // The same bytes with a valid character in the value are read: only the byte was wrong.
        let mut ok = br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a"#.to_vec();
        ok.extend_from_slice("é".as_bytes());
        ok.extend_from_slice(br#"b","mimeType":"m"}"#);
        assert_eq!(open(&wrap(&ok, b"body"), SID).unwrap().kind, f("aéb", "m"));
    }

    #[test]
    fn bytes_after_the_object_inside_the_header_length_are_damaged() {
        let mut header = br#"{"contentType":"text","shareId":"k7m29xqp"}"#.to_vec();
        header.push(0);
        damaged(&wrap(&header, b"body"));
        // Spaces after the object are whitespace and are read (the contract's JSON allows them).
        let mut spaced = br#"{"contentType":"text","shareId":"k7m29xqp"}"#.to_vec();
        spaced.push(b' ');
        assert_eq!(open(&wrap(&spaced, b"body"), SID).unwrap().kind, Kind::Text);
    }

    #[test]
    fn a_header_that_is_not_json_or_not_one_object_is_damaged() {
        for header in [
            &b"not json at all"[..],
            b"[\"file\",\"a.txt\",\"text/plain\"]",
            b"\"text\"",
            b"null",
            b"42",
            br#"{"contentType":"text","shareId":"k7m29xqp"} {"contentType":"text","shareId":"k7m29xqp"}"#,
            br#"{"contentType":"text","shareId":"k7m29xqp"}trailing"#,
            br#"{"contentType":"text","shareId":"k7m29xqp""#,
        ] {
            damaged(&wrap(header, b"body"));
        }
    }

    #[test]
    fn a_missing_key_is_damaged_and_a_missing_share_id_on_every_content_type_is_too() {
        for header in [
            &br#"{"shareId":"k7m29xqp","filename":"a.txt","mimeType":"text/plain"}"#[..],
            br#"{"contentType":"file","shareId":"k7m29xqp","mimeType":"text/plain"}"#,
            br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a.txt"}"#,
            br#"{"contentType":"file","shareId":"k7m29xqp"}"#,
            // No `shareId`: the server must not be able to strip the binding (no fallback).
            br#"{"contentType":"text"}"#,
            br#"{"contentType":"password"}"#,
            br#"{"contentType":"file","filename":"a.txt","mimeType":"text/plain"}"#,
        ] {
            damaged(&wrap(header, b"body"));
        }
    }

    #[test]
    fn an_extra_key_is_damaged_on_every_content_type() {
        for header in [
            &br#"{"contentType":"text","shareId":"k7m29xqp","extra":1}"#[..],
            br#"{"contentType":"text","shareId":"k7m29xqp","filename":"a.txt"}"#,
            br#"{"contentType":"text","shareId":"k7m29xqp","mimeType":"text/plain"}"#,
            br#"{"contentType":"password","shareId":"k7m29xqp","filename":"a.txt","mimeType":"text/plain"}"#,
            br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a.txt","mimeType":"text/plain","size":4}"#,
            br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a.txt","mimeType":"text/plain","extension":".txt"}"#,
        ] {
            damaged(&wrap(header, b"body"));
        }
    }

    #[test]
    fn a_wrong_type_is_damaged_and_null_is_not_absent() {
        for header in [
            &br#"{"contentType":1,"shareId":"k7m29xqp"}"#[..],
            br#"{"contentType":null,"shareId":"k7m29xqp"}"#,
            br#"{"contentType":["text"],"shareId":"k7m29xqp"}"#,
            br#"{"contentType":"file","shareId":"k7m29xqp","filename":7,"mimeType":"text/plain"}"#,
            br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a.txt","mimeType":false}"#,
            br#"{"contentType":"file","shareId":"k7m29xqp","filename":null,"mimeType":"text/plain"}"#,
            br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a.txt","mimeType":null}"#,
            br#"{"contentType":"text","shareId":"k7m29xqp","filename":null}"#,
            br#"{"contentType":"text","shareId":"k7m29xqp","mimeType":null}"#,
            br#"{"contentType":"text","shareId":7}"#,
            br#"{"contentType":"text","shareId":null}"#,
        ] {
            damaged(&wrap(header, b"body"));
        }
    }

    #[test]
    fn a_share_id_that_is_not_a_valid_share_id_is_damaged_never_another_share_and_never_repaired() {
        for bad in ["", "K7M29XQP", "k7m2-9xqp", "k7m2 9xqp", "k7m29xq", "k7m29xqp4tn", "k7m29xqp4tnaa", "k7m9xq", "k7m29xqi", "k7m29xql", "k7m29xqo", "k7m29xqu", "k7m29xqp\n"] {
            let header = format!(r#"{{"contentType":"text","shareId":"{}"}}"#, bad.replace('\n', "\\n"));
            // Whatever the recipient compares with (even the same text), a malformed sealed ID is damaged.
            assert_eq!(open(&wrap(header.as_bytes(), b"x"), bad).unwrap_err(), EnvelopeError::Damaged, "{bad:?}");
            assert_eq!(open(&wrap(header.as_bytes(), b"x"), SID).unwrap_err(), EnvelopeError::Damaged, "{bad:?}");
        }
    }

    #[test]
    fn an_empty_filename_or_mime_type_is_damaged() {
        damaged(&wrap(br#"{"contentType":"file","shareId":"k7m29xqp","filename":"","mimeType":"text/plain"}"#, b"x"));
        damaged(&wrap(br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a.txt","mimeType":""}"#, b"x"));
    }

    #[test]
    fn an_unknown_content_type_is_damaged() {
        for t in ["sync", "File", "TEXT", "", "binary"] {
            damaged(&wrap(format!(r#"{{"contentType":"{t}","shareId":"k7m29xqp"}}"#).as_bytes(), b"x"));
        }
    }

    #[test]
    fn a_key_given_twice_is_damaged() {
        damaged(&wrap(br#"{"contentType":"text","contentType":"text","shareId":"k7m29xqp"}"#, b"x"));
        damaged(&wrap(br#"{"contentType":"text","shareId":"k7m29xqp","shareId":"k7m29xqp"}"#, b"x"));
        damaged(&wrap(br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a","filename":"b","mimeType":"m"}"#, b"x"));
        damaged(&wrap(br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a","mimeType":"m","mimeType":"m"}"#, b"x"));
    }

    #[test]
    fn a_header_in_another_key_order_or_with_whitespace_is_read() {
        let opened = open(&wrap(br#" { "mimeType" : "text/plain", "shareId":"k7m29xqp", "filename":"a.txt", "contentType":"file" } "#, b"hi"), SID).unwrap();
        assert_eq!(opened.kind, Kind::File { filename: "a.txt".into(), mime_type: "text/plain".into() });
        assert_eq!(opened.body, b"hi");
    }

    #[test]
    fn the_body_is_everything_after_the_header_and_may_look_like_an_envelope_itself() {
        let inner = build(&Kind::Text, SID, b"inner").unwrap();
        let outer = build(&Kind::Text, SID, &inner).unwrap();
        assert_eq!(open(&outer, SID).unwrap().body, inner);
        assert_eq!(open(&build(&Kind::Text, SID, b"").unwrap(), SID).unwrap().body, b"");
    }

    // ── the binding (step 3) ─────────────────────────────────────────────────

    #[test]
    fn content_sealed_for_another_share_is_refused_in_every_way_two_ids_differ() {
        let sealed = build(&Kind::Text, SID, b"top secret").unwrap();
        open(&sealed, SID).unwrap();
        for other in [
            "h7k9m2np",       // another share
            "k7m29xq",        // the sealed ID without its last character
            "k7m29xqp4",      // the sealed ID with one more
            "k7m29xq0",       // the last character only
            "K7M29XQP",       // upper case: the compared ID is always canonical, so an exact comparison
            "k7m2-9xqp",
            "",
        ] {
            assert_eq!(open(&sealed, other).unwrap_err(), EnvelopeError::WrongShare, "{other:?}");
        }
    }

    #[test]
    fn the_binding_comes_before_the_label_so_content_for_another_share_and_relabelled_is_another_share() {
        let sealed = build(&f("a.txt", "text/plain"), SID, b"x").unwrap();
        // Opening for another ID fails before the label is ever looked at.
        assert_eq!(open(&sealed, "h7k9m2np").unwrap_err(), EnvelopeError::WrongShare);
        // For the right ID the label is then compared, and a different one is `Changed`.
        assert_eq!(open(&sealed, SID).unwrap().check_against("text", None).unwrap_err(), EnvelopeError::Changed);
    }

    // ── the comparison (the label) ───────────────────────────────────────────

    fn file(name: &str, mime: &str) -> Opened {
        open(&build(&f(name, mime), SID, b"x").unwrap(), SID).unwrap()
    }

    #[test]
    fn a_file_whose_clear_values_equal_the_sealed_ones_matches() {
        file("a.txt", "text/plain").check_against("file", Some(("a.txt", "text/plain"))).unwrap();
    }

    #[test]
    fn a_different_clear_filename_is_changed_in_every_way_two_strings_differ() {
        let sealed = file("Report.txt", "text/plain");
        for other in ["report.txt", "Report.txt ", "Repört.txt", "Report.TXT", "other.txt", "Report.txt\0", ""] {
            assert_eq!(
                sealed.check_against("file", Some((other, "text/plain"))).unwrap_err(),
                EnvelopeError::Changed,
                "{other:?}"
            );
        }
    }

    #[test]
    fn a_different_clear_mime_type_is_changed_in_both_directions_for_the_folder_marker() {
        let folder = crate::archive::FOLDER_MIME;
        // The sender sealed a folder; the server reports a plain zip.
        let sealed_folder = file("photos.zip", folder);
        assert_eq!(
            sealed_folder.check_against("file", Some(("photos.zip", "application/octet-stream"))).unwrap_err(),
            EnvelopeError::Changed
        );
        // The sender sealed a plain zip; the server puts the folder marker on it.
        let sealed_plain = file("photos.zip", "application/octet-stream");
        assert_eq!(sealed_plain.check_against("file", Some(("photos.zip", folder))).unwrap_err(), EnvelopeError::Changed);
        // And the ordinary other mime types.
        assert_eq!(file("a.txt", "text/plain").check_against("file", Some(("a.txt", "text/html"))).unwrap_err(), EnvelopeError::Changed);
    }

    #[test]
    fn a_different_clear_content_type_is_changed() {
        let text = open(&build(&Kind::Text, SID, b"x").unwrap(), SID).unwrap();
        let password = open(&build(&Kind::Password, SID, b"x").unwrap(), SID).unwrap();
        assert_eq!(text.check_against("password", None).unwrap_err(), EnvelopeError::Changed);
        assert_eq!(password.check_against("text", None).unwrap_err(), EnvelopeError::Changed);
        assert_eq!(text.check_against("file", None).unwrap_err(), EnvelopeError::Changed);
        assert_eq!(text.check_against("", None).unwrap_err(), EnvelopeError::Changed);
        assert_eq!(file("a", "b").check_against("text", Some(("a", "b"))).unwrap_err(), EnvelopeError::Changed);
        assert_eq!(file("a", "b").check_against("sync", Some(("a", "b"))).unwrap_err(), EnvelopeError::Changed);
        text.check_against("text", None).unwrap();
        password.check_against("password", None).unwrap();
    }

    #[test]
    fn file_metadata_present_on_text_or_a_password_and_absent_on_a_file_is_changed() {
        for ct in ["text", "password"] {
            let sealed = open(&build(&Kind::of_upload(ct, None), SID, b"x").unwrap(), SID).unwrap();
            assert_eq!(sealed.check_against(ct, Some(("a.txt", "text/plain"))).unwrap_err(), EnvelopeError::Changed, "{ct}");
        }
        assert_eq!(file("a.txt", "text/plain").check_against("file", None).unwrap_err(), EnvelopeError::Changed);
    }

    // ── building ─────────────────────────────────────────────────────────────

    /// A file name that makes the header exactly `header_len` bytes.
    fn long_name(header_len: usize) -> String {
        let one_byte_name = header_bytes(&f("a", "text/plain"), SID).unwrap().len();
        "a".repeat(header_len - (one_byte_name - 1))
    }

    #[test]
    fn the_header_is_written_in_the_contract_key_order_with_the_share_id_for_every_kind() {
        for (kind, want) in [
            (Kind::Text, r#"{"contentType":"text","shareId":"k7m29xqp"}"#),
            (Kind::Password, r#"{"contentType":"password","shareId":"k7m29xqp"}"#),
            (f("a.txt", "text/plain"), r#"{"contentType":"file","shareId":"k7m29xqp","filename":"a.txt","mimeType":"text/plain"}"#),
        ] {
            assert_eq!(&build(&kind, SID, b"").unwrap()[PREFIX_LEN..], want.as_bytes());
        }
    }

    #[test]
    fn a_header_of_exactly_900_bytes_is_built_and_901_is_refused_with_its_length() {
        let name = long_name(900);
        let built = build(&f(&name, "text/plain"), SID, b"body").unwrap();
        assert_eq!(usize::from(u16::from_be_bytes([built[4], built[5]])), 900);
        assert_eq!(open(&built, SID).unwrap().body, b"body");

        let name = long_name(901);
        assert_eq!(
            build(&f(&name, "text/plain"), SID, b"body").unwrap_err(),
            EnvelopeError::HeaderTooLong { len: 901 }
        );
        assert_eq!(check_fits(&f(&name, "text/plain"), SID).unwrap_err(), EnvelopeError::HeaderTooLong { len: 901 });
        check_fits(&f(&long_name(900), "text/plain"), SID).unwrap();
    }

    #[test]
    fn the_limit_counts_the_share_id_so_a_longer_id_takes_four_bytes_off_the_name() {
        let name = long_name(900);
        check_fits(&f(&name, "text/plain"), SID).unwrap();
        // Four more characters of ID: the same name is now four bytes over.
        assert_eq!(
            check_fits(&f(&name, "text/plain"), "k7m29xqp4tna").unwrap_err(),
            EnvelopeError::HeaderTooLong { len: 904 }
        );
    }

    /// The header's length for a one-byte name, less that byte: what surrounds a name.
    fn fixed_part() -> usize {
        header_bytes(&f("a", "text/plain"), SID).unwrap().len() - 1
    }

    #[test]
    fn the_limit_counts_bytes_not_characters() {
        // 'á' is two bytes in UTF-8: 450 of them is 900 bytes of name alone.
        let name = "á".repeat(450);
        assert_eq!(
            build(&f(&name, "text/plain"), SID, b"").unwrap_err(),
            EnvelopeError::HeaderTooLong { len: fixed_part() + 900 }
        );
    }

    #[test]
    fn the_senders_limit_can_be_lowered_on_a_thread_and_comes_back() {
        let fixed = fixed_part();
        let guard = lower_sender_limit_for_test(80);
        assert_eq!(
            build(&f("a.txt", "text/plain"), SID, b"").unwrap_err(),
            EnvelopeError::HeaderTooLong { len: fixed + 5 }
        );
        drop(guard);
        build(&f("a.txt", "text/plain"), SID, b"").unwrap();
    }

    #[test]
    fn a_kind_is_made_from_the_wire_values_and_only_a_name_and_type_make_a_file() {
        assert_eq!(Kind::of_upload("text", None), Kind::Text);
        assert_eq!(Kind::of_upload("password", None), Kind::Password);
        assert_eq!(Kind::of_upload("file", Some(("a", "b"))), f("a", "b"));
        // A `file` with no metadata is never written as a file: it cannot carry a name it does not have.
        assert_eq!(Kind::of_upload("file", None), Kind::Text);
    }

    #[test]
    fn a_file_without_a_name_or_a_type_is_refused_at_the_sender() {
        assert_eq!(build(&f("", "text/plain"), SID, b"x").unwrap_err(), EnvelopeError::NoName);
        assert_eq!(build(&f("a.txt", ""), SID, b"x").unwrap_err(), EnvelopeError::NoName);
    }

    #[test]
    fn the_refusal_sentences_say_what_the_contract_says() {
        let old = EnvelopeError::OldFormat.to_string();
        assert!(old.contains("older version of NullSeal") && old.contains("share it again"), "{old}");
        let damaged = EnvelopeError::Damaged.to_string();
        assert!(damaged.contains("not in the expected form") && damaged.contains("nothing was saved"), "{damaged}");
        let changed = EnvelopeError::Changed.to_string();
        assert!(changed.contains("not the one the sender sealed") && changed.contains("nothing was saved"), "{changed}");
        let another = EnvelopeError::WrongShare.to_string();
        assert!(another.contains("sealed for another share") && another.contains("not for this link") && another.contains("nothing was saved"), "{another}");
        let long = EnvelopeError::HeaderTooLong { len: 950 }.to_string();
        assert!(long.contains("file name is too long") && long.contains("950") && long.contains("900"), "{long}");
        // Four distinct sentences.
        for (a, b) in [(&old, &damaged), (&damaged, &changed), (&old, &changed), (&another, &old), (&another, &damaged), (&another, &changed)] {
            assert_ne!(a, b);
        }
    }

    #[test]
    fn a_control_character_and_a_quote_in_a_name_are_escaped_the_way_json_stringify_does() {
        let built = build(&f("a\"b\\c\n.txt", "text/plain"), SID, b"").unwrap();
        assert_eq!(
            &built[PREFIX_LEN..],
            br#"{"contentType":"file","shareId":"k7m29xqp","filename":"a\"b\\c\n.txt","mimeType":"text/plain"}"#
        );
    }
}
