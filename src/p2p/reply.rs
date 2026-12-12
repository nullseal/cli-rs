//! What the recipient says back on the DataChannel, sealed, and how the sender reads it
//! (tasks 160 and 166).
//!
//! Two frames travel recipient to sender, both sealed under the key of the stream the sender
//! announced, at a nonce index of their own (the top bit set and 63 random bits, so no two replies
//! share a nonce and none is a chunk's: [`crate::crypto::StreamCipher::seal_reply`]):
//!
//! - the **refusal** (`0x03`, task 160, [`super::refusal`]): the reason class of a name the
//!   recipient will not save, padded to a fixed size;
//! - the **confirmation** (`0x04`, task 166): the raw 32-byte SHA-256 of the whole content the
//!   recipient verified and has safely saved. It is the only thing that makes a sender say
//!   "Transfer complete."; what core relays (`p2p:complete`, `p2p:both-completed`, an ACK) never is.
//!   57 bytes in all, always ([`super::codec::CONFIRMATION_LEN`]); nothing is in the clear but the
//!   tag and the index.
//!
//! The sender reads them with [`ReplyOpener`]. A CLI sender makes a **new** stream cipher (new salt
//! and base IV) for every connection round, and a recipient seals its reply under the stream that
//! *delivered* the End frame, which after a reconnect may be an earlier round's. So the opener keeps
//! the announced parameters of every round of the share ([`ReplyOpener::add_round`], at most
//! [`MAX_ROUNDS`], the newest kept) and tries each, newest first, when a reply frame arrives. A key
//! is derived only when a frame of the right shape arrives, once per round (a peer that sends many
//! bad frames costs one derivation per round, not one per frame). A frame that opens under none, or
//! whose body is not what the tag promises, says nothing: the tag is not authenticated, the body
//! size and content are.

use std::collections::VecDeque;

use crate::crypto::{ReplySealer, Sealed, StreamDecryptor, StreamEncryptionMetadata};
use crate::transfer::engine::unpad_reason;

use super::codec;

/// The size of the content digest a confirmation carries.
pub const DIGEST_LEN: usize = 32;

/// How many rounds of one share the opener remembers. The retry budget is three, but it starts afresh
/// whenever a transfer makes progress, so a long share on a poor line may have many rounds; the
/// oldest round beyond this is forgotten. (A reply sealed under a forgotten round's key says
/// nothing: the sender ends unconfirmed, the safe side.)
pub const MAX_ROUNDS: usize = 16;

/// The confirmation frame for content whose SHA-256 is `digest`, sealed with the recipient's side of
/// the key of the stream that delivered the End frame (`StreamDecryptor::reply_cipher`: no second
/// derivation). A fresh random reply index each time.
pub fn seal_confirmation(cipher: &mut ReplySealer, digest: &[u8; DIGEST_LEN]) -> Sealed {
    // The body is a fixed 32 bytes: AES-GCM cannot refuse to seal it.
    let (index, ciphertext) = cipher.seal_reply(digest).expect("a fixed-size digest always seals");
    codec::seal_confirmation(index, ciphertext)
}

/// [`seal_confirmation`] at a reply index the test picks (the vectors of task 166).
#[cfg(test)]
pub fn seal_confirmation_at(cipher: &mut ReplySealer, index: u64, digest: &[u8; DIGEST_LEN]) -> Sealed {
    let ciphertext = cipher.seal_reply_at(index, digest).expect("a fixed-size digest always seals");
    codec::seal_confirmation(index, ciphertext)
}

/// What a recipient's reply frame says, once it has opened and been checked.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    /// The recipient has this content: the transfer is complete.
    Confirmed,
    /// The recipient refuses the name, for this reason (a fixed string of the rule).
    Refused(String),
}

/// One round's stream: its announced parameters and, once a reply frame needed it, its key
/// (`Some(None)`: the parameters cannot make a key, which is not retried).
struct Round {
    meta: StreamEncryptionMetadata,
    key: Option<Option<StreamDecryptor>>,
}

/// Reads the recipient's reply frames for one share: the confirmation of this content, or a
/// refusal.
pub struct ReplyOpener {
    password: String,
    digest: [u8; DIGEST_LEN],
    rounds: VecDeque<Round>,
}

impl ReplyOpener {
    /// `digest` is the SHA-256 of the content this sender is sending.
    pub fn new(password: &str, digest: [u8; DIGEST_LEN]) -> ReplyOpener {
        ReplyOpener { password: password.to_owned(), digest, rounds: VecDeque::new() }
    }

    /// A round announced `meta` on its channel: a reply sealed under it is now readable.
    pub fn add_round(&mut self, meta: StreamEncryptionMetadata) {
        if self.rounds.len() == MAX_ROUNDS {
            self.rounds.pop_front();
        }
        self.rounds.push_back(Round { meta, key: None });
    }

    /// The reply in `frame`, if it is one: a confirmation (tag `0x04`, 57 bytes, a reply index) that
    /// opens under a stream of this share and whose body is exactly this content's digest, or a
    /// refusal (tag `0x03`) that opens under one and carries exactly the padded reason. Anything else
    /// (another kind of frame, another size, one that does not open, a confirmation of other content,
    /// a refusal re-tagged as a confirmation or the other way round) is `None`.
    pub fn read(&mut self, frame: &[u8]) -> Option<Reply> {
        if let Some((index, ciphertext)) = codec::confirmation_ciphertext(frame) {
            let body = self.open(index, ciphertext)?;
            return (body == self.digest).then_some(Reply::Confirmed);
        }
        let (index, ciphertext) = codec::refusal_ciphertext(frame)?;
        let body = self.open(index, ciphertext)?;
        unpad_reason(&body).map(Reply::Refused)
    }

    /// The plaintext of the reply sealed at `index`, under the newest round's key that opens it.
    fn open(&mut self, index: u64, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let password = &self.password;
        self.rounds.iter_mut().rev().find_map(|round| {
            let key = round.key.get_or_insert_with(|| StreamDecryptor::from_metadata(&round.meta, password).ok());
            key.as_mut()?.open_reply(index, ciphertext).ok()
        })
    }

    /// How many rounds are remembered (tests).
    #[cfg(test)]
    pub fn rounds_kept(&self) -> usize {
        self.rounds.len()
    }

    /// How many rounds' keys were derived so far (tests).
    #[cfg(test)]
    pub fn keys_derived(&self) -> usize {
        self.rounds.iter().filter(|r| r.key.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{sha256_raw, StreamCipher};
    use crate::p2p::refusal::seal_for_sender;
    use serde_json::Value;

    const PASSWORD: &str = "reply-module-pass";
    const CONTENT: &[u8] = b"the content under confirmation";

    fn digest() -> [u8; DIGEST_LEN] {
        sha256_raw(CONTENT)
    }

    /// The parameters one round of a sender announces: a fresh salt and base IV each time, as the
    /// CLI sender makes them.
    fn a_round() -> StreamEncryptionMetadata {
        StreamCipher::new(PASSWORD, 10).metadata()
    }

    fn sealer(meta: &StreamEncryptionMetadata, password: &str) -> ReplySealer {
        StreamDecryptor::from_metadata(meta, password).unwrap().reply_cipher()
    }

    fn opener_with(rounds: &[&StreamEncryptionMetadata]) -> ReplyOpener {
        let mut opener = ReplyOpener::new(PASSWORD, digest());
        for round in rounds {
            opener.add_round((*round).clone());
        }
        opener
    }

    #[test]
    fn a_confirmation_is_57_bytes_sealed_and_opens_for_the_sender_of_that_content() {
        let meta = a_round();
        let frame = seal_confirmation(&mut sealer(&meta, PASSWORD), &digest());
        let bytes = frame.as_bytes();
        assert_eq!(bytes.len(), 57);
        assert_eq!(bytes[0], codec::FRAME_CONFIRMATION);
        assert!(!crate::crypto::contains_bytes(bytes, &digest()), "the digest is not in the clear");
        let mut opener = opener_with(&[&meta]);
        assert_eq!(opener.read(bytes), Some(Reply::Confirmed));
        assert_eq!(opener.read(bytes), Some(Reply::Confirmed), "again, with the key already derived");
        assert_eq!(opener.keys_derived(), 1);
    }

    #[test]
    fn two_confirmations_under_one_stream_never_share_a_nonce() {
        let meta = a_round();
        let mut cipher = sealer(&meta, PASSWORD);
        let mut opener = opener_with(&[&meta]);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..4 {
            let frame = seal_confirmation(&mut cipher, &digest()).into_bytes();
            let (index, _) = codec::confirmation_ciphertext(&frame).expect("a confirmation frame");
            assert_eq!(index >> 63, 1, "a reply index, never a chunk's");
            assert!(seen.insert(index), "a nonce index was used twice");
            assert_eq!(opener.read(&frame), Some(Reply::Confirmed));
        }
    }

    /// The contract's "which channel, which key": a reply sealed under round 1's stream arrives on
    /// round 2's channel, and the sender, which announced both, opens it. A key of a stream this share
    /// never announced opens nothing.
    #[test]
    fn a_confirmation_sealed_under_an_earlier_rounds_key_is_read_by_a_sender_that_announced_both() {
        let (round1, round2) = (a_round(), a_round());
        assert_ne!(round1.salt, round2.salt, "a new salt every round");
        let frame = seal_confirmation(&mut sealer(&round1, PASSWORD), &digest()).into_bytes();
        let mut both = opener_with(&[&round1, &round2]);
        assert_eq!(both.read(&frame), Some(Reply::Confirmed));
        assert_eq!(both.keys_derived(), 2, "the newest round was tried first and then the one that opens it");
        let mut only_round2 = opener_with(&[&round2]);
        assert_eq!(only_round2.read(&frame), None, "another share's stream: nothing");
        let mut newest_first = opener_with(&[&round1, &round2]);
        let frame2 = seal_confirmation(&mut sealer(&round2, PASSWORD), &digest()).into_bytes();
        assert_eq!(newest_first.read(&frame2), Some(Reply::Confirmed));
        assert_eq!(newest_first.keys_derived(), 1, "the newest round opened it: the older key was never derived");
    }

    #[test]
    fn a_refusal_sealed_under_any_round_of_the_share_is_read_too() {
        let (round1, round2) = (a_round(), a_round());
        let refusal = seal_for_sender(&mut sealer(&round1, PASSWORD), "windows drive prefix").into_bytes();
        assert_eq!(opener_with(&[&round1, &round2]).read(&refusal), Some(Reply::Refused("windows drive prefix".into())));
        assert_eq!(opener_with(&[&round2]).read(&refusal), None);
    }

    #[test]
    fn a_confirmation_sealed_under_another_password_opens_nothing() {
        let meta = a_round();
        let frame = seal_confirmation(&mut sealer(&meta, "another-password"), &digest()).into_bytes();
        assert_eq!(opener_with(&[&meta]).read(&frame), None);
    }

    #[test]
    fn a_confirmation_of_other_content_is_not_this_senders() {
        let meta = a_round();
        let frame = seal_confirmation(&mut sealer(&meta, PASSWORD), &sha256_raw(b"other content")).into_bytes();
        assert_eq!(opener_with(&[&meta]).read(&frame), None, "it opens, but says nothing about this content");
    }

    /// The tag is not authenticated: the body size and content are.
    #[test]
    fn a_refusal_re_tagged_as_a_confirmation_and_a_confirmation_re_tagged_as_a_refusal_say_nothing() {
        let meta = a_round();
        let mut refusal = seal_for_sender(&mut sealer(&meta, PASSWORD), "windows drive prefix").into_bytes();
        refusal[0] = codec::FRAME_CONFIRMATION;
        let mut confirmation = seal_confirmation(&mut sealer(&meta, PASSWORD), &digest()).into_bytes();
        confirmation[0] = codec::FRAME_REFUSAL;
        let mut opener = opener_with(&[&meta]);
        assert_eq!(opener.read(&refusal), None, "281 bytes under the confirmation's tag");
        assert_eq!(opener.read(&confirmation), None, "a 32-byte body under the refusal's tag is no reason");
    }

    #[test]
    fn a_frame_of_another_kind_a_garbled_one_or_a_chunks_index_says_nothing_and_costs_no_key() {
        let meta = a_round();
        let good = seal_confirmation(&mut sealer(&meta, PASSWORD), &digest()).into_bytes();
        let mut opener = opener_with(&[&meta]);
        let end = codec::encode_end(3).into_bytes();
        assert_eq!(opener.read(&end), None);
        assert_eq!(opener.read(&[]), None);
        let mut as_chunk = good.clone();
        as_chunk[1] = 0;
        assert_eq!(opener.read(&as_chunk), None);
        assert_eq!(opener.keys_derived(), 0, "frames of the wrong shape cost no key derivation");
        let mut garbled = good.clone();
        *garbled.last_mut().unwrap() ^= 1;
        assert_eq!(opener.read(&garbled), None);
        assert_eq!(opener.keys_derived(), 1);
        assert_eq!(opener.read(&garbled), None);
        assert_eq!(opener.keys_derived(), 1, "once per round, not once per frame");
        assert_eq!(opener.read(&good), Some(Reply::Confirmed), "the garbage did not spoil the opener");
    }

    #[test]
    fn a_round_whose_parameters_make_no_key_opens_nothing_and_is_not_retried() {
        let good_meta = a_round();
        let mut bad = a_round();
        bad.salt = "!!".into();
        let frame = seal_confirmation(&mut sealer(&good_meta, PASSWORD), &digest()).into_bytes();
        let mut opener = opener_with(&[&bad]);
        assert_eq!(opener.read(&frame), None);
        assert_eq!(opener.read(&frame), None);
        assert_eq!(opener.keys_derived(), 1);
    }

    #[test]
    fn only_the_newest_rounds_are_remembered_and_an_older_ones_reply_says_nothing() {
        let first = a_round();
        let frame = seal_confirmation(&mut sealer(&first, PASSWORD), &digest()).into_bytes();
        let mut opener = opener_with(&[&first]);
        for _ in 0..MAX_ROUNDS - 1 {
            opener.add_round(a_round());
        }
        assert_eq!(opener.rounds_kept(), MAX_ROUNDS);
        assert_eq!(opener.read(&frame), Some(Reply::Confirmed), "still the oldest of the kept");
        opener.add_round(a_round());
        assert_eq!(opener.rounds_kept(), MAX_ROUNDS, "the bound holds");
        assert_eq!(opener.read(&frame), None, "the oldest round was forgotten");
    }

    // ── the leader's vectors (task 166), made with node:crypto ───────────────

    /// The leader's vectors, copied byte for byte into this repository so a checkout of the CLI
    /// alone builds and tests.
    const VECTORS_JSON: &str = include_str!("../../tests/fixtures/delivery-confirmation-vectors.json");

    /// What the byte comparison of the fixture with the leader's file came to.
    #[derive(Debug, PartialEq, Eq)]
    enum Comparison {
        /// The leader's file exists and is identical.
        Identical,
        /// There is no such file (a checkout of cli-rs alone): the sentence that says so.
        Skipped(String),
    }

    /// Compare the fixture with the leader's file at `leaders`.
    fn compare_with_the_leaders_file(leaders: &str) -> Comparison {
        match std::fs::read(leaders) {
            Ok(original) => {
                assert_eq!(original, VECTORS_JSON.as_bytes(), "tests/fixtures/delivery-confirmation-vectors.json drifted from {leaders}");
                Comparison::Identical
            }
            Err(_) => Comparison::Skipped(format!("SKIPPED the byte comparison: {leaders} does not exist (a checkout of cli-rs alone); the fixture is used as is")),
        }
    }

    /// The one place the skip is said: only a real comparison prints it.
    fn say_if_skipped(comparison: &Comparison, out: &mut dyn std::io::Write) {
        if let Comparison::Skipped(sentence) = comparison {
            writeln!(out, "{sentence}").unwrap();
        }
    }

    #[test]
    fn the_copy_of_the_vectors_is_byte_identical_to_the_leaders_when_the_leaders_exists() {
        // In the full repository the leader's file is there and must be identical; in a checkout of
        // cli-rs alone it is not, and the test says so and passes.
        let leaders = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/tasks/delivery-confirmation/vectors.json");
        say_if_skipped(&compare_with_the_leaders_file(leaders), &mut std::io::stderr());
    }

    /// Both branches, whatever the tree: a file that is there is compared; one that is not is a
    /// skip with its own sentence, which only the real comparison prints (this self-test writes it
    /// to a buffer, so no "SKIPPED" line is printed for a comparison that was not skipped).
    #[test]
    fn the_byte_comparison_of_the_vectors_compares_a_file_that_exists_and_skips_with_a_sentence_one_that_does_not() {
        let missing = concat!(env!("CARGO_MANIFEST_DIR"), "/no/such/dir/vectors.json");
        let skipped = compare_with_the_leaders_file(missing);
        assert_eq!(skipped, Comparison::Skipped(format!("SKIPPED the byte comparison: {missing} does not exist (a checkout of cli-rs alone); the fixture is used as is")));
        let mut said = Vec::new();
        say_if_skipped(&skipped, &mut said);
        assert!(String::from_utf8(said).unwrap().starts_with("SKIPPED the byte comparison: "));
        let mut quiet = Vec::new();
        say_if_skipped(&Comparison::Identical, &mut quiet);
        assert!(quiet.is_empty(), "a comparison that was made says nothing");
        // The fixture is compared with a copy of itself written next to the test: the branch of an
        // existing file, whatever else the tree holds.
        let copy = std::env::temp_dir().join(format!("nullseal-vectors-{}.json", std::process::id()));
        std::fs::write(&copy, VECTORS_JSON).unwrap();
        let compared = compare_with_the_leaders_file(copy.to_str().unwrap());
        std::fs::remove_file(&copy).unwrap();
        assert_eq!(compared, Comparison::Identical);
    }

    fn vectors() -> Value {
        serde_json::from_str(VECTORS_JSON).unwrap()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn vector_meta(v: &Value) -> StreamEncryptionMetadata {
        StreamEncryptionMetadata {
            algorithm: "AES-GCM".into(),
            kdf: crate::crypto::KDF_PBKDF2.into(),
            iterations: v["iterations"].as_u64().unwrap() as u32,
            salt: v["saltB64"].as_str().unwrap().into(),
            base_iv: v["baseIvB64"].as_str().unwrap().into(),
            chunk_size: crate::crypto::STREAM_CHUNK_SIZE,
            total_chunks: 1,
            total_plaintext_size: v["contentUtf8"].as_str().unwrap().len() as u64,
        }
    }

    /// The vectors' content digest, from their own content (the file's `contentChecksumHex` is
    /// checked against it).
    fn vector_digest(v: &Value) -> [u8; DIGEST_LEN] {
        let digest = sha256_raw(v["contentUtf8"].as_str().unwrap().as_bytes());
        assert_eq!(digest.to_vec(), unhex(v["contentChecksumHex"].as_str().unwrap()), "the vectors' own checksum");
        digest
    }

    #[test]
    fn the_vectors_two_confirmations_open_as_confirmations_of_that_content() {
        let v = vectors();
        let mut opener = ReplyOpener::new(v["password"].as_str().unwrap(), vector_digest(&v));
        opener.add_round(vector_meta(&v));
        for name in ["confirmation", "confirmationHighIndex"] {
            let frame = unhex(v[name]["frameHex"].as_str().unwrap());
            assert_eq!(frame.len(), 57, "{name}");
            assert_eq!(opener.read(&frame), Some(Reply::Confirmed), "{name}");
        }
    }

    #[test]
    fn the_vectors_five_frames_that_are_not_a_confirmation_are_not_one() {
        let v = vectors();
        let mut opener = ReplyOpener::new(v["password"].as_str().unwrap(), vector_digest(&v));
        opener.add_round(vector_meta(&v));
        let not = v["notAConfirmation"].as_object().unwrap();
        assert_eq!(not.len(), 5);
        for (name, vector) in not {
            let frame = unhex(vector["frameHex"].as_str().unwrap());
            assert_eq!(opener.read(&frame), None, "{name}");
        }
    }

    #[test]
    fn the_vectors_refusal_is_a_refusal_and_not_a_confirmation() {
        let v = vectors();
        let mut opener = ReplyOpener::new(v["password"].as_str().unwrap(), vector_digest(&v));
        opener.add_round(vector_meta(&v));
        let frame = unhex(v["refusalForContrast"]["frameHex"].as_str().unwrap());
        assert_eq!(opener.read(&frame), Some(Reply::Refused("windows drive prefix".into())));
        assert!(codec::confirmation_ciphertext(&frame).is_none());
    }

    /// With the random reply index replaced by the vector's, the recipient's seal produces the vectors'
    /// frame byte for byte (the contract names `confirmation.frameHex`; the all-ones index is only read).
    #[test]
    fn with_the_vectors_index_the_recipients_seal_produces_the_vectors_frame_byte_for_byte() {
        let v = vectors();
        let index = u64::from_str_radix(v["confirmation"]["indexHex"].as_str().unwrap(), 16).unwrap();
        let mut cipher = StreamDecryptor::from_metadata(&vector_meta(&v), v["password"].as_str().unwrap()).unwrap().reply_cipher();
        let frame = seal_confirmation_at(&mut cipher, index, &vector_digest(&v));
        let hex: String = frame.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, v["confirmation"]["frameHex"].as_str().unwrap());
    }

    /// The all-ones reply index is a valid index for a recipient that is not this CLI (the vectors have
    /// it): opening it moves no counter, so it neither panics (debug) nor wraps (release).
    #[test]
    fn a_reply_at_the_all_ones_index_opens_without_stepping_a_counter_past_it() {
        let v = vectors();
        let mut cipher = StreamDecryptor::from_metadata(&vector_meta(&v), v["password"].as_str().unwrap()).unwrap();
        let frame = unhex(v["confirmationHighIndex"]["frameHex"].as_str().unwrap());
        let (index, ciphertext) = codec::confirmation_ciphertext(&frame).expect("a confirmation frame");
        assert_eq!(index, u64::MAX);
        assert_eq!(cipher.open_reply(index, ciphertext).unwrap(), vector_digest(&v));
    }
}
