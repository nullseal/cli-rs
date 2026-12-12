//! The recipient's refusal of a received name, sealed (task 160).
//!
//! A CLI recipient that will not accept the name of what it is sent (the rule:
//! `transfer::engine::received_file_path` and `received_folder_root`) tells the
//! sender, so the sender does not end with "Transfer complete". The message is one
//! binary DataChannel frame, `[0x03][u64 index][ciphertext]`
//! ([`super::codec::seal_refusal`]), whose plaintext is the reason class of the rule
//! (a fixed string, never a path of the recipient's machine) padded to a fixed
//! [`crate::transfer::engine::REASON_PAD_BYTES`] bytes, so the sealed length says
//! nothing. It is sealed under the key the sender announced for the stream, at a nonce
//! index of its own: the top bit set and 63 random bits, so no two refusals share a nonce
//! and none is a chunk's ([`crate::crypto::StreamCipher::seal_reply`]); nothing about it
//! is in the clear but the tag and that index, and the recipient adds no key-agreement
//! frame of its own. Both senders read it: the CLI's with [`super::reply::ReplyOpener`] (which also
//! reads the recipient's confirmation, task 166, and opens under the key of any round of the
//! share), the web's with its own reader (task 167).

use crate::crypto::{ReplySealer, Sealed};
#[cfg(test)]
use crate::crypto::{StreamDecryptor, StreamEncryptionMetadata};
#[cfg(test)]
use crate::crypto::StreamCipher;
use crate::transfer::engine::pad_reason;
#[cfg(test)]
use super::reply::{Reply, ReplyOpener};

use super::codec;

/// The refusal frame for `reason`, sealed with the recipient's side of the sender's key
/// (`StreamDecryptor::reply_cipher`: derived once, with the announced iteration count).
pub fn seal_for_sender(cipher: &mut ReplySealer, reason: &str) -> Sealed {
    // The body is a fixed 256 bytes: AES-GCM cannot refuse to seal it.
    let (index, ciphertext) = cipher.seal_reply(&pad_reason(reason)).expect("a fixed-size reason always seals");
    codec::seal_refusal(index, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "refusal-module-pass";

    /// The sender's reader, as these tests use it: one stream, a refusal's reason or nothing.
    struct RefusalOpener(ReplyOpener);

    impl RefusalOpener {
        fn new(meta: StreamEncryptionMetadata, password: &str) -> RefusalOpener {
            let mut opener = ReplyOpener::new(password, [0; 32]);
            opener.add_round(meta);
            RefusalOpener(opener)
        }

        fn reason_in(&mut self, frame: &[u8]) -> Option<String> {
            match self.0.read(frame) {
                Some(Reply::Refused(reason)) => Some(reason),
                _ => None,
            }
        }
    }

    fn announced() -> StreamEncryptionMetadata {
        StreamCipher::new(PASSWORD, 10).metadata()
    }

    fn reply_cipher(meta: &StreamEncryptionMetadata, password: &str) -> ReplySealer {
        StreamDecryptor::from_metadata(meta, password).unwrap().reply_cipher()
    }

    #[test]
    fn the_reason_goes_in_sealed_at_a_fixed_size_and_comes_out_for_the_sender_that_announced_the_stream() {
        let meta = announced();
        let mut cipher = reply_cipher(&meta, PASSWORD);
        let frame = seal_for_sender(&mut cipher, "windows drive prefix");
        let bytes = frame.as_bytes();
        assert_eq!(bytes.len(), 9 + crate::transfer::engine::REASON_PAD_BYTES + 16, "the size does not depend on the reason");
        assert!(!crate::crypto::contains_bytes(bytes, b"windows"), "nothing readable");
        let mut opener = RefusalOpener::new(meta, PASSWORD);
        assert_eq!(opener.reason_in(bytes).as_deref(), Some("windows drive prefix"));
        assert_eq!(opener.reason_in(bytes).as_deref(), Some("windows drive prefix"), "again, with the key already derived");
        // A short reason and a long one seal to the same length.
        let long = seal_for_sender(&mut cipher, "a folder whose name starts with a dot is refused");
        let short = seal_for_sender(&mut cipher, "x");
        assert_eq!(long.as_bytes().len(), short.as_bytes().len());
    }

    /// Review MAJOR-1: two refusals under one announced metadata, whether the reasons are the
    /// same or differ, are sealed at different nonce indexes, none of them a chunk's, and the
    /// opener opens each at its own.
    #[test]
    fn two_refusals_under_one_metadata_never_share_a_nonce() {
        let meta = announced();
        let mut cipher = reply_cipher(&meta, PASSWORD);
        let mut opener = RefusalOpener::new(meta, PASSWORD);
        let mut seen = std::collections::BTreeSet::new();
        for reason in ["reserved Windows device name", "reserved Windows device name", "windows drive prefix", "windows drive prefix"] {
            let frame = seal_for_sender(&mut cipher, reason).into_bytes();
            let (index, _) = codec::refusal_ciphertext(&frame).expect("a refusal frame");
            assert_eq!(index >> 63, 1, "a reply index, never a chunk's");
            assert!(seen.insert(index), "a nonce index was used twice");
            assert_eq!(opener.reason_in(&frame).as_deref(), Some(reason));
        }
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn only_a_frame_that_opens_under_the_streams_key_at_the_fixed_size_and_is_text_is_a_refusal() {
        let meta = announced();
        let frame = seal_for_sender(&mut reply_cipher(&meta, PASSWORD), "r").into_bytes();
        // Another password, a frame of another kind, a garbled one, an index moved to a chunk's.
        assert_eq!(RefusalOpener::new(meta.clone(), "another-password").reason_in(&frame), None);
        assert_eq!(RefusalOpener::new(meta.clone(), PASSWORD).reason_in(&codec::encode_end(3).into_bytes()), None);
        let mut garbled = frame.clone();
        *garbled.last_mut().unwrap() ^= 1;
        assert_eq!(RefusalOpener::new(meta.clone(), PASSWORD).reason_in(&garbled), None);
        let mut as_chunk = frame.clone();
        as_chunk[1] = 0;
        assert_eq!(RefusalOpener::new(meta.clone(), PASSWORD).reason_in(&as_chunk), None);
        // Text only, at exactly the padded size: a body that is not UTF-8, one too short and one too long say nothing.
        let mut cipher = reply_cipher(&meta, PASSWORD);
        for body in [vec![0xffu8; crate::transfer::engine::REASON_PAD_BYTES], b"short".to_vec(), vec![b'a'; crate::transfer::engine::REASON_PAD_BYTES + 1]] {
            let (index, ciphertext) = cipher.seal_reply(&body).unwrap();
            let frame = codec::seal_refusal(index, ciphertext).into_bytes();
            assert_eq!(RefusalOpener::new(meta.clone(), PASSWORD).reason_in(&frame), None);
        }
    }

    /// Review MAJOR-2: a sender that announced an iteration count above the floor gets a
    /// refusal it can open (the reply key is derived with the announced count).
    #[test]
    fn a_sender_that_announced_300000_iterations_can_open_the_refusal() {
        let meta = StreamCipher::with_iterations_for_test(PASSWORD, 300_000).metadata();
        assert_eq!(meta.iterations, 300_000);
        let frame = seal_for_sender(&mut reply_cipher(&meta, PASSWORD), "windows drive prefix").into_bytes();
        assert_eq!(RefusalOpener::new(meta, PASSWORD).reason_in(&frame).as_deref(), Some("windows drive prefix"));
    }

    #[test]
    fn metadata_that_cannot_make_a_key_makes_no_refusal() {
        let mut bad = announced();
        bad.salt = "!!".into();
        // The sender's own opener with such metadata: no key, so no refusal (and the key is not retried).
        let good = seal_for_sender(&mut reply_cipher(&announced(), PASSWORD), "r").into_bytes();
        let mut opener = RefusalOpener::new(bad, PASSWORD);
        assert_eq!(opener.reason_in(&good), None);
        assert_eq!(opener.reason_in(&good), None);
    }
}
