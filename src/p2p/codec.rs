//! P2P v2 binary DataChannel framing (pure, no I/O).
//!
//! Wire format (big-endian), byte-compatible with the web `lib/p2p/codec.ts`:
//!   chunk : [0x01][u64 chunkIndex][ciphertext bytes]
//!   end   : [0x02][u64 totalChunks]
//! `metadata` is a separate JSON *string* frame handled by the adapter, not here.

use crate::crypto::{Ciphertext, Sealed};

pub const FRAME_CHUNK: u8 = 0x01;
pub const FRAME_END: u8 = 0x02;
/// The recipient's sealed refusal of a received name (task 160), recipient to
/// sender, once. Not a frame the receive engine ever decodes: it has its own
/// reader ([`refusal_ciphertext`]) and [`decode`] still calls it unknown.
pub const FRAME_REFUSAL: u8 = 0x03;
/// The recipient's sealed confirmation that it has the whole payload (task 166), recipient to
/// sender, once: a tag, a reply index and the 32-byte SHA-256 of the content, sealed. Like the
/// refusal it has its own reader ([`confirmation_ciphertext`]) and [`decode`] calls it unknown.
pub const FRAME_CONFIRMATION: u8 = 0x04;
/// Every confirmation frame is exactly this long: the header, the 32-byte digest and the
/// 16-byte GCM tag.
pub const CONFIRMATION_LEN: usize = CHUNK_HEADER_LEN + 32 + 16;

/// Chunk-frame header: `[0x01][u64 chunkIndex]`. Framing only — the payload
/// that follows is ciphertext (see [`seal_chunk`]).
pub const CHUNK_HEADER_LEN: usize = 9;

#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Chunk { index: u64, payload: &'a [u8] },
    End { total_chunks: u64 },
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Empty,
    Short,
    UnknownType(u8),
}

/// `[0x01][u64 index]` — the chunk frame's header, without the payload.
pub fn chunk_header(index: u64) -> [u8; CHUNK_HEADER_LEN] {
    let mut out = [0u8; CHUNK_HEADER_LEN];
    out[0] = FRAME_CHUNK;
    out[1..].copy_from_slice(&index.to_be_bytes());
    out
}

/// `[0x01][u64 index][ciphertext]` as a transport-ready [`Sealed`] message.
///
/// Takes a [`Ciphertext`] rather than `&[u8]`, so the frame cannot be built
/// from plaintext: the only source of a `Ciphertext` is
/// `StreamCipher::encrypt_chunk`.
pub fn seal_chunk(index: u64, ciphertext: Ciphertext) -> Sealed {
    ciphertext.into_sealed_frame(&chunk_header(index))
}

/// `[0x01][u64 index][payload]` — raw byte layout, for golden vectors and
/// decode round-trips. Not a transport API: only [`seal_chunk`] can produce the
/// [`Sealed`] value a transport will accept.
#[cfg(test)]
pub fn encode_chunk(index: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + payload.len());
    out.extend_from_slice(&chunk_header(index));
    out.extend_from_slice(payload);
    out
}

/// `[0x02][u64 totalChunks]` — the end-of-stream marker.
///
/// The one binary frame with no ciphertext in it: a tag and a count, built
/// through [`Sealed::protocol_control`], whose `(u8, u64)` signature makes it
/// incapable of carrying user data.
pub fn encode_end(total_chunks: u64) -> Sealed {
    Sealed::protocol_control(FRAME_END, total_chunks)
}

/// `[0x03][u64 index][ciphertext]` — the refusal, as a transport-ready [`Sealed`]
/// message. The header is a tag and the nonce index the reply was sealed at (the top
/// bit set, 63 random bits: [`crate::crypto::StreamCipher::seal_reply`]); the reason
/// is inside the ciphertext, sealed under the sender's stream key.
pub fn seal_refusal(index: u64, ciphertext: Ciphertext) -> Sealed {
    let mut header = [0u8; CHUNK_HEADER_LEN];
    header[0] = FRAME_REFUSAL;
    header[1..].copy_from_slice(&index.to_be_bytes());
    ciphertext.into_sealed_frame(&header)
}

/// The nonce index and ciphertext of a refusal frame, or `None` for any other frame (or a
/// refusal frame whose index has no top bit: a chunk's nonce is not a reply's).
pub fn refusal_ciphertext(frame: &[u8]) -> Option<(u64, &[u8])> {
    let (header, ciphertext) = frame.split_at_checked(CHUNK_HEADER_LEN)?;
    let index = u64::from_be_bytes(header[1..].try_into().expect("an 8-byte index"));
    (header[0] == FRAME_REFUSAL && index & crate::crypto::REPLY_FLAG != 0).then_some((index, ciphertext))
}

/// `[0x04][u64 index][ciphertext]` — the confirmation, as a transport-ready [`Sealed`]
/// message, built exactly like [`seal_refusal`] with the other tag. The ciphertext is the sealed
/// 32-byte digest of the content, so the frame is [`CONFIRMATION_LEN`] bytes, always.
pub fn seal_confirmation(index: u64, ciphertext: Ciphertext) -> Sealed {
    let mut header = [0u8; CHUNK_HEADER_LEN];
    header[0] = FRAME_CONFIRMATION;
    header[1..].copy_from_slice(&index.to_be_bytes());
    ciphertext.into_sealed_frame(&header)
}

/// The nonce index and ciphertext of a confirmation frame, or `None` for any other frame: one of
/// another tag, of another length (a refusal re-tagged is 281 bytes, not 57) or whose index has no
/// top bit (a chunk's nonce is not a reply's). The tag is not authenticated: the body size and
/// content are, by the opener.
pub fn confirmation_ciphertext(frame: &[u8]) -> Option<(u64, &[u8])> {
    if frame.len() != CONFIRMATION_LEN {
        return None;
    }
    let (header, ciphertext) = frame.split_at(CHUNK_HEADER_LEN);
    let index = u64::from_be_bytes(header[1..].try_into().expect("an 8-byte index"));
    (header[0] == FRAME_CONFIRMATION && index & crate::crypto::REPLY_FLAG != 0).then_some((index, ciphertext))
}

/// Decode one binary frame.
pub fn decode(frame: &[u8]) -> Result<Frame<'_>, DecodeError> {
    let &t = frame.first().ok_or(DecodeError::Empty)?;
    match t {
        FRAME_CHUNK => {
            if frame.len() < 9 {
                return Err(DecodeError::Short);
            }
            let index = u64::from_be_bytes(frame[1..9].try_into().unwrap());
            Ok(Frame::Chunk {
                index,
                payload: &frame[9..],
            })
        }
        FRAME_END => {
            if frame.len() < 9 {
                return Err(DecodeError::Short);
            }
            let total_chunks = u64::from_be_bytes(frame[1..9].try_into().unwrap());
            Ok(Frame::End { total_chunks })
        }
        other => Err(DecodeError::UnknownType(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // ── Golden vectors (MUST stay byte-identical to user/src/lib/p2p/codec.test.ts) ──
    #[test]
    fn encode_chunk_golden_vectors() {
        assert_eq!(hex(&encode_chunk(0, &[0xaa, 0xbb, 0xcc])), "010000000000000000aabbcc");
        assert_eq!(hex(&encode_chunk(1, &[0xde, 0xad])), "010000000000000001dead");
        assert_eq!(hex(&encode_chunk(258, &[0x01])), "01000000000000010201");
    }

    #[test]
    fn encode_end_golden_vectors() {
        assert_eq!(hex(encode_end(10).as_bytes()), "02000000000000000a");
        assert_eq!(hex(encode_end(70).as_bytes()), "020000000000000046");
    }

    /// The sealed chunk frame must be byte-identical to the raw layout the web
    /// codec produces — the `Sealed` newtype is a compile-time guard, not a
    /// wire-format change.
    #[test]
    fn seal_chunk_matches_the_raw_frame_layout() {
        let mut cipher = crate::crypto::StreamCipher::with_params(
            "codec-frame-pass",
            [7u8; 16],
            [3u8; 12],
            64,
        );
        let ct = cipher.encrypt_chunk(b"payload").unwrap();
        let raw = encode_chunk(258, ct.as_bytes());
        let sealed = seal_chunk(258, ct);
        assert_eq!(sealed.as_bytes(), &raw[..]);
        assert_eq!(hex(&sealed.as_bytes()[..9]), "010000000000000102");
    }

    #[test]
    fn encode_chunk_header_layout() {
        let f = encode_chunk(0x0102030405, &[0x99]);
        assert_eq!(f[0], FRAME_CHUNK);
        assert_eq!(hex(&f[1..9]), "0000000102030405");
        assert_eq!(f[9], 0x99);
    }

    #[test]
    fn round_trip_chunk() {
        let payload = [1u8, 2, 3, 4, 5];
        assert_eq!(
            decode(&encode_chunk(42, &payload)),
            Ok(Frame::Chunk { index: 42, payload: &payload })
        );
    }

    #[test]
    fn round_trip_end() {
        assert_eq!(decode(encode_end(6700).as_bytes()), Ok(Frame::End { total_chunks: 6700 }));
    }

    #[test]
    fn chunk_with_empty_payload() {
        assert_eq!(decode(&encode_chunk(7, &[])), Ok(Frame::Chunk { index: 7, payload: &[] }));
    }

    #[test]
    fn decode_rejects_bad_frames() {
        assert_eq!(decode(&[]), Err(DecodeError::Empty));
        assert_eq!(decode(&[FRAME_CHUNK, 0, 0]), Err(DecodeError::Short));
        assert_eq!(decode(&[FRAME_END, 0, 0]), Err(DecodeError::Short));
        assert_eq!(decode(&[0x09, 0, 0, 0, 0, 0, 0, 0, 0]), Err(DecodeError::UnknownType(0x09)));
    }

    // ── Task 140: refusals, boundaries and the exact header bytes ────────────

    #[test]
    fn chunk_header_is_the_tag_then_the_index_big_endian() {
        assert_eq!(hex(&chunk_header(0)), "010000000000000000");
        assert_eq!(hex(&chunk_header(0x0102030405060708)), "010102030405060708");
        assert_eq!(hex(&chunk_header(u64::MAX)), "01ffffffffffffffff");
        assert_eq!(CHUNK_HEADER_LEN, 9);
        assert_eq!(chunk_header(1).len(), CHUNK_HEADER_LEN);
        assert_eq!((FRAME_CHUNK, FRAME_END), (0x01, 0x02));
    }

    #[test]
    fn the_end_frame_is_the_tag_then_the_count_and_nothing_else() {
        assert_eq!(hex(encode_end(0).as_bytes()), "020000000000000000");
        assert_eq!(hex(encode_end(u64::MAX).as_bytes()), "02ffffffffffffffff");
        assert_eq!(encode_end(1).as_bytes().len(), 9);
    }

    #[test]
    fn the_sealed_chunk_frame_is_the_header_followed_by_exactly_the_ciphertext() {
        let sealed = seal_chunk(
            u64::MAX,
            crate::crypto::Ciphertext::test_only_from_bytes(vec![0xde, 0xad, 0xbe, 0xef]),
        );
        assert_eq!(hex(sealed.as_bytes()), "01ffffffffffffffffdeadbeef");
    }

    #[test]
    fn decode_reads_the_full_u64_range_of_indexes() {
        for index in [0u64, 1, 255, 256, u32::MAX as u64, u32::MAX as u64 + 1, (1u64 << 53) - 1, 1 << 53, 1 << 63, u64::MAX] {
            assert_eq!(
                decode(&encode_chunk(index, &[0x7f])),
                Ok(Frame::Chunk { index, payload: &[0x7f] }),
                "{index}"
            );
            assert_eq!(decode(encode_end(index).as_bytes()), Ok(Frame::End { total_chunks: index }), "{index}");
        }
    }

    #[test]
    fn a_header_with_one_byte_missing_is_short_for_both_frame_types() {
        assert_eq!(decode(&chunk_header(5)[..8]), Err(DecodeError::Short));
        assert_eq!(decode(&[FRAME_CHUNK]), Err(DecodeError::Short));
        assert_eq!(decode(&encode_end(5).as_bytes()[..8]), Err(DecodeError::Short));
        assert_eq!(decode(&[FRAME_END]), Err(DecodeError::Short));
        // Exactly nine bytes is the shortest legal frame of either type.
        assert_eq!(decode(&chunk_header(5)), Ok(Frame::Chunk { index: 5, payload: &[] }));
    }

    #[test]
    fn every_other_first_byte_is_an_unknown_type_even_when_the_rest_is_a_valid_header() {
        for tag in [0x00u8, 0x03, 0x7b, 0x80, 0xff] {
            let mut frame = chunk_header(1);
            frame[0] = tag;
            assert_eq!(decode(&frame), Err(DecodeError::UnknownType(tag)), "{tag:#x}");
            assert_eq!(decode(&[tag]), Err(DecodeError::UnknownType(tag)), "{tag:#x}");
        }
    }

    #[test]
    fn an_end_frame_ignores_bytes_after_its_count() {
        let mut frame = encode_end(9).as_bytes().to_vec();
        frame.extend_from_slice(b"trailing");
        assert_eq!(decode(&frame), Ok(Frame::End { total_chunks: 9 }));
    }

    #[test]
    fn a_refusal_frame_is_a_tag_its_own_index_and_the_ciphertext_and_nothing_else_is_one() {
        let mut cipher = crate::crypto::StreamCipher::with_params("codec-frame-pass", [1; 16], [2; 12], 0);
        let (index, ciphertext) = cipher.seal_reply(b"reason").unwrap();
        let sealed = seal_refusal(index, ciphertext);
        let bytes = sealed.as_bytes();
        assert_eq!(bytes[0], FRAME_REFUSAL);
        assert_eq!(&bytes[1..9], &index.to_be_bytes());
        assert_eq!(index >> 63, 1, "the top bit marks a reply");
        assert_eq!(refusal_ciphertext(bytes), Some((index, &bytes[9..])));
        assert_eq!(bytes.len(), 9 + 6 + 16);
        assert_eq!(decode(bytes), Err(DecodeError::UnknownType(FRAME_REFUSAL)), "the receive engine never reads it");
        // Anything else is not a refusal: another tag, an index without the top bit (a chunk's
        // nonce), a short frame, an empty one.
        let mut other_tag = bytes.to_vec();
        other_tag[0] = FRAME_CHUNK;
        let mut chunk_index = bytes.to_vec();
        chunk_index[1] = 0;
        for not in [other_tag, chunk_index, bytes[..8].to_vec(), vec![]] {
            assert_eq!(refusal_ciphertext(&not), None);
        }
    }
    #[test]
    fn a_confirmation_frame_is_a_tag_its_own_index_and_a_sealed_digest_and_nothing_else_is_one() {
        let mut cipher = crate::crypto::StreamCipher::with_params("codec-frame-pass", [1; 16], [2; 12], 0);
        let (index, ciphertext) = cipher.seal_reply(&[7u8; 32]).unwrap();
        let sealed = seal_confirmation(index, ciphertext);
        let bytes = sealed.as_bytes();
        assert_eq!(bytes.len(), CONFIRMATION_LEN);
        assert_eq!(CONFIRMATION_LEN, 57, "57 bytes in all, always");
        assert_eq!(bytes[0], FRAME_CONFIRMATION);
        assert_eq!(FRAME_CONFIRMATION, 0x04);
        assert_eq!(&bytes[1..9], &index.to_be_bytes());
        assert_eq!(index >> 63, 1, "the top bit marks a reply");
        assert_eq!(confirmation_ciphertext(bytes), Some((index, &bytes[9..])));
        assert_eq!(decode(bytes), Err(DecodeError::UnknownType(FRAME_CONFIRMATION)), "the receive engine never reads it");
        assert_eq!(refusal_ciphertext(bytes), None, "a confirmation is not a refusal by its tag");
        // Anything else is not a confirmation: another tag, an index without the top bit (a chunk's
        // nonce), another length (the refusal's frame re-tagged is 281 bytes), an empty frame.
        let mut other_tag = bytes.to_vec();
        other_tag[0] = FRAME_REFUSAL;
        let mut chunk_index = bytes.to_vec();
        chunk_index[1] = 0;
        let mut one_short = bytes.to_vec();
        one_short.pop();
        let mut one_long = bytes.to_vec();
        one_long.push(0);
        let mut refusal_sized = vec![FRAME_CONFIRMATION; 9 + 256 + 16];
        refusal_sized[1] = 0x80;
        for not in [other_tag, chunk_index, one_short, one_long, refusal_sized, vec![]] {
            assert_eq!(confirmation_ciphertext(&not), None);
        }
    }
}
