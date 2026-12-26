//! The sealed body of an `html` share, the container `NSC1` (contract section 3):
//!
//! ```text
//! "NSC1" | F (4) | N (2) | size[0..N] (4 each) | fragment (F bytes of UTF-8) | images (N parts)
//! ```
//!
//! All numbers are unsigned and big-endian. Every refusal happens here, before anything parses the
//! fragment, and is the refusal of a damaged share.

use super::list::{FORMATTING_TAG, LIST};
use super::shown;
use crate::envelope::EnvelopeError;

const MAGIC: &[u8; 4] = b"NSC1";

/// The fragment and the images of one container, borrowed from it.
pub struct Clip<'a> {
    pub fragment: &'a str,
    pub images: Vec<&'a [u8]>,
}

/// Read a container, or refuse it as damaged.
pub fn read(body: &[u8]) -> Result<Clip<'_>, EnvelopeError> {
    let limit = LIST.limits.image_bytes_shown;
    parts(body)
        .filter(|clip| bounded(clip.fragment) && shown::within(clip.fragment, &clip.images, limit))
        .ok_or(EnvelopeError::Damaged)
}

/// The layout: every length is checked before its bytes are taken, and the lengths add up to the
/// body exactly.
fn parts(body: &[u8]) -> Option<Clip<'_>> {
    let limits = &LIST.limits;
    let rest = body.strip_prefix(MAGIC)?;
    let (fragment_len, rest) = rest.split_first_chunk::<4>()?;
    let (count, mut rest) = rest.split_first_chunk::<2>()?;
    let fragment_len = u32::from_be_bytes(*fragment_len) as usize;
    let count = usize::from(u16::from_be_bytes(*count));
    if fragment_len == 0 || fragment_len > limits.fragment_bytes || count > limits.images {
        return None;
    }
    let mut sizes = Vec::with_capacity(count);
    for _ in 0..count {
        let (size, after) = rest.split_first_chunk::<4>()?;
        let size = u32::from_be_bytes(*size) as usize;
        if size == 0 {
            return None;
        }
        sizes.push(size);
        rest = after;
    }
    let (fragment, mut rest) = rest.split_at_checked(fragment_len)?;
    let mut images = Vec::with_capacity(count);
    for size in sizes {
        let (image, after) = rest.split_at_checked(size)?;
        images.push(image);
        rest = after;
    }
    if !rest.is_empty() {
        return None;
    }
    let fragment = std::str::from_utf8(fragment)
        .ok()
        .filter(|f| !f.starts_with('\u{feff}'))?;
    Some(Clip { fragment, images })
}

/// The two limits that bound a parser's work, counted on the raw text: `<` characters, and start tags
/// of a formatting element that carry an attribute (a parser opens each unclosed one again in every
/// following paragraph).
fn bounded(fragment: &str) -> bool {
    let limits = &LIST.limits;
    let over = limits.less_than_signs + 1;
    fragment.bytes().filter(|&b| b == b'<').take(over).count() < over
        && FORMATTING_TAG
            .find_iter(fragment)
            .take(limits.formatting_tags_with_attributes + 1)
            .count()
            <= limits.formatting_tags_with_attributes
}

/// The image type of these bytes by their first bytes alone, `None` for anything else.
pub fn image_type(bytes: &[u8]) -> Option<&'static str> {
    LIST.image_types
        .iter()
        .find(|kind| {
            kind.any_of.iter().any(|runs| {
                runs.iter().all(|run| {
                    bytes.get(run.offset..run.offset + run.bytes.len())
                        == Some(run.bytes.as_slice())
                })
            })
        })
        .map(|kind| kind.r#type.as_str())
}
