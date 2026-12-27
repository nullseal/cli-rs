//! The sealed body of an `html` share, the container `NSC1` (contract section 3):
//!
//! ```text
//! "NSC1" | F (4) | N (2) | size[0..N] (4 each) | fragment (F bytes of UTF-8) | images (N parts)
//! ```
//!
//! All numbers are unsigned and big-endian. Every refusal happens here, before anything parses the
//! fragment, and is the refusal of a damaged share.

use super::form;
use super::list::{FORMATTING_TAG, LIST};
use crate::envelope::EnvelopeError;

const MAGIC: &[u8; 4] = b"NSC1";

/// The fragment and the images of one container, borrowed from it.
pub struct Clip<'a> {
    pub fragment: &'a str,
    pub images: Vec<&'a [u8]>,
}

/// Why a container is refused, one name per check of contract section 3, as its vectors give them.
/// The CLI says the same for each: the share is damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Truncated,
    Magic,
    FragmentLength,
    ImageCount,
    ImageSize,
    Total,
    ByteOrderMark,
    Utf8,
    LessThanCount,
    FormattingTags,
    FragmentForm,
    ImageBytesShown,
}

#[cfg(test)]
impl Refusal {
    /// The name the vectors have for it.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Truncated => "truncated",
            Refusal::Magic => "magic",
            Refusal::FragmentLength => "fragment_length",
            Refusal::ImageCount => "image_count",
            Refusal::ImageSize => "image_size",
            Refusal::Total => "total",
            Refusal::ByteOrderMark => "byte_order_mark",
            Refusal::Utf8 => "utf8",
            Refusal::LessThanCount => "less_than_count",
            Refusal::FormattingTags => "formatting_tags",
            Refusal::FragmentForm => "fragment_form",
            Refusal::ImageBytesShown => "image_bytes_shown",
        }
    }
}

/// Read a container, or refuse it as damaged.
pub fn read(body: &[u8]) -> Result<Clip<'_>, EnvelopeError> {
    judge(body).map_err(|_| EnvelopeError::Damaged)
}

/// Read a container, or say which check refused it: the layout, the two counts, the form of the
/// fragment and the images it shows, in this order, all of them before any parser sees the fragment.
pub fn judge(body: &[u8]) -> Result<Clip<'_>, Refusal> {
    let clip = parts(body)?;
    counted(clip.fragment)?;
    form::judge(clip.fragment, &clip.images)?;
    Ok(clip)
}

/// The layout: every length is checked before its bytes are taken, and the lengths add up to the
/// body exactly.
fn parts(body: &[u8]) -> Result<Clip<'_>, Refusal> {
    let limits = &LIST.limits;
    let Some((magic, rest)) = body.split_first_chunk::<4>() else {
        return Err(Refusal::Truncated);
    };
    if magic != MAGIC {
        return Err(Refusal::Magic);
    }
    let (fragment_len, rest) = rest.split_first_chunk::<4>().ok_or(Refusal::Truncated)?;
    let (count, mut rest) = rest.split_first_chunk::<2>().ok_or(Refusal::Truncated)?;
    let fragment_len = u32::from_be_bytes(*fragment_len) as usize;
    let count = usize::from(u16::from_be_bytes(*count));
    if fragment_len == 0 || fragment_len > limits.fragment_bytes {
        return Err(Refusal::FragmentLength);
    }
    if count > limits.images {
        return Err(Refusal::ImageCount);
    }
    let mut sizes = Vec::with_capacity(count);
    for _ in 0..count {
        let (size, after) = rest.split_first_chunk::<4>().ok_or(Refusal::Truncated)?;
        sizes.push(u32::from_be_bytes(*size) as usize);
        rest = after;
    }
    if sizes.contains(&0) {
        return Err(Refusal::ImageSize);
    }
    // In 64 bits: 200 sizes below 2^32 and a fragment cannot pass it.
    let total: u64 = sizes.iter().map(|&s| s as u64).sum::<u64>() + fragment_len as u64;
    if total != rest.len() as u64 {
        return Err(Refusal::Total);
    }
    // The sum is that of the bytes left, so every part is there.
    let (fragment, mut rest) = rest.split_at_checked(fragment_len).ok_or(Refusal::Total)?;
    let mut images = Vec::with_capacity(count);
    for size in sizes {
        let (image, after) = rest.split_at_checked(size).ok_or(Refusal::Total)?;
        images.push(image);
        rest = after;
    }
    if fragment.starts_with("\u{feff}".as_bytes()) {
        return Err(Refusal::ByteOrderMark);
    }
    let fragment = std::str::from_utf8(fragment).map_err(|_| Refusal::Utf8)?;
    Ok(Clip { fragment, images })
}

/// The two limits counted on the raw text: `<` characters, and start tags of a formatting element
/// that carry an attribute (a parser opens each unclosed one again in every following paragraph).
fn counted(fragment: &str) -> Result<(), Refusal> {
    let limits = &LIST.limits;
    let over = limits.less_than_signs + 1;
    if fragment.bytes().filter(|&b| b == b'<').take(over).count() == over {
        return Err(Refusal::LessThanCount);
    }
    let tags = limits.formatting_tags_with_attributes;
    if FORMATTING_TAG.find_iter(fragment).take(tags + 1).count() > tags {
        return Err(Refusal::FormattingTags);
    }
    Ok(())
}

/// For each image the type a reader gives it.
pub fn shown_types(images: &[&[u8]]) -> Vec<Option<&'static str>> {
    images.iter().map(|image| image_type(image)).collect()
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
