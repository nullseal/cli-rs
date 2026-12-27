//! What a browser takes to draw an image of a clip (contract section 5): its width, height and number
//! of frames, and a JPEG's scans, components and kind, from the image's own headers. A signature says
//! nothing of the size, and a picture of 40 bytes can take gigabytes.
//!
//! One walk over an image's chunks, segments or blocks: nothing is decoded, nothing of the image's size
//! is allocated, and every read is checked, so a length the file claims is never trusted beyond its
//! bytes. An image whose size cannot be read, or over a limit, is of an unknown type: it is not shown,
//! and the clip is taken all the same.

use super::container::image_type;
use super::list::LIST;

/// A JPEG that a browser holds whole while it decodes it may have no more components than this: the
/// contract refuses four or more.
const MOST_COMPONENTS_HELD_WHOLE: u8 = 3;

/// The size of an image as its own header gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Size {
    pub width: u32,
    pub height: u32,
    pub frames: u64,
    /// A JPEG's scans, each of which is work over all its pixels; 0 for every other type.
    pub scans: u32,
    /// A JPEG's components; 0 for every other type.
    pub components: u8,
    /// Whether a JPEG's frame header is any but `SOF0` and `SOF1`.
    pub progressive: bool,
}

/// A still picture of no scans: what the header of every type but JPEG says first.
fn size(width: u32, height: u32) -> Size {
    Size {
        width,
        height,
        frames: 1,
        scans: 0,
        components: 0,
        progressive: false,
    }
}

/// The size of an image whose first bytes are those of `kind`: a width and a height above 0 and at
/// least one frame, else `None`.
pub(super) fn image_size(kind: &str, bytes: &[u8]) -> Option<Size> {
    let size = match kind {
        "png" => png(bytes),
        "jpeg" => jpeg(bytes),
        "gif" => gif(bytes),
        "webp" => webp(bytes),
        _ => None,
    }?;
    (size.width > 0 && size.height > 0).then(|| Size {
        frames: size.frames.max(1),
        ..size
    })
}

/// For each image the type a client may show it as, `None` for an unknown one: by its first bytes, by
/// what its header says, and by two sums over the clip, taken in the container's order.
pub fn shown_types(images: &[&[u8]]) -> Vec<Option<&'static str>> {
    let limits = &LIST.limits;
    // Pixels times frames of the images shown, and pixels times scans of the JPEGs.
    let (mut drawn, mut scanned_in_all) = (0u64, 0u64);
    images
        .iter()
        .map(|image| {
            let kind = image_type(image)?;
            // A sum once passed stays passed: every image after it is of no type.
            if drawn > limits.clip_pixel_frames {
                return None;
            }
            let size = image_size(kind, image)?;
            let pixels = u64::from(size.width) * u64::from(size.height);
            let framed = pixels.saturating_mul(size.frames);
            let scanned = pixels.saturating_mul(u64::from(size.scans));
            let held_whole = size.progressive || size.scans > 1;
            let too_large = pixels > limits.image_pixels
                || framed > limits.image_pixel_frames
                || scanned > limits.jpeg_pixel_scans
                || held_whole
                    && (size.components > MOST_COMPONENTS_HELD_WHOLE
                        || pixels > limits.jpeg_progressive_pixels);
            if too_large {
                return None;
            }
            // Only a JPEG has scans. The one that passes this sum, and every JPEG after it, adds
            // nothing to the other.
            scanned_in_all = scanned_in_all.saturating_add(scanned);
            if scanned > 0 && scanned_in_all > limits.clip_jpeg_pixel_scans {
                return None;
            }
            drawn = drawn.saturating_add(framed);
            (drawn <= limits.clip_pixel_frames).then_some(kind)
        })
        .collect()
}

/// A number of up to four bytes, the lowest first.
fn le(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .rev()
        .fold(0, |number, &byte| number << 8 | u32::from(byte))
}

/// A number of up to four bytes, the highest first.
fn be(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0, |number, &byte| number << 8 | u32::from(byte))
}

/// `bytes` after `n` of them; nothing when there are not so many.
fn after(bytes: &[u8], n: usize) -> &[u8] {
    bytes.get(n..).unwrap_or_default()
}

/// `IHDR` stands first and whole; the frames are the `fcTL` chunks.
fn png(bytes: &[u8]) -> Option<Size> {
    // The signature, then 13 bytes of data between a length and a name before them and a check after.
    let header = bytes.first_chunk::<33>()?;
    if header[8..16] != *b"\0\0\0\x0dIHDR" {
        return None;
    }
    let mut frames = 0;
    let mut rest = after(bytes, 8);
    // A chunk: its length, its name, so many bytes and a check of 4.
    while let Some(chunk) = rest.first_chunk::<8>() {
        frames += u64::from(chunk[4..] == *b"fcTL");
        rest = after(rest, (be(&chunk[..4]) as usize).saturating_add(12));
    }
    Some(Size {
        frames,
        ..size(be(&header[16..20]), be(&header[20..24]))
    })
}

/// The frame header (`SOF`), segment by segment to the image's end, as a decoder finds its markers:
/// what stands before an FF, the data of a scan included, is passed over, and FF 00 is no marker. Two
/// frame headers are none, and more scans than the limit make an image of no size. What follows the
/// end (`EOI`) is another image.
fn jpeg(bytes: &[u8]) -> Option<Size> {
    let mut rest = after(bytes, 2);
    let mut header = None;
    let mut scans = 0;
    while let Some(at) = rest.iter().position(|&b| b == 0xff) {
        rest = &rest[at..];
        // Any number of FF may stand before a marker.
        let Some(fill) = rest.iter().position(|&b| b != 0xff) else {
            break;
        };
        let marker = rest[fill];
        rest = &rest[fill + 1..];
        match marker {
            0xd9 => break,
            // No length follows these.
            0x00 | 0x01 | 0xd0..=0xd8 => continue,
            _ => {}
        }
        let Some(length) = rest.first_chunk::<2>() else {
            break;
        };
        match marker {
            // Huffman tables, a reserved marker and arithmetic conditioning stand in the range and
            // are no frame headers.
            0xc4 | 0xc8 | 0xcc => {}
            0xc0..=0xcf => {
                // The length, the precision, the height, the width, the number of components.
                let frame = rest.first_chunk::<8>()?;
                let found = Size {
                    components: frame[7],
                    progressive: !matches!(marker, 0xc0 | 0xc1),
                    ..size(be(&frame[5..7]), be(&frame[3..5]))
                };
                if header.replace(found).is_some() {
                    return None;
                }
            }
            0xda => {
                scans += 1;
                if scans > LIST.limits.jpeg_scans {
                    return None;
                }
            }
            _ => {}
        }
        // A length counts its own two bytes.
        rest = after(rest, (be(length) as usize).max(2));
    }
    header.map(|size| Size { scans, ..size })
}

/// The screen, grown to the first frame's right and bottom edge as a browser does; the frames are the
/// image blocks.
fn gif(bytes: &[u8]) -> Option<Size> {
    let screen = bytes.first_chunk::<13>()?;
    let (mut width, mut height) = (le(&screen[6..8]), le(&screen[8..10]));
    // The bytes of the colour table that these flags announce.
    let table = |flags: u8| match flags & 0x80 {
        0 => 0,
        _ => 3usize << ((flags & 7) + 1),
    };
    let mut frames = 0;
    let mut rest = after(bytes, 13 + table(screen[10]));
    loop {
        match rest {
            // An extension: its label, then its sub-blocks.
            [0x21, ..] => rest = past_blocks(after(rest, 2)),
            [0x2c, ..] => {
                // The separator, left, top, width, height; then the flags.
                let Some(block) = rest.first_chunk::<9>() else {
                    break;
                };
                if frames == 0 {
                    width = width.max(le(&block[1..3]) + le(&block[5..7]));
                    height = height.max(le(&block[3..5]) + le(&block[7..9]));
                }
                frames += 1;
                let flags = rest.get(9).copied().unwrap_or(0);
                // Past the descriptor, its colour table and the smallest code size, then the data.
                rest = past_blocks(after(rest, 11 + table(flags)));
            }
            // The trailer, the end, or a block no decoder knows.
            _ => break,
        }
    }
    Some(Size {
        frames,
        ..size(width, height)
    })
}

/// What follows the sub-blocks at the start of `rest`, each with its length, to the one of length 0.
fn past_blocks(mut rest: &[u8]) -> &[u8] {
    while let Some((&length, data)) = rest.split_first() {
        if length == 0 {
            return data;
        }
        rest = after(data, usize::from(length));
    }
    rest
}

/// The first chunk says the size: a lossy or a lossless bitstream, or the canvas of the extended
/// layout. The frames are the `ANMF` chunks, also one that stands inside the length another claims: a
/// browser reads on where a frame's last chunk ends, so the walk steps into a frame, past its own 16
/// bytes, and not over it.
fn webp(bytes: &[u8]) -> Option<Size> {
    let header = bytes.first_chunk::<20>()?;
    // A file that says it is longer than it is, a browser does not show.
    if u64::from(le(&header[4..8])) + 8 > bytes.len() as u64 {
        return None;
    }
    let data = after(bytes, 20);
    let (width, height) = match &header[12..16] {
        // A key frame, its start code, then two sides of 14 bits each with 2 bits of scale.
        b"VP8 " => {
            let picture = data.first_chunk::<10>()?;
            if picture[0] & 1 != 0 || picture[3..6] != [0x9d, 0x01, 0x2a] {
                return None;
            }
            (le(&picture[6..8]) & 0x3fff, le(&picture[8..10]) & 0x3fff)
        }
        b"VP8L" => {
            let picture = data.first_chunk::<5>()?;
            if picture[0] != 0x2f {
                return None;
            }
            let bits = le(&picture[1..5]);
            ((bits & 0x3fff) + 1, (bits >> 14 & 0x3fff) + 1)
        }
        b"VP8X" => {
            let canvas = data.first_chunk::<10>()?;
            (le(&canvas[4..7]) + 1, le(&canvas[7..10]) + 1)
        }
        _ => return None,
    };
    let mut frames = 0;
    let mut rest = after(bytes, 12);
    // A chunk: its name, its length, so many bytes, and one more when that is odd.
    while let Some(chunk) = rest.first_chunk::<8>() {
        let frame = chunk[..4] == *b"ANMF";
        frames += u64::from(frame);
        let length = if frame { 16 } else { le(&chunk[4..]) as usize };
        rest = after(rest, length.saturating_add(8 + length % 2));
    }
    Some(Size {
        frames,
        ..size(width, height)
    })
}
