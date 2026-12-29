//! Pixels, frames and scans (contract section 5): each number at its limit and one past it, read
//! from the leader's `allow-list.json`, and the headers of the four formats written here by hand.

use super::pixels::{image_size, Size};
use super::tests::ALLOW_LIST_JSON;
use super::{document, shown_types, Clip};
use serde_json::Value;
use std::time::{Duration, Instant};

fn limit(name: &str) -> u64 {
    serde_json::from_str::<Value>(ALLOW_LIST_JSON).unwrap()["limits"][name]
        .as_u64()
        .unwrap()
}

// ── Images, their headers whole and no more ──────────────────────────────────

pub(super) fn png_chunk(name: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(name);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0; 4]);
    out
}

/// A PNG of this size with `controls` frame controls, `fcTL`.
pub(super) fn png(width: u32, height: u32, controls: usize) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let header = [width.to_be_bytes(), height.to_be_bytes()].concat();
    out.extend(png_chunk(b"IHDR", &[header, vec![8, 0, 0, 0, 0]].concat()));
    for _ in 0..controls {
        out.extend(png_chunk(b"fcTL", &[0; 26]));
    }
    out.extend(png_chunk(b"IEND", b""));
    out
}

pub(super) fn segment(marker: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xff, marker];
    out.extend_from_slice(&(data.len() as u16 + 2).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub(super) fn frame_header(marker: u8, width: u16, height: u16, components: u8) -> Vec<u8> {
    let mut data = vec![8];
    data.extend_from_slice(&height.to_be_bytes());
    data.extend_from_slice(&width.to_be_bytes());
    data.push(components);
    for id in 0..components {
        data.extend_from_slice(&[id, 0x11, 0]);
    }
    segment(marker, &data)
}

/// A JPEG with the frame header `marker` and `scans` scans.
pub(super) fn jpeg(marker: u8, width: u16, height: u16, components: u8, scans: usize) -> Vec<u8> {
    let mut out = vec![0xff, 0xd8];
    out.extend(frame_header(marker, width, height, components));
    for _ in 0..scans {
        out.extend(segment(0xda, &[1, 1, 0, 0, 0x3f, 0]));
        // The scan's data, a stuffed FF and a restart marker among it.
        out.extend_from_slice(&[0x12, 0xff, 0x00, 0x34, 0xff, 0xd0, 0x56]);
    }
    out.extend_from_slice(&[0xff, 0xd9]);
    out
}

const BASELINE: u8 = 0xc0;
const EXTENDED: u8 = 0xc1;
const PROGRESSIVE: u8 = 0xc2;

/// A GIF of this screen with an image block for each rectangle (left, top, width, height), each after
/// an extension, the screen with a table of `colours` entries (0: none).
pub(super) fn gif(width: u16, height: u16, frames: &[[u16; 4]], colours: u16) -> Vec<u8> {
    let mut out = b"GIF89a".to_vec();
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    let flags = match colours {
        0 => 0,
        n => 0x80 | (n.ilog2() as u8 - 1),
    };
    out.extend_from_slice(&[flags, 0, 0]);
    out.resize(out.len() + 3 * usize::from(colours), 0x2c);
    for frame in frames {
        // A graphic control extension, whose data holds the image separator.
        out.extend_from_slice(&[0x21, 0xf9, 4, 0x2c, 0x2c, 0x2c, 0x2c, 0]);
        out.push(0x2c);
        for side in frame {
            out.extend_from_slice(&side.to_le_bytes());
        }
        // No local table; the smallest code size; one sub-block.
        out.extend_from_slice(&[0, 2, 2, 0x44, 0x2c, 0]);
    }
    out.push(0x3b);
    out
}

pub(super) fn riff_chunk(name: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = name.to_vec();
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len() + data.len() % 2, 0);
    out
}

pub(super) fn webp(chunks: &[Vec<u8>]) -> Vec<u8> {
    let body = [b"WEBP".to_vec(), chunks.concat()].concat();
    [
        b"RIFF".to_vec(),
        (body.len() as u32).to_le_bytes().to_vec(),
        body,
    ]
    .concat()
}

pub(super) fn vp8(width: u16, height: u16) -> Vec<u8> {
    let mut data = vec![0, 0, 0, 0x9d, 0x01, 0x2a];
    // The two high bits are a scale, no part of the size.
    data.extend_from_slice(&(width | 0x4000).to_le_bytes());
    data.extend_from_slice(&(height | 0x8000).to_le_bytes());
    riff_chunk(b"VP8 ", &data)
}

pub(super) fn vp8l(width: u32, height: u32) -> Vec<u8> {
    let bits = (width - 1) | ((height - 1) << 14) | 1 << 28;
    riff_chunk(b"VP8L", &[vec![0x2f], bits.to_le_bytes().to_vec()].concat())
}

pub(super) fn vp8x(width: u32, height: u32) -> Vec<u8> {
    let mut data = vec![2, 0, 0, 0];
    data.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
    data.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
    riff_chunk(b"VP8X", &data)
}

/// An animation frame: its own 16 bytes and a chunk of a picture.
pub(super) fn anmf() -> Vec<u8> {
    riff_chunk(
        b"ANMF",
        &[vec![0; 16], riff_chunk(b"VP8L", &[0x2f, 0, 0, 0, 0])].concat(),
    )
}

// ── Sizes ────────────────────────────────────────────────────────────────────

fn still(width: u32, height: u32) -> Option<Size> {
    Some(Size {
        width,
        height,
        frames: 1,
        scans: 0,
        components: 0,
        progressive: false,
    })
}

fn frames(width: u32, height: u32, frames: u64) -> Option<Size> {
    still(width, height).map(|size| Size { frames, ..size })
}

#[test]
fn each_format_says_its_size_and_frames_in_its_own_header() {
    assert_eq!(image_size("png", &png(70_000, 3, 0)), still(70_000, 3));
    assert_eq!(image_size("png", &png(2, 3, 1)), still(2, 3));
    assert_eq!(image_size("png", &png(2, 3, 5)), frames(2, 3, 5));
    assert_eq!(image_size("gif", &gif(7, 9, &[], 0)), still(7, 9));
    for colours in [0, 2, 256] {
        assert_eq!(
            image_size("gif", &gif(7, 9, &[[0, 0, 1, 1]; 3], colours)),
            frames(7, 9, 3),
            "{colours}"
        );
    }
    // A frame with a colour table of its own, full of what would read as an image.
    for colours in [2, 16, 256] {
        let mut image = gif(7, 9, &[], 0);
        image.pop();
        for _ in 0..3 {
            image.extend_from_slice(&[0x2c, 0, 0, 0, 0, 1, 0, 1, 0]);
            image.push(0x80 | (u16::ilog2(colours) as u8 - 1));
            image.resize(image.len() + 3 * usize::from(colours), 0x2c);
            image.extend_from_slice(&[2, 2, 0x44, 0x2c, 0]);
        }
        image.push(0x3b);
        assert_eq!(image_size("gif", &image), frames(7, 9, 3), "{colours}");
    }
    // The screen is grown to the first frame's edge, and by no later one.
    assert_eq!(
        image_size("gif", &gif(7, 9, &[[6, 0, 10, 2]], 0)),
        still(16, 9)
    );
    assert_eq!(
        image_size("gif", &gif(7, 9, &[[0, 8, 2, 30]], 0)),
        still(7, 38)
    );
    assert_eq!(
        image_size("gif", &gif(7, 9, &[[0, 0, 1, 1], [0, 0, 500, 500]], 0)),
        frames(7, 9, 2)
    );
    assert_eq!(
        image_size("webp", &webp(&[vp8(300, 16_383)])),
        still(300, 16_383)
    );
    assert_eq!(
        image_size("webp", &webp(&[vp8l(16_384, 5)])),
        still(16_384, 5)
    );
    assert_eq!(
        image_size("webp", &webp(&[vp8x(16_777_216, 70_000)])),
        still(16_777_216, 70_000)
    );
    // The first chunk says the size, whatever follows.
    assert_eq!(
        image_size("webp", &webp(&[vp8x(4, 5), vp8(900, 900)])),
        still(4, 5)
    );
}

#[test]
fn a_webp_s_frames_are_counted_also_inside_the_length_another_claims() {
    let canvas = vp8x(10, 10);
    let chain = webp(&[canvas.clone(), anmf(), anmf(), anmf()]);
    assert_eq!(image_size("webp", &chain), frames(10, 10, 3));
    // The first frame claims all the others: a browser reads on where its last chunk ends.
    let mut hidden = chain.clone();
    let first = 12 + canvas.len();
    let claimed = (chain.len() - first - 8) as u32;
    hidden[first + 4..first + 8].copy_from_slice(&claimed.to_le_bytes());
    assert_eq!(image_size("webp", &hidden), frames(10, 10, 3));
    // Nor is the walk led past them by a claim beyond the file.
    hidden[first + 4..first + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(image_size("webp", &hidden), frames(10, 10, 3));
    // A chunk of an odd length is followed by a byte of padding.
    let odd = webp(&[canvas, riff_chunk(b"EXIF", &[1, 2, 3]), anmf(), anmf()]);
    assert_eq!(image_size("webp", &odd), frames(10, 10, 2));
}

#[test]
fn a_jpeg_says_its_size_kind_components_and_scans() {
    for (marker, progressive) in [
        (BASELINE, false),
        (EXTENDED, false),
        (PROGRESSIVE, true),
        (0xc3, true),
        (0xc5, true),
        (0xc7, true),
        (0xc9, true),
        (0xcb, true),
        (0xcd, true),
        (0xcf, true),
    ] {
        let size = Size {
            width: 640,
            height: 480,
            frames: 1,
            scans: 2,
            components: 3,
            progressive,
        };
        assert_eq!(
            image_size("jpeg", &jpeg(marker, 640, 480, 3, 2)),
            Some(size),
            "{marker:#x}"
        );
    }
    // The tables with a marker in the same range are no frame headers, and what follows the end of the
    // image is another image.
    let mut tables = vec![0xff, 0xd8];
    for marker in [0xc4, 0xc8, 0xcc] {
        tables.extend(segment(marker, &[9; 12]));
    }
    // A frame header inside a segment (a thumbnail), fill bytes before a marker, bytes that are no
    // marker, and markers with no length.
    tables.extend(segment(0xe1, &frame_header(PROGRESSIVE, 9, 9, 4)));
    tables.extend_from_slice(&[
        0x00, 0x42, 0xff, 0x00, 0xff, 0x01, 0xff, 0xd3, 0xff, 0xff, 0xff,
    ]);
    tables.extend_from_slice(&frame_header(BASELINE, 5, 6, 1)[1..]);
    tables.extend_from_slice(&[0xff, 0xd9]);
    tables.extend(jpeg(PROGRESSIVE, 9_000, 9_000, 4, 50));
    let size = Size {
        width: 5,
        height: 6,
        frames: 1,
        scans: 0,
        components: 1,
        progressive: false,
    };
    assert_eq!(image_size("jpeg", &tables), Some(size));
}

/// Review 374, finding 3: a start of image has no length, so a whole JPEG after one more is read; and
/// a second frame header cut short is not passed over.
#[test]
fn a_start_of_image_has_no_length_and_a_second_frame_header_cut_short_counts() {
    let whole = jpeg(BASELINE, 640, 480, 3, 1);
    let twice = [vec![0xff, 0xd8], whole.clone()].concat();
    assert_eq!(image_size("jpeg", &twice), image_size("jpeg", &whole));
    assert!(image_size("jpeg", &twice).is_some());
    let mut cut = whole[..whole.len() - 2].to_vec();
    cut.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 0x08]);
    assert_eq!(image_size("jpeg", &cut), None);
}

#[test]
fn a_size_that_cannot_be_read_is_none() {
    let cut = |image: Vec<u8>, to: usize| image[..to].to_vec();
    let mut unreadable: Vec<(&str, Vec<u8>)> = vec![
        ("png", b"\x89PNG\r\n\x1a\n".to_vec()),
        ("png", cut(png(5, 5, 0), 32)),
        ("png", png(0, 5, 0)),
        ("png", png(5, 0, 0)),
        ("gif", cut(gif(5, 5, &[], 0), 12)),
        ("gif", gif(0, 5, &[], 0)),
        ("gif", gif(5, 0, &[], 0)),
        ("webp", webp(&[])),
        ("webp", webp(&[riff_chunk(b"ALPH", &[0; 20])])),
        ("webp", cut(webp(&[vp8(5, 5)]), 29)),
        ("webp", webp(&[vp8(0, 5)])),
        ("webp", webp(&[riff_chunk(b"VP8L", &[0x2e, 0, 0, 0, 0])])),
        ("webp", webp(&[riff_chunk(b"VP8X", &[0; 8])])),
        ("jpeg", vec![0xff, 0xd8, 0xff]),
        ("jpeg", vec![0xff, 0xd8, 0xff, 0xd9]),
        ("jpeg", jpeg(BASELINE, 0, 5, 1, 1)),
        ("jpeg", jpeg(BASELINE, 5, 0, 1, 1)),
        ("jpeg", cut(jpeg(BASELINE, 5, 5, 1, 1), 11)),
    ];
    // The first chunk is `IHDR`, of 13 bytes.
    for (at, byte) in [(11, 12), (12, b'J')] {
        let mut broken = png(5, 5, 0);
        broken[at] = byte;
        unreadable.push(("png", broken));
    }
    // Two frame headers are none.
    let mut two = jpeg(BASELINE, 5, 5, 1, 1);
    two.truncate(two.len() - 2);
    two.extend(frame_header(BASELINE, 5, 5, 1));
    unreadable.push(("jpeg", two));
    // A WebP that says it is longer than it is, is not shown.
    let mut long = webp(&[vp8(5, 5)]);
    long[4] += 1;
    unreadable.push(("webp", long));
    // A lossy bitstream that is no key frame, or without its start code.
    for (at, byte) in [(20, 1), (23, 0), (24, 0), (25, 0)] {
        let mut broken = webp(&[vp8(5, 5)]);
        broken[at] = byte;
        unreadable.push(("webp", broken));
    }
    for (kind, image) in unreadable {
        assert_eq!(image_size(kind, &image), None, "{kind} {image:02x?}");
    }
}

#[test]
fn a_length_that_reaches_past_the_bytes_ends_the_walk() {
    let mut long_png = png(5, 5, 2);
    let at = long_png.len() - 12;
    long_png[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(image_size("png", &long_png), frames(5, 5, 2));
    let mut long_jpeg = vec![0xff, 0xd8];
    long_jpeg.extend(frame_header(BASELINE, 5, 5, 1));
    long_jpeg.extend_from_slice(&[0xff, 0xe0, 0xff, 0xff, 1, 2]);
    assert!(image_size("jpeg", &long_jpeg).is_some());
    // A segment length too short to hold itself.
    long_jpeg.extend_from_slice(&[0xff, 0xe0, 0, 0]);
    assert!(image_size("jpeg", &long_jpeg).is_some());
    let mut long_gif = gif(5, 5, &[[0, 0, 1, 1]], 0);
    long_gif.truncate(long_gif.len() - 3);
    long_gif.extend_from_slice(&[0xff, 1, 2]);
    assert!(image_size("gif", &long_gif).is_some());
    let long_webp = webp(&[vp8x(5, 5), [b"EXIF".to_vec(), vec![0xff; 4]].concat()]);
    assert!(image_size("webp", &long_webp).is_some());
}

// ── Limits ───────────────────────────────────────────────────────────────────

fn types(images: &[Vec<u8>]) -> Vec<Option<&'static str>> {
    let images: Vec<&[u8]> = images.iter().map(Vec::as_slice).collect();
    shown_types(&images)
}

fn shown(image: Vec<u8>) -> bool {
    types(&[image])[0].is_some()
}

#[test]
fn an_image_of_too_many_pixels_or_pixels_times_frames_is_not_shown() {
    let pixels = limit("imagePixels") as u32;
    assert!(shown(png(pixels, 1, 0)));
    assert!(!shown(png(pixels + 1, 1, 0)));
    assert!(shown(jpeg(BASELINE, 8_192, 4_096, 3, 1)));
    // 12,153 by 2,761 is the pixel limit and one more.
    assert_eq!(12_153 * 2_761, pixels + 1);
    assert!(!shown(jpeg(BASELINE, 12_153, 2_761, 3, 1)));
    assert!(!shown(png(u32::MAX, u32::MAX, 0)));
    let work = limit("imagePixelFrames");
    let eighth = (work / 8) as u32;
    assert!(shown(png(eighth, 1, 8)));
    // 17 frames of 15,790,321 pixels are the limit and one more.
    assert_eq!(17 * 15_790_321, work + 1);
    assert!(shown(png(15_790_321, 1, 16)));
    assert!(!shown(png(15_790_321, 1, 17)));
    assert!(!shown(gif(65_535, 512, &[[0, 0, 1, 1]; 9], 0)));
    assert!(shown(gif(65_535, 512, &[[0, 0, 1, 1]; 8], 0)));
}

#[test]
fn the_clip_s_sum_of_pixels_times_frames_ends_what_is_shown() {
    let most = limit("clipPixelFrames");
    let eighth = png((most / 8) as u32, 1, 0);
    let mut at = vec![eighth; 8];
    assert_eq!(types(&at), vec![Some("png"); 8]);
    // The image that passes the sum, and every one after it.
    at.push(png(1, 1, 0));
    at.push(png(1, 1, 0));
    let mut want = vec![Some("png"); 8];
    want.extend([None, None]);
    assert_eq!(types(&at), want);
    // Taken in the container's order, over every type; an image of no type counts nothing.
    let eighth = png((most / 8) as u32, 1, 0);
    let mut images = vec![png(u32::MAX, 1, 0), b"<svg>".to_vec(), png(1, 1, 0)];
    images.extend(vec![eighth; 8]);
    images.push(webp(&[vp8x(1, 1)]));
    let mut want = vec![None, None];
    want.extend([Some("png"); 8]);
    want.extend([None, None]);
    assert_eq!(types(&images), want);
}

#[test]
fn a_jpeg_of_too_many_scans_is_not_shown() {
    let scans = limit("jpegScans") as usize;
    assert!(shown(jpeg(BASELINE, 8, 8, 1, scans)));
    assert!(!shown(jpeg(BASELINE, 8, 8, 1, scans + 1)));
    assert!(!shown(jpeg(PROGRESSIVE, 8, 8, 1, scans + 1)));
    assert_eq!(
        image_size("jpeg", &jpeg(BASELINE, 8, 8, 1, scans + 1)),
        None
    );
}

#[test]
fn a_jpeg_s_pixels_times_its_scans_have_a_limit_and_so_has_their_sum() {
    let one = limit("jpegPixelScans");
    // 24 scans of 4,096 by 4,096 are the limit of one.
    assert_eq!(24 * 4_096 * 4_096, one);
    assert!(shown(jpeg(PROGRESSIVE, 4_096, 4_096, 3, 24)));
    assert!(!shown(jpeg(PROGRESSIVE, 4_096, 4_096, 3, 25)));
    // 55 scans of 1,399 by 5,233 are one more than the limit.
    assert_eq!(55 * 1_399 * 5_233, one + 1);
    assert!(!shown(jpeg(PROGRESSIVE, 1_399, 5_233, 3, 55)));
    assert!(shown(jpeg(PROGRESSIVE, 1_399, 5_233, 3, 54)));

    let sum = limit("clipJpegPixelScans");
    let big = jpeg(PROGRESSIVE, 4_096, 4_096, 3, 24);
    let rest = jpeg(PROGRESSIVE, 4_096, 4_096, 3, 16);
    assert_eq!(2 * one + 16 * 4_096 * 4_096, sum);
    let at = vec![big.clone(), big.clone(), rest.clone()];
    assert_eq!(types(&at), [Some("jpeg"); 3]);
    // One pixel more passes it: that JPEG and every later one are not shown, the other types are.
    let dot = jpeg(BASELINE, 1, 1, 1, 1);
    let mut over = at.clone();
    over.extend([dot.clone(), dot.clone(), png(1, 1, 0), dot.clone()]);
    assert_eq!(
        types(&over),
        [
            Some("jpeg"),
            Some("jpeg"),
            Some("jpeg"),
            None,
            None,
            Some("png"),
            None
        ]
    );
    // Every JPEG after it, one with no scan too, which adds nothing to the sum (review 374, finding 1).
    let none = jpeg(BASELINE, 1, 1, 1, 0);
    let over = [big.clone(), big.clone(), big.clone(), none, png(1, 1, 0)];
    assert_eq!(
        types(&over),
        [Some("jpeg"), Some("jpeg"), None, None, Some("png")]
    );
    // A small one after the one that passes it, not by its own size.
    let over = [big.clone(), big.clone(), big.clone(), dot.clone()];
    assert_eq!(types(&over), [Some("jpeg"), Some("jpeg"), None, None]);
    // A JPEG over its own limit adds nothing to the sum.
    let alone = jpeg(PROGRESSIVE, 4_096, 4_096, 3, 25);
    let mixed = [alone, big.clone(), big, rest];
    assert_eq!(
        types(&mixed),
        [None, Some("jpeg"), Some("jpeg"), Some("jpeg")]
    );
    // The JPEG that passes the sum counts no pixels: the other types still have all of theirs.
    let eighth = (limit("clipPixelFrames") / 8) as u32;
    let mut images = vec![jpeg(PROGRESSIVE, 4_096, 4_096, 3, 24); 3];
    images.push(png(eighth, 1, 7));
    assert_eq!(
        types(&images),
        [Some("jpeg"), Some("jpeg"), None, Some("png")]
    );
}

#[test]
fn a_jpeg_held_whole_has_fewer_than_four_components_and_fewer_pixels() {
    let most = limit("jpegProgressivePixels") as u32;
    assert_eq!(most, 4_096 * 4_096);
    // 257 by 65,281 is one more.
    assert_eq!(257 * 65_281, most + 1);
    let four_and_more = [4, 5, 85];
    // Baseline and extended with one scan: not touched.
    for marker in [BASELINE, EXTENDED] {
        assert!(shown(jpeg(marker, 257, 65_281, 3, 1)), "{marker:#x}");
        assert!(shown(jpeg(marker, 100, 100, 4, 1)), "{marker:#x}");
    }
    // Progressive, or of several scans.
    for (marker, scans) in [
        (PROGRESSIVE, 1),
        (PROGRESSIVE, 2),
        (BASELINE, 2),
        (EXTENDED, 2),
        (0xc3, 1),
        (0xc9, 1),
    ] {
        let of = format!("{marker:#x}, {scans} scans");
        assert!(shown(jpeg(marker, 4_096, 4_096, 3, scans)), "{of}");
        assert!(!shown(jpeg(marker, 257, 65_281, 3, scans)), "{of}");
        for components in four_and_more {
            assert!(!shown(jpeg(marker, 8, 8, components, scans)), "{of}");
        }
    }
}

#[test]
fn an_image_that_is_not_shown_leaves_its_alt_text() {
    let large = png(limit("imagePixels") as u32 + 1, 1, 0);
    let small = png(1, 1, 0);
    let file = document(&Clip {
        fragment: r#"<p><img src="image:0" alt="too large"> <img src="image:1" alt="small"></p>"#,
        images: vec![&large, &small],
    })
    .unwrap();
    let body = super::tests::body_of(&file);
    assert!(
        body.starts_with(r#"<p>too large <img src="data:image/png;base64,"#),
        "{body}"
    );
}

// ── The reviews' recipes ─────────────────────────────────────────────────────

/// Pictures of a few bytes that took a browser gigabytes (reviews 372 and 373): none is shown.
#[test]
fn the_picture_bombs_of_the_reviews_are_not_shown() {
    let dot = [[0, 0, 1, 1]];
    // A 16,000 by 16,000 canvas in each format; frames without end on a small one.
    let mut bombs = vec![
        png(16_000, 16_000, 0),
        jpeg(BASELINE, 16_000, 16_000, 3, 1),
        gif(16_000, 16_000, &dot, 0),
        webp(&[vp8x(16_000, 16_000)]),
        gif(4_000, 4_000, &[[0, 0, 1, 1]; 5_000], 0),
        gif(500, 500, &[[0, 0, 1, 1]; 20_000], 0),
    ];
    // 50 frames on 5,792 by 5,792, all inside the length the first one claims.
    let canvas = vp8x(5_792, 5_792);
    let mut hidden = vec![canvas.clone()];
    hidden.extend(vec![anmf(); 50]);
    let mut hidden = webp(&hidden);
    let first = 12 + canvas.len();
    let claimed = (hidden.len() - first - 8) as u32;
    hidden[first + 4..first + 8].copy_from_slice(&claimed.to_le_bytes());
    bombs.push(hidden);
    // Scans over every pixel.
    for (components, scans) in [(1, 100), (3, 100), (4, 100), (3, 12), (4, 6)] {
        bombs.push(jpeg(PROGRESSIVE, 5_792, 5_792, components, scans));
    }
    for (at, bomb) in bombs.into_iter().enumerate() {
        assert!(!shown(bomb), "{at}");
    }
    let many = vec![webp(&[vp8x(16_000, 16_000)]); 200];
    assert_eq!(types(&many), vec![None; 200]);
}

// ── Time ─────────────────────────────────────────────────────────────────────

/// The bound of the release build, which the gates run; a debug build only must not hang.
fn within(release: Duration) -> Duration {
    if cfg!(debug_assertions) {
        release * 40
    } else {
        release
    }
}

/// `head`, then `part` as often as 10 MB hold it.
fn ten_megabytes(head: Vec<u8>, part: &[u8]) -> Vec<u8> {
    let mut out = head;
    while out.len() + part.len() <= 10 * 1024 * 1024 {
        out.extend_from_slice(part);
    }
    out
}

#[test]
fn an_image_of_10_mb_is_judged_within_50_ms() {
    let png_head = png(5, 5, 0)[..33].to_vec();
    let gif_head = gif(5, 5, &[], 0)[..13].to_vec();
    let mut webp_body = ten_megabytes(webp(&[vp8x(5, 5)]), &riff_chunk(b"ANMF", &[]));
    let size = (webp_body.len() - 8) as u32;
    webp_body[4..8].copy_from_slice(&size.to_le_bytes());
    let mut jpeg_head = vec![0xff, 0xd8];
    jpeg_head.extend(frame_header(BASELINE, 5, 5, 1));
    let images = [
        (
            "chunks",
            ten_megabytes(png_head.clone(), &png_chunk(b"tEXt", b"")),
        ),
        (
            "controls",
            ten_megabytes(png_head, &png_chunk(b"fcTL", b"")),
        ),
        ("fill", ten_megabytes(jpeg_head.clone(), &[0xff])),
        ("zeros", ten_megabytes(jpeg_head.clone(), &[0x00])),
        ("segments", ten_megabytes(jpeg_head, &[0xff, 0xe0, 0, 2])),
        (
            "blocks",
            ten_megabytes(gif_head.clone(), &[0x21, 0xfe, 1, 0, 0]),
        ),
        (
            "frames",
            ten_megabytes(gif_head, &[0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 0]),
        ),
        ("anmf", webp_body),
    ];
    for (name, image) in images {
        let started = Instant::now();
        let got = types(&[image]);
        let took = started.elapsed();
        assert_eq!(got.len(), 1, "{name}");
        assert!(took < within(Duration::from_millis(50)), "{name}: {took:?}");
        eprintln!("{name}: {took:?} {got:?}");
    }
}

// ── Any bytes ────────────────────────────────────────────────────────────────

/// A small generator with a fixed seed (splitmix64), so that a failure is found again.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut n = self.0;
        n = (n ^ (n >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        n = (n ^ (n >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        n ^ (n >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

/// A change or a few: a bit, a byte that means something to a format, a cut, bytes put in, taken out
/// or said again, a length of four bytes overwritten.
fn mutated(random: &mut Seeded, image: &[u8]) -> Vec<u8> {
    let mut out = image.to_vec();
    for _ in 0..1 + random.below(5) {
        if out.is_empty() {
            out.push(0);
        }
        let at = random.below(out.len());
        match random.below(7) {
            0 => out[at] ^= 1 << random.below(8),
            1 => {
                let byte = random.next() as u8;
                out[at] = random.one(&[0, 1, 0xff, 0xc0, 0xc2, 0xd9, 0xda, 0x21, 0x2c, byte]);
            }
            2 => out.truncate(at),
            3 => {
                let more: Vec<u8> = (0..random.below(6)).map(|_| random.next() as u8).collect();
                out.splice(at..at, more);
            }
            4 => {
                let end = out.len().min(at + random.below(40));
                let again = out[at..end].to_vec();
                out.splice(at..at, again);
            }
            5 => {
                out.drain(at..out.len().min(at + random.below(8)));
            }
            _ => {
                let length = random.next() as u32;
                let length = random.one(&[0, 1, 16, 0x7fff_ffff, u32::MAX, length]);
                let end = out.len().min(at + 4);
                let written = if random.below(2) == 0 {
                    length.to_be_bytes()
                } else {
                    length.to_le_bytes()
                };
                out[at..end].copy_from_slice(&written[..end - at]);
            }
        }
    }
    out
}

/// Task 374, point 5: no bytes make the header reader panic. This build checks for overflow.
#[test]
fn the_header_reader_takes_any_bytes_without_panic() {
    const IMAGES: usize = 240_000;
    let whole = [
        png(640, 480, 3),
        jpeg(BASELINE, 640, 480, 3, 1),
        jpeg(PROGRESSIVE, 640, 480, 4, 6),
        gif(640, 480, &[[0, 0, 4, 4]; 3], 4),
        webp(&[vp8(640, 480)]),
        webp(&[vp8l(640, 480)]),
        webp(&[vp8x(640, 480), anmf(), anmf(), riff_chunk(b"EXIF", b"odd")]),
    ];
    let mut random = Seeded(374_500_000);
    let mut read = 0;
    for n in 0..IMAGES {
        let mut image = mutated(&mut random, &whole[n % whole.len()]);
        // The size a RIFF says is mostly set right again, so that the walk behind it is reached.
        if image.starts_with(b"RIFF") && image.len() >= 8 && random.below(4) != 0 {
            let size = (image.len() - 8) as u32;
            image[4..8].copy_from_slice(&size.to_le_bytes());
        }
        // Every reader over every input, its own format's and the others'.
        for kind in ["png", "jpeg", "gif", "webp"] {
            if let Some(size) = image_size(kind, &image) {
                assert!(size.width > 0 && size.height > 0 && size.frames > 0, "{n}");
                read += 1;
            }
        }
        shown_types(&[&image, &image]);
    }
    assert!(
        read > IMAGES / 4,
        "{read} sizes read: the walks were reached"
    );
}

/// A type the walk has no reader for has no size, so it is not shown: a list that names one more type
/// shows nothing of it until its header can be read.
#[test]
fn a_type_with_no_reader_has_no_size() {
    let image = png(5, 5, 0);
    assert_eq!(image_size("png", &image), still(5, 5));
    assert_eq!(image_size("avif", &image), None);
}
