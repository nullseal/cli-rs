//! The allow list (contract sections 3 to 5), read from the embedded copy of the leader's
//! `allow-list.json`. The lists, the numbers and the pattern are written there and nowhere here.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AllowList {
    pub elements: Elements,
    /// Element, then attribute, then the rule its value must satisfy.
    pub attributes: HashMap<String, HashMap<String, Rule>>,
    pub required_attributes: HashMap<String, Required>,
    pub rules: Rules,
    pub image_types: Vec<ImageType>,
    pub limits: Limits,
    pub fragment_form: Form,
}

/// The numbers and the lists of the form a cleaner writes (contract section 3).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Form {
    pub max_open_elements: u64,
    pub max_copied_link_characters: u64,
    pub max_reopened_work: u64,
    pub max_span_cells: u64,
    pub max_inline_work: u64,
    /// What a browser draws again on every line it stands around.
    pub inline_elements: HashSet<String>,
    /// What a parser opens again when it was left open.
    pub formatting_elements: HashSet<String>,
    pub void_elements: HashSet<String>,
    /// A part of a table, and the elements it may stand directly in.
    pub table_parts: HashMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Elements {
    pub keep: Vec<String>,
    pub remove_with_content: Vec<String>,
}

/// The name of a value rule. A name this build does not know fails the reading of the list.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub(super) enum Rule {
    AnyText,
    WebUrl,
    ImageRef,
    Span,
}

/// What an element without this attribute becomes: the text of `text_attribute`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Required {
    pub attribute: String,
    pub text_attribute: String,
}

/// The numbers and strings of the value rules. Their yes-or-no parts (no leading zero, no user name, …)
/// are what the cleaner does; a test holds the list to them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Rules {
    pub web_url: WebUrl,
    pub image_ref: ImageRef,
    pub span: Span,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WebUrl {
    pub schemes: Vec<String>,
    pub scheme_followed_by: String,
    pub max_length: usize,
    pub forbidden_code_point_ranges: Vec<[u32; 2]>,
}

#[derive(Deserialize)]
pub(super) struct ImageRef {
    pub prefix: String,
}

#[derive(Deserialize)]
pub(super) struct Span {
    pub min: u64,
    pub max: u64,
}

/// An image type, known by its first bytes only: any of `any_of`, each a list of runs that must all
/// be there.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ImageType {
    pub r#type: String,
    pub any_of: Vec<Vec<Signature>>,
}

#[derive(Deserialize)]
pub(super) struct Signature {
    pub offset: usize,
    #[serde(rename = "hex", deserialize_with = "from_hex")]
    pub bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Limits {
    pub fragment_bytes: usize,
    pub images: usize,
    pub less_than_signs: usize,
    pub formatting_tags_with_attributes: usize,
    pub formatting_tag_pattern: String,
    /// The most bytes of images a fragment may show, each counted at every `img` that names it.
    pub image_bytes_shown: usize,
    /// Of one image: its pixels, its pixels times frames; and the second summed over the clip.
    pub image_pixels: u64,
    pub image_pixel_frames: u64,
    pub clip_pixel_frames: u64,
    /// A JPEG's scans, its pixels times scans, and that summed over the clip.
    pub jpeg_scans: u32,
    pub jpeg_pixel_scans: u64,
    pub clip_jpeg_pixel_scans: u64,
    /// The most pixels of a JPEG that is progressive or has more than one scan.
    pub jpeg_progressive_pixels: u64,
}

fn from_hex<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let hex = String::deserialize(d)?;
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect::<Option<_>>()
        .ok_or_else(|| serde::de::Error::custom("not hex"))
}

pub(super) static LIST: LazyLock<AllowList> = LazyLock::new(|| {
    serde_json::from_str(include_str!("allow-list.json"))
        .expect("the embedded allow list, which the tests read")
});

/// The start tags that are counted before anything parses the fragment (contract section 3): the
/// list's pattern, in any ASCII letter case.
pub(super) static FORMATTING_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("(?i-u){}", LIST.limits.formatting_tag_pattern))
        .expect("the pattern of the embedded allow list")
});
