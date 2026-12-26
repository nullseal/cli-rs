//! The allow list (contract sections 3 to 5), read from the embedded copy of the leader's
//! `allow-list.json`. The lists, the numbers and the pattern are written there and nowhere here.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AllowList {
    pub image_types: Vec<ImageType>,
    pub limits: Limits,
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
}

fn from_hex<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let hex = String::deserialize(d)?;
    (0..hex.len())
        .step_by(2)
        .map(|i| hex.get(i..i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()))
        .collect::<Option<_>>()
        .ok_or_else(|| serde::de::Error::custom("not hex"))
}

pub(super) static LIST: LazyLock<AllowList> = LazyLock::new(|| {
    serde_json::from_str(include_str!("allow-list.json")).expect("the embedded allow list, which the tests read")
});

/// The start tags that are counted before anything parses the fragment (contract section 3): the
/// list's pattern, in any ASCII letter case.
pub(super) static FORMATTING_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("(?i-u){}", LIST.limits.formatting_tag_pattern)).expect("the pattern of the embedded allow list")
});
