//! The cleaner (contract sections 4 and 5): `ammonia`, set up from the allow list alone, then a second
//! pass over what it wrote that puts the `alt` of a removed image back as text.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use super::list::{Rule, LIST};
use super::markup::{escape_text, rewrite_start_tags, unescape};

/// The fragment with nothing in it that the allow list does not let through. `shown[n]` says whether
/// image `n` of the clip may be shown (it exists and is of a known type); no other `image:n` is kept.
pub fn clean(fragment: &str, shown: &[bool]) -> String {
    let elements = &LIST.elements;
    let attributes: HashMap<&str, HashSet<&str>> = LIST
        .attributes
        .iter()
        .map(|(element, rules)| (element.as_str(), rules.keys().map(String::as_str).collect()))
        .collect();
    // `image` for `image:n`: `ammonia` drops an address of a scheme it does not know before any rule of ours.
    let schemes: HashSet<&str> = LIST
        .rules
        .web_url
        .schemes
        .iter()
        .map(String::as_str)
        .chain([LIST.rules.image_ref.prefix.trim_end_matches(':')])
        .collect();

    // Every setting that lets something through is set here: `empty()` still allows `title` and `lang`
    // on every element, keeps its own URL schemes and adds a `rel`.
    let shown = shown.to_vec();
    let mut cleaner = ammonia::Builder::empty();
    cleaner
        .tags(elements.keep.iter().map(String::as_str).collect())
        .clean_content_tags(
            elements
                .remove_with_content
                .iter()
                .map(String::as_str)
                .collect(),
        )
        .tag_attributes(attributes)
        .generic_attributes(HashSet::new())
        .url_schemes(schemes)
        .url_relative(ammonia::UrlRelative::Deny)
        .link_rel(None)
        .attribute_filter(
            move |element: &str, attribute: &str, value: &str| -> Option<Cow<'_, str>> {
                let rule = LIST.attributes.get(element)?.get(attribute)?;
                allowed(*rule, value, &shown).then(|| Cow::Owned(value.to_owned()))
            },
        );
    text_for_refused_elements(&cleaner.clean(fragment).to_string())
}

/// The value rules of contract section 4, on the value as parsed, before any trimming.
fn allowed(rule: Rule, value: &str, shown: &[bool]) -> bool {
    match rule {
        Rule::AnyText => true,
        Rule::WebUrl => web_url(value),
        Rule::ImageRef => image_number(value).is_some_and(|n| shown.get(n) == Some(&true)),
        Rule::Span => {
            number(value).is_some_and(|n| (LIST.rules.span.min..=LIST.rules.span.max).contains(&n))
        }
    }
}

/// The number of `image:n`, if the value is one.
pub(super) fn image_number(value: &str) -> Option<usize> {
    let n = value
        .strip_prefix(LIST.rules.image_ref.prefix.as_str())
        .and_then(number)?;
    usize::try_from(n).ok()
}

/// A decimal number as the list has it: ASCII digits only, no leading zero.
pub(super) fn number(digits: &str) -> Option<u64> {
    let plain = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    plain.then(|| digits.parse().ok()).flatten()
}

/// An address a link may hold, kept as written.
fn web_url(value: &str) -> bool {
    let rule = &LIST.rules.web_url;
    let has_scheme = |scheme: &String| {
        value
            .get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
            && value[scheme.len()..].starts_with(rule.scheme_followed_by.as_str())
    };
    value.chars().count() <= rule.max_length
        && !value.chars().any(|c| {
            rule.forbidden_code_point_ranges
                .iter()
                .any(|&[from, to]| (from..=to).contains(&u32::from(c)))
        })
        && rule.schemes.iter().any(has_scheme)
        && url::Url::parse(value)
            .is_ok_and(|url| url.username().is_empty() && url.password().is_none())
}

/// The second pass: an element without the attribute it needs (an `img` without a valid `src`) goes,
/// and the text of its `alt` stays, as text: decoded once, escaped once. The list names only `img`,
/// a void element, so its start tag is all of it.
fn text_for_refused_elements(html: &str) -> String {
    rewrite_start_tags(html, |tag, out| {
        let Some(required) = LIST.required_attributes.get(tag.name) else {
            return false;
        };
        if tag.value(&required.attribute).is_some() {
            return false;
        }
        if let Some(text) = tag.value(&required.text_attribute) {
            escape_text(&unescape(text), out);
        }
        true
    })
}
