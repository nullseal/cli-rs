//! The form a cleaner writes (contract section 3), which a fragment must have before any parser sees
//! it, and the images it shows (section 5), counted on the way. One pass from its first character to
//! its last: each step takes a whole run of text or a whole tag, and nothing is read a second time.
//!
//! The elements, their attributes and every limit are those of the allow list.

use super::clean::number;
use super::container::Refusal;
use super::list::{Rule, LIST};

/// Text counts once for every begun 64 characters in the sum of inline elements, and a character that
/// is or can write a line break counts as 64 of them.
const LINE: u64 = 64;

/// The references a cleaner writes: an `&` that begins one of them writes no line.
const WRITTEN_BY_A_CLEANER: [&[u8]; 4] = [b"amp;", b"lt;", b"gt;", b"nbsp;"];

/// An element that is open.
struct Open<'a> {
    name: &'a str,
    /// The characters of its attributes, when it is a link: a parser copies them into what it opens again.
    link: u64,
}

/// What is open, and every sum so far.
#[derive(Default)]
struct State<'a> {
    open: Vec<Open<'a>>,
    /// The characters of the attributes of the links open now.
    carried: u64,
    /// The formatting elements and the inline elements open now.
    marks: u64,
    inline_open: u64,
    copied: u64,
    reopened: u64,
    inline: u64,
    cells: u64,
    /// The bytes of the images named so far, each at every place.
    shown: u64,
}

/// Take `fragment`, the fragment of a clip with these images, or say why not: it is not in the form,
/// or (judged after the whole form) it shows more bytes of images than the list allows.
pub(super) fn judge(fragment: &str, images: &[&[u8]]) -> Result<(), Refusal> {
    let mut state = State::default();
    let mut rest = fragment;
    while !rest.is_empty() {
        let next = match rest.strip_prefix('<') {
            None => state.text(rest),
            Some(tag) => match tag.strip_prefix('/') {
                Some(end) => state.end_tag(end),
                None => state.start_tag(tag, images),
            },
        };
        rest = next.ok_or(Refusal::FragmentForm)?;
    }
    if !state.open.is_empty() {
        return Err(Refusal::FragmentForm);
    }
    if state.shown > LIST.limits.image_bytes_shown as u64 {
        return Err(Refusal::ImageBytesShown);
    }
    Ok(())
}

/// `sum` with `more` added, unless it passes `most`.
fn add(sum: &mut u64, more: u64, most: u64) -> Option<()> {
    *sum = sum.saturating_add(more);
    (*sum <= most).then_some(())
}

/// The element name at the start of `text`, as far as lower case letters and digits go, and what
/// follows it.
fn name(text: &str) -> (&str, &str) {
    let end = text
        .bytes()
        .position(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit()))
        .unwrap_or(text.len());
    text.split_at(end)
}

/// Directly in an element that holds the parts of a table stands nothing but parts and white space.
fn holds_parts(element: &str) -> bool {
    let places = LIST.fragment_form.table_parts.values();
    places.flatten().any(|holder| holder == element)
}

/// The characters of a text as the sum of inline elements takes them: its code points, with every one
/// that is or can write a line break as [`LINE`] of them.
fn line_characters(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut count = 0;
    for (at, &byte) in bytes.iter().enumerate() {
        // A byte that continues a code point is not another one.
        if byte & 0xc0 == 0x80 {
            continue;
        }
        let writes_a_line = match byte {
            b'\n' | b'\r' => true,
            b'&' => !WRITTEN_BY_A_CLEANER
                .iter()
                .any(|reference| bytes[at + 1..].starts_with(reference)),
            _ => false,
        };
        count += if writes_a_line { LINE } else { 1 };
    }
    count
}

impl<'a> State<'a> {
    fn parent(&self) -> &'a str {
        self.open.last().map_or("", |element| element.name)
    }

    /// The run of text at the start of `rest`; what follows it.
    fn text(&mut self, rest: &'a str) -> Option<&'a str> {
        let (text, rest) = rest.split_at(rest.find('<').unwrap_or(rest.len()));
        if holds_parts(self.parent())
            && !text
                .bytes()
                .all(|b| matches!(b, b'\t' | b'\n' | 0x0c | b'\r' | b' '))
        {
            return None;
        }
        if self.inline_open > 0 {
            let lines = line_characters(text).div_ceil(LINE);
            self.add_inline(lines)?;
        }
        Some(rest)
    }

    /// Every inline element open now is drawn `times` more.
    fn add_inline(&mut self, times: u64) -> Option<()> {
        add(
            &mut self.inline,
            self.inline_open.saturating_mul(times),
            LIST.fragment_form.max_inline_work,
        )
    }

    /// The end tag whose name starts `tag`; what follows it. It names the element opened last.
    fn end_tag(&mut self, tag: &'a str) -> Option<&'a str> {
        let (name, rest) = name(tag);
        let rest = rest.strip_prefix('>')?;
        let closed = self.open.pop().filter(|element| element.name == name)?;
        let form = &LIST.fragment_form;
        self.carried -= closed.link;
        self.marks -= u64::from(form.formatting_elements.contains(name));
        self.inline_open -= u64::from(form.inline_elements.contains(name));
        Some(rest)
    }

    /// The start tag whose name starts `tag`; what follows it.
    fn start_tag(&mut self, tag: &'a str, images: &[&[u8]]) -> Option<&'a str> {
        let form = &LIST.fragment_form;
        let (name, attributes) = name(tag);
        if !LIST.elements.keep.iter().any(|kept| kept == name) {
            return None;
        }
        // A part of a table stands in its places alone, and no other element stands where the parts do.
        let parent = self.parent();
        let in_place = match form.table_parts.get(name) {
            Some(places) => places.iter().any(|place| place == parent),
            None => !holds_parts(parent),
        };
        if !in_place {
            return None;
        }
        // Each sum takes what is open before this tag opens anything; a void element's tag counts too.
        add(
            &mut self.copied,
            self.carried,
            form.max_copied_link_characters,
        )?;
        add(
            &mut self.reopened,
            self.marks.saturating_mul(self.open.len() as u64),
            form.max_reopened_work,
        )?;
        self.add_inline(1)?;

        // Exactly one space, the name, `="`, a value with no `"`, and `"`.
        let rules = LIST.attributes.get(name);
        let mut seen: Vec<&str> = Vec::new();
        let mut places: u64 = 1;
        let mut rest = attributes;
        while let Some(after) = rest.strip_prefix(' ') {
            let end = after
                .bytes()
                .position(|b| !b.is_ascii_lowercase())
                .unwrap_or(after.len());
            let (attribute, after) = after.split_at(end);
            let rule = *rules?.get(attribute)?;
            if seen.contains(&attribute) {
                return None;
            }
            seen.push(attribute);
            let (value, after) = after.strip_prefix("=\"")?.split_once('"')?;
            match rule {
                // Judged as written, so that the raw text and a parser name the same image.
                Rule::ImageRef => self.shows(value, images)?,
                Rule::Span => places = places.saturating_mul(span(value)?),
                Rule::AnyText | Rule::WebUrl => {}
            }
            rest = after;
        }
        let after = rest.strip_prefix('>')?;

        let is_cell =
            rules.is_some_and(|rules| rules.values().any(|rule| matches!(rule, Rule::Span)));
        if is_cell {
            add(&mut self.cells, places, form.max_span_cells)?;
        }
        if !form.void_elements.contains(name) {
            let link = if name == "a" {
                attributes[..attributes.len() - rest.len()].chars().count() as u64
            } else {
                0
            };
            if self.open.len() as u64 >= form.max_open_elements {
                return None;
            }
            self.open.push(Open { name, link });
            self.carried += link;
            self.marks += u64::from(form.formatting_elements.contains(name));
            self.inline_open += u64::from(form.inline_elements.contains(name));
        }
        Some(after)
    }

    /// The `src` of an `img` as written: the prefix and a decimal number without leading zeros. An
    /// image of that number, if the clip has one, is shown once more, whatever its type.
    fn shows(&mut self, src: &str, images: &[&[u8]]) -> Option<()> {
        let digits = src.strip_prefix(LIST.rules.image_ref.prefix.as_str())?;
        let decimal = !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'));
        if !decimal {
            return None;
        }
        // A number too long to hold names no image either.
        if let Some(image) = digits.parse().ok().and_then(|n: usize| images.get(n)) {
            self.shown = self.shown.saturating_add(image.len() as u64);
        }
        Some(())
    }
}

/// A `colspan` or `rowspan` as written: a number as the list has it, within its bounds.
fn span(value: &str) -> Option<u64> {
    let span = &LIST.rules.span;
    number(value).filter(|n| (span.min..=span.max).contains(n))
}
