//! How many bytes of images a fragment shows (contract section 5, "Images shown more than once"). A
//! client writes an image out again at every `img` that names it, so the sizes are summed over every
//! such `img`, on the fragment as it arrived and before anything parses it.
//!
//! The start tags are read as an HTML tokenizer reads them in running text: comments and quoted values
//! are passed over, names are matched in any letter case, `image` is `img` as it is to a parser, and
//! the references that can write `image:` and digits are decoded. Markup that switches a parser's state
//! (a raw text element) can still hide an `img` from this count; the count at each embed
//! (`document.rs`) does not depend on it.

use std::borrow::Cow;

use super::clean::image_number;

/// Whether the sizes of the images named by the `img` start tags of `fragment`, each counted at every
/// place, add up to no more than `limit`.
pub(super) fn within(fragment: &str, images: &[&[u8]], limit: usize) -> bool {
    let mut left = limit;
    let mut rest = fragment;
    while let Some(at) = rest.find('<') {
        rest = &rest[at + 1..];
        if let Some(comment) = rest.strip_prefix("!--") {
            rest = after_comment(comment);
        } else if rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
            let tag = tag(rest);
            rest = tag.rest;
            let image =
                tag.name.eq_ignore_ascii_case("img") || tag.name.eq_ignore_ascii_case("image");
            let named = tag
                .src
                .filter(|_| image)
                .and_then(|src| image_number(&decoded(src)));
            if let Some(image) = named.and_then(|n| images.get(n)) {
                match left.checked_sub(image.len()) {
                    Some(still) => left = still,
                    None => return false,
                }
            }
        } else if let Some(end) = rest
            .strip_prefix('/')
            .filter(|e| e.starts_with(|c: char| c.is_ascii_alphabetic()))
        {
            // An end tag may hold quoted values too; it names no image.
            rest = tag(end).rest;
        } else if rest.starts_with(['!', '?', '/']) {
            // A bogus comment ends at the first `>`.
            rest = rest.split_once('>').map_or("", |(_, after)| after);
        }
    }
    true
}

/// What follows the comment whose text starts `comment`: nothing when it never ends.
fn after_comment(comment: &str) -> &str {
    if let Some(after) = comment
        .strip_prefix('>')
        .or_else(|| comment.strip_prefix("->"))
    {
        return after;
    }
    // One search forward for either end, `-->` or `--!>`: looking for each on its own would read the
    // rest of the text again at every comment.
    let mut from = 0;
    while let Some(at) = comment[from..].find("--").map(|at| from + at) {
        let after = &comment[at + 2..];
        if let Some(after) = after.strip_prefix('>').or_else(|| after.strip_prefix("!>")) {
            return after;
        }
        from = at + 1;
    }
    ""
}

/// A tag: its name, the value of its first `src` as written, and what follows its `>`.
struct Tag<'a> {
    name: &'a str,
    src: Option<&'a str>,
    rest: &'a str,
}

/// The tag whose name starts `text`. One that the text ends inside is no tag to a parser: it has no `src`.
fn tag(text: &str) -> Tag<'_> {
    let bytes = text.as_bytes();
    let space = |b: u8| matches!(b, b'\t' | b'\n' | 0x0c | b'\r' | b' ');
    // The index of the first byte at or after `from` that `stop` accepts, else the length. Every byte
    // that stops is ASCII, so each index is a character boundary.
    let to = |from: usize, stop: &dyn Fn(u8) -> bool| {
        bytes[from..]
            .iter()
            .position(|&b| stop(b))
            .map_or(bytes.len(), |at| from + at)
    };
    let mut at = to(0, &|b| space(b) || b == b'/' || b == b'>');
    let name = &text[..at];
    let mut src = None;
    loop {
        at = to(at, &|b| !(space(b) || b == b'/'));
        match bytes.get(at) {
            None => {
                return Tag {
                    name,
                    src: None,
                    rest: "",
                }
            }
            Some(b'>') => {
                return Tag {
                    name,
                    src,
                    rest: &text[at + 1..],
                }
            }
            Some(_) => {}
        }
        // The first character belongs to the name whatever it is, `=` included.
        let start = at;
        let end = to(at + 1, &|b| space(b) || matches!(b, b'/' | b'>' | b'='));
        let attribute = text.get(start..end).unwrap_or_default();
        at = to(end, &|b| !space(b));
        let mut value = "";
        if bytes.get(at) == Some(&b'=') {
            at = to(at + 1, &|b| !space(b));
            match bytes.get(at) {
                Some(&quote @ (b'"' | b'\'')) => {
                    let close = to(at + 1, &|b| b == quote);
                    value = &text[at + 1..close];
                    at = bytes.len().min(close + 1);
                }
                _ => {
                    let close = to(at, &|b| space(b) || b == b'>');
                    value = &text[at..close];
                    at = close;
                }
            }
        }
        if src.is_none() && attribute.eq_ignore_ascii_case("src") {
            src = Some(value);
        }
    }
}

/// The value as a parser reads it, for the only references that can write `image:` and digits: the
/// numbered ones and `&colon;`.
fn decoded(value: &str) -> Cow<'_, str> {
    if !value.contains('&') {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let (c, after) = reference(rest).unwrap_or(('&', &rest[1..]));
        out.push(c);
        rest = after;
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// The character of the reference at the start of `text`, and what follows it.
fn reference(text: &str) -> Option<(char, &str)> {
    if let Some(after) = text.strip_prefix("&colon;") {
        return Some((':', after));
    }
    let numbered = text.strip_prefix("&#")?;
    let (digits, radix) = match numbered.strip_prefix(['x', 'X']) {
        Some(digits) => (digits, 16),
        None => (numbered, 10),
    };
    let end = digits
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    let code = u32::from_str_radix(&digits[..end], radix)
        .ok()
        .and_then(char::from_u32);
    let after = &digits[end..];
    Some((
        code.unwrap_or('\u{fffd}'),
        after.strip_prefix(';').unwrap_or(after),
    ))
}
