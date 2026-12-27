//! The markup the cleaner writes, read back one start tag at a time. It is `html5ever`'s own
//! serialization of a cleaned tree: every `<` begins a tag (text and values hold `&lt;`; comments and
//! the elements whose text is not escaped are gone), and every value is in double quotes.

/// A start tag: its name and its attributes, the values still escaped.
pub(super) struct StartTag<'a> {
    pub name: &'a str,
    pub attributes: Vec<(&'a str, &'a str)>,
}

impl<'a> StartTag<'a> {
    pub fn value(&self, name: &str) -> Option<&'a str> {
        self.attributes
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| *v)
    }

    /// The tag again, `value` pushing each value in its escaped form.
    pub fn write(&self, out: &mut String, mut value: impl FnMut(&str, &str, &mut String)) {
        out.push('<');
        out.push_str(self.name);
        for (name, raw) in &self.attributes {
            out.push(' ');
            out.push_str(name);
            out.push_str("=\"");
            value(name, raw, out);
            out.push('"');
        }
        out.push('>');
    }
}

/// `html` with each start tag offered to `rewrite`: when it answers `true`, what it pushed stands in
/// place of the tag; everything else is copied as it is.
pub(super) fn rewrite_start_tags(
    html: &str,
    mut rewrite: impl FnMut(&StartTag<'_>, &mut String) -> bool,
) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(at) = rest.find('<') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let (tag, after) = rest.split_at(tag_len(rest));
        let taken = !tag.starts_with("</") && rewrite(&parse(tag), &mut out);
        if !taken {
            out.push_str(tag);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The length of the tag at the start of `html`: up to the first `>` outside quotes.
fn tag_len(html: &str) -> usize {
    let mut quoted = false;
    for (i, byte) in html.bytes().enumerate() {
        match byte {
            b'"' => quoted = !quoted,
            b'>' if !quoted => return i + 1,
            _ => {}
        }
    }
    html.len()
}

/// `<name a="v" b="w">` taken apart.
fn parse(tag: &str) -> StartTag<'_> {
    let inside = tag
        .strip_prefix('<')
        .and_then(|t| t.strip_suffix('>'))
        .unwrap_or_default();
    let (name, mut rest) = inside.split_at(inside.find(' ').unwrap_or(inside.len()));
    let mut attributes = Vec::new();
    while let Some((key, value)) = rest.trim_start().split_once("=\"") {
        let Some((value, after)) = value.split_once('"') else {
            break;
        };
        attributes.push((key, value));
        rest = after;
    }
    StartTag { name, attributes }
}

/// An attribute value of the serializer's back to its text: the five references it writes, once.
pub(super) fn unescape(value: &str) -> String {
    const REFERENCES: [(&str, char); 5] = [
        ("&amp;", '&'),
        ("&lt;", '<'),
        ("&gt;", '>'),
        ("&quot;", '"'),
        ("&nbsp;", '\u{a0}'),
    ];
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let (c, len) = REFERENCES
            .iter()
            .find(|(reference, _)| rest.starts_with(reference))
            .map_or(('&', 1), |(reference, c)| (*c, reference.len()));
        out.push(c);
        rest = &rest[len..];
    }
    out.push_str(rest);
    out
}

/// `text` as the serializer writes a text node.
pub(super) fn escape_text(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\u{a0}' => out.push_str("&nbsp;"),
            c => out.push(c),
        }
    }
}
