//! Tests of the web clip (task 364), against the leader's three data files, copied byte for byte into
//! `tests/fixtures/html-share/`.

use super::{clean, document, judge, read, shown_types, Clip, Refusal};
use crate::envelope::EnvelopeError;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::Value;

pub(crate) const ALLOW_LIST_JSON: &str =
    include_str!("../../tests/fixtures/html-share/allow-list.json");
pub(crate) const FRAGMENTS_JSON: &str =
    include_str!("../../tests/fixtures/html-share/fragments.json");
pub(crate) const VECTORS_JSON: &str = include_str!("../../tests/fixtures/html-share/vectors.json");
/// The file the code embeds (the release builds copy `src/` only, so it cannot sit under `tests/`).
const EMBEDDED_ALLOW_LIST: &str = include_str!("allow-list.json");
const DOCUMENT_JSON: &str = include_str!("clip-document.json");
fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

pub(crate) fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A container as the contract lays it out, written by hand (the CLI has no writer).
pub(crate) fn container(fragment: &[u8], images: &[&[u8]]) -> Vec<u8> {
    let mut out = b"NSC1".to_vec();
    out.extend_from_slice(&(fragment.len() as u32).to_be_bytes());
    out.extend_from_slice(&(images.len() as u16).to_be_bytes());
    for image in images {
        out.extend_from_slice(&(image.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(fragment);
    for image in images {
        out.extend_from_slice(image);
    }
    out
}

/// Whole headers, so that each has a size (contract section 5): one pixel each.
pub(crate) const PNG: &[u8] =
    b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01\x08\0\0\0\0\x3a\x7e\x9b\x55";
pub(crate) const JPEG: &[u8] =
    b"\xff\xd8\xff\xc0\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0\xff\xda\0\x08\x01\x01\0\0\x3f\0\xff\xd9";
pub(crate) const GIF: &[u8] = b"GIF89a\x01\0\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";

/// A vector's container: its bytes, or those of its recipe (checked against the recorded SHA-256).
pub(crate) fn container_of(case: &Value) -> Vec<u8> {
    if let Some(hex) = case["hex"].as_str() {
        return unhex(hex);
    }
    let recipe = &case["recipe"];
    let count = |part: &Value| part["count"].as_u64().unwrap() as usize;
    // A fragment is head, the fill repeated, tail, and where there is a "then", its fill and tail.
    let part = &recipe["fragment"];
    let mut fragment = part["head"].as_str().unwrap().to_owned();
    for run in [Some(part), part.get("then")].into_iter().flatten() {
        fragment += &run["fill"].as_str().unwrap().repeat(count(run));
        fragment += run["tail"].as_str().unwrap();
    }
    // Its images are so many of the bytes and then so many zeros, and the same again for a "then".
    let part = &recipe["images"];
    let mut kinds = Vec::new();
    for run in [Some(part), part.get("then")].into_iter().flatten() {
        let mut image = unhex(run["hex"].as_str().unwrap());
        image.resize(image.len() + run["zeros"].as_u64().unwrap_or(0) as usize, 0);
        kinds.push((image, count(run)));
    }
    let images: Vec<&[u8]> = kinds
        .iter()
        .flat_map(|(image, times)| std::iter::repeat_n(image.as_slice(), *times))
        .collect();
    let out = container(fragment.as_bytes(), &images);
    assert_eq!(
        out.len() as u64,
        case["containerBytes"].as_u64().unwrap(),
        "{}",
        case["name"]
    );
    assert_eq!(
        crate::crypto::sha256_bytes(&out),
        case["containerSha256"].as_str().unwrap(),
        "{}",
        case["name"]
    );
    out
}

// ── The data files ───────────────────────────────────────────────────────────

#[test]
fn the_copies_of_the_data_files_have_the_hashes_of_their_readme() {
    for (name, copy, hash) in [
        (
            "allow-list.json",
            ALLOW_LIST_JSON,
            "53ec8556de74681c3d4f723c0d605fcd50c48af12c8dd57c86dbd762ec0a54ce",
        ),
        (
            "fragments.json",
            FRAGMENTS_JSON,
            "46a1a82e041f507c9c287ac32781403af130d02351fa39e0ccb770b4da7a544c",
        ),
        (
            "vectors.json",
            VECTORS_JSON,
            "8f9d9f444283102695736cac80ce1314c100336e3a0bf0c6f4810ec217261f32",
        ),
        (
            "clip-document.json",
            DOCUMENT_JSON,
            "1f52c678f3acdc36d52c222395d8f4bc5a9789460afd1024de01533a6918e93b",
        ),
    ] {
        assert_eq!(crate::crypto::sha256_bytes(copy.as_bytes()), hash, "{name}");
    }
    assert_eq!(
        EMBEDDED_ALLOW_LIST, ALLOW_LIST_JSON,
        "the embedded copy is the same file"
    );
}

// ── A reader of the markup the cleaner writes, for the checks ────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token {
    Start(String, Vec<(String, String)>),
    End(String),
    Text(String),
}

fn decode(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let known = [
            ("&amp;", "&"),
            ("&lt;", "<"),
            ("&gt;", ">"),
            ("&quot;", "\""),
            ("&nbsp;", "\u{a0}"),
            ("&#39;", "'"),
        ];
        match known.iter().find(|(from, _)| rest.starts_with(from)) {
            Some((from, to)) => {
                out.push_str(to);
                rest = &rest[from.len()..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Split markup in the form a serializer writes (`<name a="v">`, `</name>`, text with no `<`).
/// Anything else (a comment, a doctype, an unquoted value) is an error, which a check counts
/// as outside the allow list.
pub(crate) fn tokens(html: &str) -> Result<Vec<Token>, String> {
    let mut out = Vec::new();
    let mut rest = html;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("</") {
            let end = after.find('>').ok_or("an end tag that does not end")?;
            out.push(Token::End(after[..end].to_owned()));
            rest = &after[end + 1..];
        } else if let Some(mut after) = rest.strip_prefix('<') {
            let end = after.find([' ', '>']).ok_or("a tag that does not end")?;
            let name = &after[..end];
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                return Err(format!("not a start tag: <{name}"));
            }
            after = &after[end..];
            let mut attributes = Vec::new();
            loop {
                after = after.trim_start_matches(' ');
                if let Some(next) = after.strip_prefix('>') {
                    rest = next;
                    break;
                }
                let eq = after
                    .find("=\"")
                    .ok_or_else(|| format!("an attribute with no quoted value in <{name}"))?;
                let key = &after[..eq];
                if key.is_empty() || key.contains([' ', '>', '<', '"', '\'', '/']) {
                    return Err(format!("a bad attribute name in <{name}"));
                }
                let value = &after[eq + 2..];
                let close = value.find('"').ok_or("a value that does not end")?;
                attributes.push((key.to_owned(), decode(&value[..close])));
                after = &value[close + 1..];
            }
            attributes.sort();
            out.push(Token::Start(name.to_owned(), attributes));
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            let text = decode(&rest[..end]);
            match out.last_mut() {
                Some(Token::Text(before)) => before.push_str(&text),
                _ => out.push(Token::Text(text)),
            }
            rest = &rest[end..];
        }
    }
    Ok(out)
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect()
}

/// Whether `value` is allowed by the rule of this name, read from the allow list.
fn value_is_allowed(list: &Value, rule: &str, value: &str, images: usize) -> bool {
    let params = &list["rules"][rule];
    match rule {
        "anyText" => true,
        "webUrl" => {
            value.chars().count() as u64 <= params["maxLength"].as_u64().unwrap()
                && !value.chars().any(|c| {
                    params["forbiddenCodePointRanges"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| {
                            (r[0].as_u64().unwrap()..=r[1].as_u64().unwrap())
                                .contains(&u64::from(u32::from(c)))
                        })
                })
                && strings(&params["schemes"])
                    .iter()
                    .any(|s| value.to_ascii_lowercase().starts_with(&format!("{s}://")))
                && url::Url::parse(value)
                    .is_ok_and(|u| u.username().is_empty() && u.password().is_none())
        }
        "imageRef" => value
            .strip_prefix(params["prefix"].as_str().unwrap())
            .is_some_and(|n| (0..images).any(|i| n == i.to_string())),
        "span" => (params["min"].as_u64().unwrap()..=params["max"].as_u64().unwrap())
            .any(|i| value == i.to_string()),
        other => panic!("a rule the checker does not know: {other}"),
    }
}

/// Everything in `tokens` that the allow list does not let through, for a clip of `images` images.
fn outside_the_list(found: &[Token], images: usize) -> Vec<String> {
    let list = json(ALLOW_LIST_JSON);
    let keep = strings(&list["elements"]["keep"]);
    let mut wrong = Vec::new();
    for token in found {
        match token {
            Token::Text(_) => {}
            Token::End(name) => {
                if !keep.contains(&name.as_str()) {
                    wrong.push(format!("</{name}>"));
                }
            }
            Token::Start(name, attributes) => {
                if !keep.contains(&name.as_str()) {
                    wrong.push(format!("<{name}>"));
                }
                for (key, value) in attributes {
                    let rule = list["attributes"][name.as_str()][key.as_str()].as_str();
                    if !rule.is_some_and(|rule| value_is_allowed(&list, rule, value, images)) {
                        wrong.push(format!("<{name} {key}={value:?}>"));
                    }
                }
                if name == "img" && !attributes.iter().any(|(k, _)| k == "src") {
                    wrong.push("<img> with no src".to_owned());
                }
            }
        }
    }
    wrong
}

fn fragments() -> Vec<(String, String, Option<String>)> {
    let file = json(FRAGMENTS_JSON);
    assert_eq!(file["compare"], "tree");
    assert_eq!(file["imageCount"], 3);
    let all: Vec<_> = file["fragments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["id"].as_str().unwrap().to_owned(),
                f["input"].as_str().unwrap().to_owned(),
                f["output"].as_str().map(str::to_owned),
            )
        })
        .collect();
    assert_eq!(all.len(), 144);
    all
}

// ── The container (contract section 3) ───────────────────────────────────────

#[test]
fn every_valid_vector_is_read_as_the_vector_says() {
    let vectors = json(VECTORS_JSON);
    let valid = vectors["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 82);
    for case in valid {
        let name = case["name"].as_str().unwrap();
        let bytes = container_of(case);
        let clip = read(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let expect = &case["expect"];
        assert_eq!(
            clip.images.len() as u64,
            expect["imageCount"].as_u64().unwrap(),
            "{name}"
        );
        match expect["fragment"].as_str() {
            Some(fragment) => assert_eq!(clip.fragment, fragment, "{name}"),
            None => {
                assert_eq!(
                    clip.fragment.len() as u64,
                    expect["fragmentBytes"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    crate::crypto::sha256_bytes(clip.fragment.as_bytes()),
                    expect["fragmentSha256"].as_str().unwrap(),
                    "{name}"
                );
            }
        }
        let types = shown_types(&clip.images);
        let each = &expect["eachImage"];
        for (i, image) in clip.images.iter().enumerate() {
            let want = if each.is_null() {
                &expect["images"][i]
            } else {
                each
            };
            assert_eq!(
                image.len() as u64,
                want["size"].as_u64().unwrap(),
                "{name} image {i}"
            );
            assert_eq!(
                crate::crypto::sha256_bytes(image),
                want["sha256"].as_str().unwrap(),
                "{name} image {i}"
            );
            assert_eq!(types[i], want["type"].as_str(), "{name} image {i}");
        }
        if let Some(cleaned) = expect["cleaned"].as_str() {
            let shown: Vec<bool> = types.iter().map(Option::is_some).collect();
            assert_eq!(
                tokens(&clean(clip.fragment, &shown)),
                tokens(cleaned),
                "{name}: cleaned"
            );
        }
    }
}

#[test]
fn every_broken_vector_is_refused_as_damaged() {
    let vectors = json(VECTORS_JSON);
    let broken = vectors["broken"].as_array().unwrap();
    assert_eq!(broken.len(), 93);
    for case in broken {
        let name = case["name"].as_str().unwrap();
        assert_eq!(
            read(&container_of(case)).map(|_| ()),
            Err(EnvelopeError::Damaged),
            "{name}"
        );
    }
}

/// A container that ends inside one of its two counts is cut short, not read as a shorter one.
#[test]
fn a_container_that_ends_inside_its_fragment_length_is_refused_as_cut_short() {
    for bytes in [&b"NSC1"[..], b"NSC1\0\0\0"] {
        assert_eq!(
            judge(bytes).map(|_| ()),
            Err(Refusal::Truncated),
            "{bytes:?}"
        );
        assert_eq!(
            read(bytes).map(|_| ()),
            Err(EnvelopeError::Damaged),
            "{bytes:?}"
        );
    }
}

/// A signature the list gives in other than hexadecimal ends the reading of the list: read as fewer
/// bytes, it would match images it does not name.
#[test]
fn an_allow_list_whose_signature_is_not_hexadecimal_is_not_read() {
    let with = |hex: Value| {
        let mut list = json(ALLOW_LIST_JSON);
        list["imageTypes"][0]["anyOf"][0][0]["hex"] = hex;
        serde_json::from_value::<super::list::AllowList>(list).map(|_| ())
    };
    assert!(with("89504e47".into()).is_ok());
    for bad in ["zz", "895"] {
        assert_eq!(
            with(bad.into()).unwrap_err().to_string(),
            "not hex",
            "{bad}"
        );
    }
    assert!(with(89.into()).is_err(), "a number is no string of digits");
}

#[test]
fn the_formatting_pattern_counts_any_case_and_every_separator_the_list_names() {
    let refused = |one: &str, n: usize| {
        judge(&container(one.repeat(n).as_bytes(), &[]))
            .map(|_| ())
            .map_err(Refusal::code)
    };
    for one in [
        "<B x>",
        "<fOnT\tx>",
        "<strong\nx>",
        "<em/x>",
        "<tt\rx>",
        "<u\u{c}x>",
        "<nobr >",
    ] {
        // None of these is in the form: at the number the form says so, past it the count does first.
        assert_eq!(refused(one, 10), Err("fragment_form"), "{one:?}");
        assert_eq!(refused(one, 11), Err("formatting_tags"), "{one:?}");
    }
    // Not a formatting start tag with an attribute: not counted, however many.
    for one in [
        "<b>",
        "<blockquote x>",
        "<br x>",
        "</b x>",
        "< b x>",
        "<ſ x>",
    ] {
        assert_eq!(refused(one, 11), Err("fragment_form"), "{one:?}");
    }
    assert_eq!(refused("<b></b>", 11), Ok(()));
}

/// Review 359, M2: the inputs that kept a cleaner busy or ran it out of memory are refused by the
/// reader, so nothing parses them.
#[test]
fn the_inputs_of_review_359_that_exhaust_a_parser_are_refused_before_parsing() {
    for (n, m) in [(500, 500), (1000, 1000), (4000, 4000), (24_500, 24_500)] {
        let fragment = format!("<p>{}{}", "<b x=i>".repeat(n), "<p>x".repeat(m));
        assert_eq!(
            read(&container(fragment.as_bytes(), &[])).map(|_| ()),
            Err(EnvelopeError::Damaged),
            "{n} and {m}"
        );
    }
}

// ── Images shown more than once (contract section 5) ─────────────────────────

/// A PNG of exactly 1 MiB: named 16 times it is the most a fragment may show.
pub(crate) fn mib_png() -> Vec<u8> {
    let mut image = PNG.to_vec();
    image.resize(1024 * 1024, 0);
    image
}

fn reads(images: &[&[u8]], fragment: &str) -> bool {
    match read(&container(fragment.as_bytes(), images)) {
        Ok(_) => true,
        Err(e) => {
            assert_eq!(e, EnvelopeError::Damaged);
            false
        }
    }
}

#[test]
fn the_images_a_fragment_shows_are_summed_over_every_place_and_16_mib_is_the_most() {
    let mib = mib_png();
    let svg = {
        let mut image = b"<svg".to_vec();
        image.resize(1024 * 1024, b' ');
        image
    };
    let one = r#"<img src="image:0">"#;
    assert!(reads(&[&mib], &one.repeat(16)));
    assert!(!reads(&[&mib], &one.repeat(17)));
    assert!(!reads(&[&mib], &one.repeat(1_000)));
    // Whatever the image's type: this one is never shown.
    assert!(!reads(&[&svg], &one.repeat(17)));
    // Over all images together, to the byte.
    let two = format!("{}{}", one.repeat(8), r#"<img src="image:1">"#.repeat(8));
    assert!(reads(&[&mib, &mib], &two));
    let over = format!(r#"{two}<img src="image:2">"#);
    assert!(!reads(&[&mib, &mib, b"x"], &over));
}

/// The refusal costs the reader no time and no copy of the image, however many places name it.
#[test]
fn a_clip_that_names_its_image_too_often_is_refused_by_the_reader_within_a_second() {
    let mib = mib_png();
    for names in [17, 1_000, 49_999] {
        let bytes = container(r#"<img src="image:0">"#.repeat(names).as_bytes(), &[&mib]);
        let started = std::time::Instant::now();
        assert_eq!(
            read(&bytes).map(|_| ()),
            Err(EnvelopeError::Damaged),
            "{names}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{names}: {:?}",
            started.elapsed()
        );
    }
}

/// Text that is not in the form is refused in one pass, whatever it holds: comments, tags that never
/// end, quotes that never close.
#[test]
fn the_count_of_images_shown_is_one_pass_over_any_fragment() {
    let mib = mib_png();
    for fragment in [
        "<!---->".repeat(49_999) + &"x".repeat(600_000),
        "<!-- ".repeat(49_999) + &"-".repeat(600_000),
        "<!x".repeat(49_999) + &"x".repeat(600_000),
        "<p a ".repeat(49_999) + &"x ".repeat(300_000),
        "<p a='".repeat(49_999) + &"x".repeat(600_000),
    ] {
        let bytes = container(fragment.as_bytes(), &[&mib]);
        let started = std::time::Instant::now();
        assert_eq!(
            judge(&bytes).map(|_| ()),
            Err(Refusal::FragmentForm),
            "{}",
            &fragment[..20]
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{}: {:?}",
            &fragment[..20],
            started.elapsed()
        );
    }
}

/// Whether the cleaned fragment holds an `img` of image 0 (not merely text that quotes one).
fn shows_image_0(fragment: &str) -> bool {
    let image = ("src".to_owned(), "image:0".to_owned());
    tokens(&clean(fragment, &[true]))
        .unwrap()
        .iter()
        .any(|t| matches!(t, Token::Start(name, attributes) if name == "img" && attributes.contains(&image)))
}

/// What a parser does not read as an `img` naming that image is not counted, and the cleaner shows
/// that it does not. Most such spellings are out of the form, which refuses them before any count.
#[test]
fn only_an_img_whose_src_is_image_n_below_the_count_is_counted() {
    let mib = mib_png();
    for one in [
        r#"<img src="image:1">"#,
        r#"<img src="image:99999999999999999999">"#,
        r#"<img alt="image:0">"#,
        r#"<img alt="<img src=image:0>">"#,
        r#"&lt;img src="image:0">"#,
    ] {
        assert!(reads(&[&mib], &one.repeat(40)), "{one}");
        assert!(!shows_image_0(one), "{one}: the cleaner shows it");
    }
    for one in [
        r#"<img src="image:00">"#,
        r#"<img src="image:01">"#,
        r#"<img src="image:0x">"#,
        r#"<img src=" image:0">"#,
        r#"<img src="IMAGE:0">"#,
        r#"<img alt='<img src="image:0">'>"#,
        r#"<img data-src="image:0">"#,
        r#"<img src="x" src="image:0">"#,
        r#"<p src="image:0">"#,
        r#"<imgx src="image:0">"#,
        r#"</img src="image:0">"#,
        r#"<!-- <img src="image:0"> -->"#,
        r#"<!-- - -- <img src="image:0"> --!>"#,
    ] {
        assert_eq!(
            refusal(&mib, one),
            Some(Refusal::FragmentForm),
            "{one}: out of the form"
        );
        assert!(!shows_image_0(one), "{one}: the cleaner shows it");
    }
}

fn refusal(image: &[u8], fragment: &str) -> Option<Refusal> {
    judge(&container(fragment.as_bytes(), &[image])).err()
}

/// Every other spelling a parser reads as that `img` is out of the form: a cleaner writes one way, so
/// the count on the raw text and a parser name the same images.
#[test]
fn a_spelling_the_parser_reads_as_an_img_of_that_image_but_no_cleaner_writes_is_refused() {
    let mib = mib_png();
    for one in [
        r#"<img src=image:0>"#,
        r#"<IMG SRC='image:0'>"#,
        "<img\n\tsrc = \"image:0\">",
        r#"<img/src="image:0"/>"#,
        r#"<img alt=">" title='<' src="image:0">"#,
        r#"<img src="image:&#48;">"#,
        r#"<img src="&#x69;mage&colon;0">"#,
        r#"<image src="image:0">"#,
        r#"<!--><img src="image:0">"#,
        r#"<!--x--!><img src="image:0">"#,
        r#"<!x><img src="image:0">"#,
        r#"</p a=">"><img src="image:0">"#,
    ] {
        assert_eq!(refusal(&mib, one), Some(Refusal::FragmentForm), "{one}");
        assert!(shows_image_0(one), "{one}: the cleaner does not show it");
    }
}

/// Markup a parser reads otherwise than a count of the raw text does: `style` ends first, so the `img`
/// is real although it stands in what looks like a comment. The form refuses it; the count at each
/// embed would too, and embeds no more than the limit on the way.
#[test]
fn an_img_hidden_from_the_raw_count_is_counted_where_it_is_embedded() {
    let mib = mib_png();
    let one = r#"<style><!--</style><img src="image:0">-->"#;
    let (sixteen, more) = (one.repeat(16), one.repeat(17));
    assert_eq!(refusal(&mib, &sixteen), Some(Refusal::FragmentForm));
    let saved = document(&Clip {
        fragment: &sixteen,
        images: vec![&mib],
    });
    assert_eq!(saved.unwrap().matches("data:image/png").count(), 16);
    let refused = document(&Clip {
        fragment: &more,
        images: vec![&mib],
    });
    assert_eq!(refused.map(|_| ()), Err(EnvelopeError::Damaged));
    // Task 364's review, n4 (row 223): to the byte, from above.
    let fifteen_and_more = |more: usize| {
        let larger = {
            let mut image = mib_png();
            image.resize(image.len() + more, 0);
            image
        };
        let fragment = format!("{}{}", one.repeat(15), one.replace("image:0", "image:1"));
        document(&Clip {
            fragment: &fragment,
            images: vec![&mib, &larger],
        })
        .map(|_| ())
    };
    assert_eq!(fifteen_and_more(0), Ok(()));
    assert_eq!(fifteen_and_more(1), Err(EnvelopeError::Damaged));
}

/// Task 364 review, m1: an image of no known type is turned into its text, never left as an `img` with an
/// empty address.
#[test]
fn an_image_of_no_known_type_leaves_its_text_and_no_img() {
    let file = document(&Clip {
        fragment: r#"<img src="image:0" alt="gone">"#,
        images: vec![b"<svg onload=x()>"],
    })
    .unwrap();
    assert_eq!(body_of(&file), "gone");
}

// ── The cleaner (contract section 4) ─────────────────────────────────────────

#[test]
fn every_fragment_comes_out_inside_the_allow_list_and_equal_to_its_output() {
    let mut wrong = Vec::new();
    let mut compared = 0;
    for (id, input, output) in fragments() {
        let cleaned = clean(&input, &[true; 3]);
        match tokens(&cleaned) {
            Err(e) => wrong.push(format!("{id}: {e}")),
            Ok(found) => {
                let outside = outside_the_list(&found, 3);
                if !outside.is_empty() {
                    wrong.push(format!(
                        "{id}: outside the list: {}",
                        outside[..outside.len().min(3)].join(", ")
                    ));
                }
                if let Some(output) = &output {
                    compared += 1;
                    if Ok(found) != tokens(output) {
                        wrong.push(format!("{id}: not the tree of `output`"));
                    }
                }
            }
        }
    }
    assert!(compared > 0);
    assert!(
        wrong.is_empty(),
        "{} findings over 144 fragments:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn an_image_is_shown_only_when_its_number_is_one_of_the_shown_images() {
    let input =
        r#"<img src="image:0" alt="a"><img src="image:1" alt="b"><img src="image:2" alt="c">"#;
    assert_eq!(
        tokens(&clean(input, &[false, true])),
        tokens(r#"a<img src="image:1" alt="b">c"#)
    );
}

#[test]
fn the_text_of_a_removed_image_is_decoded_once_and_escaped_once() {
    for (input, want) in [
        (
            r#"<img alt="&amp;lt;b&amp;gt; &quot;q&quot; &amp;amp; &lt;i&gt;">"#,
            r#"&amp;lt;b&amp;gt; "q" &amp;amp; &lt;i&gt;"#,
        ),
        (r#"<img alt='a > b "> c'>x"#, r#"a &gt; b "&gt; cx"#),
        ("<img alt=\"a&nbsp;b\">", "a&nbsp;b"),
        (r#"<img title="alt=&quot;no&quot;" src="x">z"#, "z"),
        (r#"<p><img alt="">y</p>"#, "<p>y</p>"),
    ] {
        assert_eq!(clean(input, &[]), want, "{input}");
    }
}

/// The list states some rules as yes-or-no parts. The cleaner does them without reading them, so the
/// list must still say what it does; and the second pass handles a void element only.
#[test]
fn the_yes_or_no_parts_of_the_embedded_list_are_those_the_code_does() {
    let list = json(EMBEDDED_ALLOW_LIST);
    let rules = &list["rules"];
    assert_eq!(rules["webUrl"]["schemeAnyCase"], true);
    assert_eq!(rules["webUrl"]["lengthUnit"], "codePoints");
    assert_eq!(rules["webUrl"]["mustParseAsWhatwgUrl"], true);
    assert_eq!(rules["webUrl"]["userNameOrPassword"], false);
    assert_eq!(rules["imageRef"]["number"], "decimal");
    assert_eq!(rules["imageRef"]["leadingZeros"], false);
    assert_eq!(rules["imageRef"]["belowImageCount"], true);
    assert_eq!(rules["imageRef"]["imageTypeMustBeKnown"], true);
    assert_eq!(rules["span"]["digitsOnly"], true);
    assert_eq!(rules["span"]["leadingZeros"], false);
    assert_eq!(list["limits"]["formattingTagPatternCase"], "asciiAnyCase");
    let required = list["requiredAttributes"].as_object().unwrap();
    assert_eq!(required.keys().collect::<Vec<_>>(), ["img"]);
    assert_eq!(required["img"]["otherwise"], "removeElementAndKeepText");
}

/// The serializer writes `>` in a value as `&gt;` today; one that did not must not end a tag there.
#[test]
fn a_tag_ends_at_the_first_gt_outside_quotes() {
    let rewritten = super::markup::rewrite_start_tags(r#"<img alt="a > b <c>">x"#, |tag, out| {
        out.push_str(tag.value("alt").unwrap());
        true
    });
    assert_eq!(rewritten, "a > b <c>x");
}

/// Markup cut off inside a tag (the cleaner writes none): nothing of it is lost, and a value whose
/// quote never closes is not read as an attribute.
#[test]
fn a_tag_that_never_ends_is_copied_as_it_is_and_its_open_value_is_no_attribute() {
    for (cut, alt) in [
        (r#"x<img alt="whole" title="open>"#, Some("whole")),
        (r#"x<img alt="whole" title="open"#, None),
    ] {
        let mut found = Vec::new();
        let rewritten = super::markup::rewrite_start_tags(cut, |tag, _| {
            found.push((
                tag.value("alt").map(str::to_owned),
                tag.value("title").is_some(),
            ));
            false
        });
        assert_eq!(rewritten, cut);
        assert_eq!(found, [(alt.map(str::to_owned), false)], "{cut}");
    }
}

// ── The writer's time (review 374, finding 2) ────────────────────────────────

/// The writer of `html5ever` looks from every `&` and every character from U+0080 to U+00BF for the
/// next `<` or `>` through all the text left, so a megabyte of them took 13 s. Each text comes out
/// whole, and in a time that grows with its length.
#[test]
fn a_text_of_nothing_but_what_the_writer_escapes_comes_out_whole_and_quickly() {
    // Unoptimised, the old writer takes 35 to 70 s over 200 KB; this bound leaves a slow machine room.
    let (size, bound) = if cfg!(debug_assertions) {
        (200_000, 10)
    } else {
        (1_000_000, 2)
    };
    let mut cases = Vec::new();
    for (part, written) in [
        ("&", "&amp;"),
        ("&a", "&amp;a"),
        ("\u{a0}", "&nbsp;"),
        ("\u{b7}", "\u{b7}"),
    ] {
        let times = size / part.len();
        let (text, out) = (part.repeat(times), written.repeat(times));
        cases.push((format!("<p>{text}</p>"), format!("<p>{out}</p>")));
        cases.push((
            format!(r#"<a title="{text}">x</a>"#),
            format!(r#"<a title="{out}">x</a>"#),
        ));
    }
    // A `"` in a text does not stop the writer.
    let part = "&".repeat(4_000) + "\"";
    let times = size / part.len();
    cases.push((
        format!("<p>{}</p>", part.repeat(times)),
        format!("<p>{}</p>", ("&amp;".repeat(4_000) + "\"").repeat(times)),
    ));
    // A parser joins texts from places far apart: each `li` closes the one before, so every end tag
    // but one is ignored and the texts between them are one.
    let (items, each) = (500, (size / 500).min(4_000));
    let ampersands = "&".repeat(each);
    cases.push((
        format!(
            "<ul>{}{}</ul>",
            "<li>".repeat(items),
            format!("{ampersands}</li>").repeat(items)
        ),
        format!(
            "<ul>{}<li>{}</li>{}</ul>",
            "<li></li>".repeat(items - 1),
            "&amp;".repeat(each),
            "&amp;".repeat(each * (items - 1))
        ),
    ));
    for (fragment, want) in cases {
        let started = std::time::Instant::now();
        let cleaned = clean(&fragment, &[]);
        let took = started.elapsed();
        let name: String = fragment.chars().take(24).collect();
        assert!(
            took < std::time::Duration::from_secs(bound),
            "{name:?}: {took:?}"
        );
        assert!(
            cleaned == want,
            "{name:?}: {} bytes, not {}",
            cleaned.len(),
            want.len()
        );
    }
}

/// What the writer alone would save, with nothing put in for its time.
fn written_as_the_writer_alone_does(fragment: &str, shown: &[bool]) -> String {
    super::clean::written_alone(fragment, shown)
}

/// The vectors (a recipe's runs cut to 200), the given outputs, the harmless fragments and seeded
/// fragments thick with references, `pre` and nesting the parser rearranges: the same file, byte for
/// byte, as the writer alone writes.
#[test]
fn what_is_saved_is_byte_for_byte_what_the_writer_alone_writes() {
    let mut fragments: Vec<String> = Vec::new();
    let vectors = json(VECTORS_JSON);
    for case in vectors["valid"].as_array().unwrap() {
        match case["recipe"].get("fragment") {
            None => fragments.push(read(&container_of(case)).unwrap().fragment.to_owned()),
            Some(part) => {
                let mut fragment = part["head"].as_str().unwrap().to_owned();
                for run in [Some(part), part.get("then")].into_iter().flatten() {
                    let times = run["count"].as_u64().unwrap().min(200) as usize;
                    fragment += &run["fill"].as_str().unwrap().repeat(times);
                    fragment += run["tail"].as_str().unwrap();
                }
                fragments.push(fragment);
            }
        }
    }
    let file = json(FRAGMENTS_JSON);
    for case in file["fragments"].as_array().unwrap() {
        fragments.extend(case["output"].as_str().map(str::to_owned));
        if case["kind"] == "harmless" {
            fragments.push(case["input"].as_str().unwrap().to_owned());
        }
    }
    // A line feed that a reference writes first in a `pre` is dropped, also after other references.
    for first in ["&#10;", "&#xa;", "&NewLine;", "&amp;", "&", "\u{a0}", "\n"] {
        fragments.push(format!("<pre>{first}&#10;x&amp;</pre>"));
        fragments.push(format!("<pre><code>{first}x</code></pre>"));
    }
    // A `>` or a `<` inside a value ends and begins no tag.
    for in_value in [">", "<"] {
        fragments.push(format!(
            r#"<a title="{in_value}"></a><pre>&#10;x</pre><a title="{in_value}" href="https://e.test/?&">y</a>"#
        ));
    }
    let bits = [
        "&", "&amp;", "&lt;", "&gt;", "&quot;", "&nbsp;", "&#10;", "&#13;", "&#60;", "&#38;",
        "&amp", "&ampx", "&amp=", "&#", "&#x", "&notin", "&copy=", ";", "#", "=", "a", " ", "\n",
        "\r", ">", "\u{a0}", "\u{b7}", "\u{85}", "é",
    ];
    let names = ["p", "pre", "li", "a", "b", "h1", "h2", "code", "blockquote"];
    let mut next = 374u64;
    let mut below = |bound: usize| {
        next = next.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (next >> 33) as usize % bound
    };
    for _ in 0..2_000 {
        let mut fragment = String::new();
        let mut open = Vec::new();
        for _ in 0..2 + below(30) {
            match below(6) {
                0 => {
                    let name = names[below(names.len())];
                    fragment += &format!("<{name}>");
                    open.push(name);
                }
                1 => fragment += &open.pop().map_or(String::new(), |n| format!("</{n}>")),
                2 => {
                    let value = format!("{}{}", bits[below(bits.len())], bits[below(bits.len())]);
                    fragment +=
                        &format!(r#"<a title="{value}" href="https://e.test/{value}"></a>"#);
                    fragment += &format!(r#"<img alt="{value}" src="image:0">"#);
                }
                _ => fragment += bits[below(bits.len())],
            }
        }
        while let Some(name) = open.pop() {
            fragment += &format!("</{name}>");
        }
        fragments.push(fragment);
    }
    for fragment in &fragments {
        for shown in [[true], [false]] {
            assert_eq!(
                clean(fragment, &shown),
                written_as_the_writer_alone_does(fragment, &shown),
                "{:?}",
                fragment.chars().take(200).collect::<String>()
            );
        }
    }
}

/// An address is judged as the clip writes it, whole: nothing is put into it, so one at the limit of
/// its length is kept and one past it is not.
#[test]
fn an_address_with_ampersands_is_judged_and_written_as_before() {
    let most = json(ALLOW_LIST_JSON)["rules"]["webUrl"]["maxLength"]
        .as_u64()
        .unwrap() as usize;
    let start = "https://example.test/?";
    for part in ["&", "\u{b7}"] {
        let address = start.to_owned() + &part.repeat(most - start.len());
        let out = address.replace('&', "&amp;");
        assert_eq!(
            clean(&format!(r#"<a href="{address}">x</a>"#), &[]),
            format!(r#"<a href="{out}">x</a>"#)
        );
        assert_eq!(
            clean(&format!(r#"<a href="{address}{part}">x</a>"#), &[]),
            "<a>x</a>"
        );
    }
}

/// The one difference: a clip that itself writes a less-than sign and U+FDD0, a noncharacter, side by
/// side loses the two.
#[test]
fn a_less_than_sign_beside_the_noncharacter_u_fdd0_is_lost() {
    assert_eq!(
        clean("<p>a&lt;\u{fdd0}b \u{fdd0}</p>", &[]),
        "<p>ab \u{fdd0}</p>"
    );
}

// ── The saved file (contract section 6) ──────────────────────────────────────

/// The head and the tail as the data file gives them, the two placeholders filled.
pub(crate) fn fixed_parts() -> (String, String) {
    let parts = json(DOCUMENT_JSON);
    let head = parts["head"].as_str().unwrap();
    assert_eq!(
        (
            head.matches("{policy}").count(),
            head.matches("{style}").count()
        ),
        (1, 1)
    );
    let head = head
        .replace("{policy}", parts["policy"].as_str().unwrap())
        .replace("{style}", parts["style"].as_str().unwrap());
    (head, parts["tail"].as_str().unwrap().to_owned())
}

#[test]
fn the_fixed_head_allows_no_script_no_request_and_no_form_and_our_one_style_by_its_hash() {
    let parts = json(DOCUMENT_JSON);
    let style = parts["style"].as_str().unwrap();
    let hash = {
        use sha2::Digest;
        B64.encode(sha2::Sha256::digest(style.as_bytes()))
    };
    let policy = format!("default-src 'none'; img-src data:; style-src 'sha256-{hash}'; form-action 'none'; base-uri 'none'");
    assert_eq!(parts["policy"].as_str().unwrap(), policy);
    let (head, tail) = fixed_parts();
    assert!(head.contains(&format!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{policy}\">"
    )));
    assert!(head.contains("<meta name=\"referrer\" content=\"no-referrer\">"));
    assert!(head.contains(&format!("<style>{style}</style>")));
    assert!(
        head.find("Content-Security-Policy").unwrap() < head.find("<style>").unwrap(),
        "the policy comes before what it governs"
    );
    assert!(
        style.contains("overflow-x:auto")
            && style.contains("max-width:100%")
            && style.contains("color-scheme:light")
    );
    for outside in ["url(", "@import", "://", "<script", "refresh", "<link"] {
        assert!(
            !head.contains(outside) && !tail.contains(outside),
            "{outside}"
        );
    }
}

/// What the file holds between the head and the tail: the fragment of the file, and no more.
pub(crate) fn body_of(file: &str) -> &str {
    let (head, tail) = fixed_parts();
    file.strip_prefix(head.as_str())
        .and_then(|rest| rest.strip_suffix(tail.as_str()))
        .expect("the fixed head and tail")
}

#[test]
fn the_saved_file_of_every_fragment_holds_the_policy_and_names_no_address_outside_a_link() {
    let images: [&[u8]; 3] = [PNG, JPEG, GIF];
    let embedded: Vec<String> = images
        .iter()
        .zip(["png", "jpeg", "gif"])
        .map(|(i, t)| format!("data:image/{t};base64,{}", B64.encode(i)))
        .collect();
    let mut times_embedded = [0; 3];
    for (id, input, _) in fragments() {
        let file = document(&Clip {
            fragment: &input,
            images: images.to_vec(),
        })
        .unwrap();
        let body = body_of(&file);
        // Put back what the file may add, so that what is left is held to the allow list.
        let mut found = tokens(body).unwrap_or_else(|e| panic!("{id}: {e}"));
        for token in &mut found {
            let Token::Start(name, attributes) = token else {
                continue;
            };
            if name == "a" {
                let rel = attributes
                    .iter()
                    .position(|(k, _)| k == "rel")
                    .unwrap_or_else(|| panic!("{id}: a link with no rel"));
                assert_eq!(attributes.remove(rel).1, "noopener noreferrer", "{id}");
            }
            if name == "img" {
                let src = &mut attributes
                    .iter_mut()
                    .find(|(k, _)| k == "src")
                    .unwrap_or_else(|| panic!("{id}: an image with no src"))
                    .1;
                let n = embedded
                    .iter()
                    .position(|e| e == src)
                    .unwrap_or_else(|| panic!("{id}: an image that is not embedded: {src:.60}"));
                times_embedded[n] += 1;
                *src = format!("image:{n}");
            }
        }
        let outside = outside_the_list(&found, 3);
        assert!(outside.is_empty(), "{id}: {outside:?}");
    }
    assert!(
        times_embedded.iter().all(|&times| times > 0),
        "{times_embedded:?}"
    );
}

#[test]
fn a_link_of_the_clip_gets_our_rel_and_no_attribute_of_its_own() {
    let input = r#"<a href="https://example.test/" rel="opener" target="_top" referrerpolicy="unsafe-url" ping="https://example.test/p">x</a><a>y</a>"#;
    assert_eq!(
        body_of(
            &document(&Clip {
                fragment: input,
                images: Vec::new()
            })
            .unwrap()
        ),
        r#"<a href="https://example.test/" rel="noopener noreferrer">x</a><a rel="noopener noreferrer">y</a>"#
    );
}

#[test]
fn text_that_looks_like_an_image_or_a_link_is_left_as_text_in_the_saved_file() {
    let input = r#"<p title="&lt;a href=&quot;x&quot;&gt; src=&quot;image:0&quot;">&lt;a&gt;&lt;img src="image:0"&gt;</p>"#;
    let file = document(&Clip {
        fragment: input,
        images: vec![PNG],
    })
    .unwrap();
    assert!(!body_of(&file).contains("data:image"), "{}", body_of(&file));
    assert!(!body_of(&file).contains("noopener"), "{}", body_of(&file));
}

// ── Helpers for the flow tests ───────────────────────────────────────────────

/// The plaintext of an `html` share: the `NSH1` header as for a text share, then the container.
pub(crate) fn html_plaintext(share_id: &str, body: &[u8]) -> Vec<u8> {
    let header = format!(r#"{{"contentType":"html","shareId":"{share_id}"}}"#);
    let mut out = b"NSH1".to_vec();
    out.extend_from_slice(&(header.len() as u16).to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body);
    out
}

/// The bodies of the `open` requests a fake core saw, in order.
pub(crate) async fn open_bodies(server: &wiremock::MockServer) -> Vec<Value> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().ends_with("/open"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

/// A one-time `html` share holding `body`: `access`, then `open` as the contract has it: a right
/// proof without `accepts: ["html"]` is a 409, with it the share; a wrong proof is a 401.
pub(crate) async fn html_core(share_id: &str, password: &str, body: &[u8]) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let server = MockServer::start().await;
    let proof = crate::share_proof::create_share_proof(password);
    let access = serde_json::json!({
        "shareId": share_id, "expiresAt": null, "oneTimeRead": true,
        "proofMetadata": serde_json::to_value(&proof.proof_metadata).unwrap()
    });
    Mock::given(method("GET"))
        .and(path(format!("/shares/{share_id}/access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(access))
        .mount(&server)
        .await;
    let sealed = crate::crypto::encrypt_bytes(&html_plaintext(share_id, body), password);
    let m = &sealed.encryption_metadata;
    let opened = serde_json::json!({
        "encryptedPayload": sealed.encrypted_payload,
        "encryptionMetadata": {"algorithm": m.algorithm, "kdf": m.kdf, "iterations": m.iterations, "salt": m.salt, "iv": m.iv},
        "contentType": "html", "oneTimeRead": true,
    });
    Mock::given(method("POST"))
        .and(path(format!("/shares/{share_id}/open")))
        .respond_with(move |r: &Request| {
            let sent: Value = serde_json::from_slice(&r.body).unwrap();
            if sent["proof"] != proof.password_proof.as_str() {
                ResponseTemplate::new(401).set_body_json(
                    serde_json::json!({"code": "wrong_password", "retryAfterSeconds": 5}),
                )
            } else if sent["accepts"] == serde_json::json!(["html"]) {
                ResponseTemplate::new(200).set_body_json(opened.clone())
            } else {
                ResponseTemplate::new(409).set_body_json(
                    serde_json::json!({"code": "type_not_accepted", "contentType": "html"}),
                )
            }
        })
        .mount(&server)
        .await;
    server
}
