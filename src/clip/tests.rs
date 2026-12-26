//! Tests of the web clip (task 364), against the leader's three data files, copied byte for byte into
//! `tests/fixtures/html-share/`.

use super::{clean, image_type, read};
use crate::envelope::EnvelopeError;
use serde_json::Value;

pub(crate) const ALLOW_LIST_JSON: &str = include_str!("../../tests/fixtures/html-share/allow-list.json");
pub(crate) const FRAGMENTS_JSON: &str = include_str!("../../tests/fixtures/html-share/fragments.json");
pub(crate) const VECTORS_JSON: &str = include_str!("../../tests/fixtures/html-share/vectors.json");
/// The file the code embeds (the release builds copy `src/` only, so it cannot sit under `tests/`).
const EMBEDDED_ALLOW_LIST: &str = include_str!("allow-list.json");
fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

pub(crate) fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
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

pub(crate) const PNG: &[u8] = b"\x89PNG\r\n\x1a\n-png-";

/// A vector's container: its bytes, or those of its recipe (checked against the recorded SHA-256).
pub(crate) fn container_of(case: &Value) -> Vec<u8> {
    if let Some(hex) = case["hex"].as_str() {
        return unhex(hex);
    }
    let recipe = &case["recipe"];
    let part = &recipe["fragment"];
    let fragment = format!(
        "{}{}{}",
        part["head"].as_str().unwrap(),
        part["fill"].as_str().unwrap().repeat(part["count"].as_u64().unwrap() as usize),
        part["tail"].as_str().unwrap()
    );
    let image = unhex(recipe["images"]["hex"].as_str().unwrap());
    let images = vec![image.as_slice(); recipe["images"]["count"].as_u64().unwrap() as usize];
    let out = container(fragment.as_bytes(), &images);
    assert_eq!(out.len() as u64, case["containerBytes"].as_u64().unwrap(), "{}", case["name"]);
    assert_eq!(crate::crypto::sha256_bytes(&out), case["containerSha256"].as_str().unwrap(), "{}", case["name"]);
    out
}

// ── The data files ───────────────────────────────────────────────────────────

#[test]
fn the_copies_of_the_data_files_have_the_hashes_of_their_readme() {
    for (name, copy, hash) in [
        ("allow-list.json", ALLOW_LIST_JSON, "5e3e44e620819101388527c02853ceb7ce612dc40e65a46e211234c659f75082"),
        ("fragments.json", FRAGMENTS_JSON, "46a1a82e041f507c9c287ac32781403af130d02351fa39e0ccb770b4da7a544c"),
        ("vectors.json", VECTORS_JSON, "0a65ff168a3dbaee380e33f776f4975185389e99b40999375410c3af925465da"),
    ] {
        assert_eq!(crate::crypto::sha256_bytes(copy.as_bytes()), hash, "{name}");
    }
    assert_eq!(EMBEDDED_ALLOW_LIST, ALLOW_LIST_JSON, "the embedded copy is the same file");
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
        let known = [("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&nbsp;", "\u{a0}"), ("&#39;", "'")];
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
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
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
                let eq = after.find("=\"").ok_or_else(|| format!("an attribute with no quoted value in <{name}"))?;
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
    value.as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect()
}

/// Whether `value` is allowed by the rule of this name, read from the allow list.
fn value_is_allowed(list: &Value, rule: &str, value: &str, images: usize) -> bool {
    let params = &list["rules"][rule];
    match rule {
        "anyText" => true,
        "webUrl" => {
            value.chars().count() as u64 <= params["maxLength"].as_u64().unwrap()
                && !value.chars().any(|c| {
                    params["forbiddenCodePointRanges"].as_array().unwrap().iter().any(|r| {
                        (r[0].as_u64().unwrap()..=r[1].as_u64().unwrap()).contains(&u64::from(u32::from(c)))
                    })
                })
                && strings(&params["schemes"]).iter().any(|s| value.to_ascii_lowercase().starts_with(&format!("{s}://")))
                && url::Url::parse(value).is_ok_and(|u| u.username().is_empty() && u.password().is_none())
        }
        "imageRef" => value
            .strip_prefix(params["prefix"].as_str().unwrap())
            .is_some_and(|n| (0..images).any(|i| n == i.to_string())),
        "span" => (params["min"].as_u64().unwrap()..=params["max"].as_u64().unwrap()).any(|i| value == i.to_string()),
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
    assert_eq!(valid.len(), 14);
    for case in valid {
        let name = case["name"].as_str().unwrap();
        let bytes = container_of(case);
        let clip = read(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let expect = &case["expect"];
        assert_eq!(clip.images.len() as u64, expect["imageCount"].as_u64().unwrap(), "{name}");
        match expect["fragment"].as_str() {
            Some(fragment) => assert_eq!(clip.fragment, fragment, "{name}"),
            None => {
                assert_eq!(clip.fragment.len() as u64, expect["fragmentBytes"].as_u64().unwrap(), "{name}");
                assert_eq!(crate::crypto::sha256_bytes(clip.fragment.as_bytes()), expect["fragmentSha256"].as_str().unwrap(), "{name}");
            }
        }
        let each = &expect["eachImage"];
        for (i, image) in clip.images.iter().enumerate() {
            let want = if each.is_null() { &expect["images"][i] } else { each };
            assert_eq!(image.len() as u64, want["size"].as_u64().unwrap(), "{name} image {i}");
            assert_eq!(crate::crypto::sha256_bytes(image), want["sha256"].as_str().unwrap(), "{name} image {i}");
            assert_eq!(image_type(image), want["type"].as_str(), "{name} image {i}");
        }
        if let Some(cleaned) = expect["cleaned"].as_str() {
            let shown: Vec<bool> = clip.images.iter().map(|i| image_type(i).is_some()).collect();
            assert_eq!(tokens(&clean(clip.fragment, &shown)), tokens(cleaned), "{name}: cleaned");
        }
    }
}

#[test]
fn every_broken_vector_is_refused_as_damaged() {
    let vectors = json(VECTORS_JSON);
    let broken = vectors["broken"].as_array().unwrap();
    assert_eq!(broken.len(), 18);
    for case in broken {
        let name = case["name"].as_str().unwrap();
        assert_eq!(read(&container_of(case)).map(|_| ()), Err(EnvelopeError::Damaged), "{name}");
    }
}

#[test]
fn the_formatting_pattern_counts_any_case_and_every_separator_the_list_names() {
    let tags = |one: &str, n: usize| container(one.repeat(n).as_bytes(), &[]);
    for one in ["<B x>", "<fOnT\tx>", "<strong\nx>", "<em/x>", "<tt\rx>", "<u\u{c}x>", "<nobr >"] {
        assert!(read(&tags(one, 10)).is_ok(), "{one:?}");
        assert_eq!(read(&tags(one, 11)).map(|_| ()), Err(EnvelopeError::Damaged), "{one:?}");
    }
    // Not a formatting start tag with an attribute: not counted, however many.
    for one in ["<b>", "<blockquote x>", "<br x>", "</b x>", "< b x>", "<ſ x>"] {
        assert!(read(&tags(one, 11)).is_ok(), "{one:?}");
    }
}

/// Review 359, M2: the inputs that kept a cleaner busy or ran it out of memory are refused by the
/// reader, so nothing parses them.
#[test]
fn the_inputs_of_review_359_that_exhaust_a_parser_are_refused_before_parsing() {
    for (n, m) in [(500, 500), (1000, 1000), (4000, 4000), (24_500, 24_500)] {
        let fragment = format!("<p>{}{}", "<b x=i>".repeat(n), "<p>x".repeat(m));
        assert_eq!(read(&container(fragment.as_bytes(), &[])).map(|_| ()), Err(EnvelopeError::Damaged), "{n} and {m}");
    }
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
                    wrong.push(format!("{id}: outside the list: {}", outside[..outside.len().min(3)].join(", ")));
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
    assert!(wrong.is_empty(), "{} findings over 144 fragments:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn an_image_is_shown_only_when_its_number_is_one_of_the_shown_images() {
    let input = r#"<img src="image:0" alt="a"><img src="image:1" alt="b"><img src="image:2" alt="c">"#;
    assert_eq!(tokens(&clean(input, &[false, true])), tokens(r#"a<img src="image:1" alt="b">c"#));
}

#[test]
fn the_text_of_a_removed_image_is_decoded_once_and_escaped_once() {
    for (input, want) in [
        (r#"<img alt="&amp;lt;b&amp;gt; &quot;q&quot; &amp;amp; &lt;i&gt;">"#, r#"&amp;lt;b&amp;gt; "q" &amp;amp; &lt;i&gt;"#),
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
                ResponseTemplate::new(401).set_body_json(serde_json::json!({"code": "wrong_password", "retryAfterSeconds": 5}))
            } else if sent["accepts"] == serde_json::json!(["html"]) {
                ResponseTemplate::new(200).set_body_json(opened.clone())
            } else {
                ResponseTemplate::new(409).set_body_json(serde_json::json!({"code": "type_not_accepted", "contentType": "html"}))
            }
        })
        .mount(&server)
        .await;
    server
}
