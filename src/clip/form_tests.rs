//! The form a cleaner writes (contract section 3) and the images a fragment shows (section 5), each
//! rule written from the contract's text. Every number is read from the leader's `allow-list.json`;
//! a rule is tried at its number and one past it, so a rule left out, or a number off by one, is seen.

use super::tests::{container, container_of, ALLOW_LIST_JSON, FRAGMENTS_JSON, VECTORS_JSON};
use super::{clean, judge, read, Refusal};
use serde_json::Value;
use std::time::{Duration, Instant};

fn list() -> Value {
    serde_json::from_str(ALLOW_LIST_JSON).unwrap()
}

fn number(pointer: &str) -> usize {
    list().pointer(pointer).and_then(Value::as_u64).unwrap() as usize
}

fn words(pointer: &str) -> Vec<String> {
    list()
        .pointer(pointer)
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap().to_owned())
        .collect()
}

/// The refusal's code, `None` for a fragment that is taken.
fn refused(fragment: &str, images: &[&[u8]]) -> Option<&'static str> {
    judge(&container(fragment.as_bytes(), images))
        .err()
        .map(Refusal::code)
}

fn taken(fragment: &str) {
    assert_eq!(refused(fragment, &[]), None, "{}", shortened(fragment));
}

fn not_in_form(fragment: &str) {
    assert_eq!(
        refused(fragment, &[]),
        Some("fragment_form"),
        "{}",
        shortened(fragment)
    );
}

fn times_of(part: &str, n: usize) -> String {
    part.repeat(n)
}

fn shortened(fragment: &str) -> String {
    let start: String = fragment.chars().take(80).collect();
    format!("{start:?} ({} bytes)", fragment.len())
}

/// `<name>` `depth` times, `inside`, and the end tags.
fn nested(name: &str, depth: usize, inside: &str) -> String {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    format!("{}{inside}{}", open.repeat(depth), close.repeat(depth))
}

// ── The data ─────────────────────────────────────────────────────────────────

#[test]
fn every_broken_vector_is_refused_with_its_code() {
    let vectors: Value = serde_json::from_str(VECTORS_JSON).unwrap();
    let broken = vectors["broken"].as_array().unwrap();
    assert_eq!(broken.len(), 93);
    let wrong: Vec<String> = broken
        .iter()
        .filter_map(|case| {
            let got = judge(&container_of(case)).err().map(Refusal::code);
            let want = case["refusal"].as_str();
            (got != want).then(|| format!("{}: {got:?}, not {want:?}", case["name"]))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// ── The grammar ──────────────────────────────────────────────────────────────

#[test]
fn a_fragment_of_text_end_tags_and_start_tags_is_taken() {
    for fragment in [
        "a",
        "a > b",
        "<p>x</p>",
        "<p></p>",
        "x<br>y<hr>",
        "<img>",
        r#"<a href="javascript:x" title="<p> </div> =">y</a>"#,
        r#"<a title="">y</a>"#,
        r#"<a title="two
lines" href="">y</a>"#,
        r#"<img src="image:0" alt="<>" title="'">"#,
        "<h1><h6></h6></h1>",
        "<sup></sup><mark></mark><figure><figcaption></figcaption></figure>",
    ] {
        taken(fragment);
    }
    for name in words("/elements/keep") {
        if words("/fragmentForm/voidElements").contains(&name) {
            taken(&format!("<{name}>"));
        } else if name == "table" {
            // It holds parts alone, no text of its own.
            taken("<table></table>");
        } else if list()["fragmentForm"]["tableParts"].get(&name).is_none() {
            taken(&format!("<{name}>x</{name}>"));
        }
    }
}

#[test]
fn anything_else_is_not_in_the_form() {
    for fragment in [
        // No other element, no other letter case, no number or letter more.
        "<div></div>",
        "<P></P>",
        "<p></P>",
        "<h7></h7>",
        "<pp></pp>",
        "<image>",
        // Nothing but the two tag shapes.
        "<p >x</p>",
        "<p></p >",
        "< p></p>",
        "<p></ p>",
        "<br/>",
        "<p/>",
        "<p x",
        "<p",
        "<",
        "x<",
        "<>",
        "</>",
        "<!-- x -->",
        "<!DOCTYPE html>",
        "<?x>",
        // Every element closed by name, in order; br, hr and img never open.
        "</p>",
        "<p>",
        "<p></h1>",
        "<p><b></p></b>",
        "<p></p></p>",
        "<br></br>",
        "</br>",
        "</hr>",
        "<img></img>",
        // The element's own attributes, lower case, once, with one space and double quotes.
        r#"<p title="x"></p>"#,
        r#"<b title="x"></b>"#,
        r#"<a class="x"></a>"#,
        r#"<a alt="x"></a>"#,
        r#"<a HREF="x"></a>"#,
        r#"<a href="x" href="y"></a>"#,
        r#"<a href='x'></a>"#,
        "<a href=x></a>",
        "<a href></a>",
        r#"<a  href="x"></a>"#,
        "<a\thref=\"x\"></a>",
        "<a\nhref=\"x\"></a>",
        r#"<a href="x"title="y"></a>"#,
        r#"<a href = "x"></a>"#,
        r#"<a href="x" ></a>"#,
        r#"<a href="x></a>"#,
        r#"<a href="x""></a>"#,
        r#"<a href="x"/></a>"#,
        r#"<a ="x"></a>"#,
    ] {
        not_in_form(fragment);
    }
}

#[test]
fn as_many_elements_as_the_list_says_are_open_at_once_and_no_more() {
    let most = number("/fragmentForm/maxOpenElements");
    taken(&nested("blockquote", most, ""));
    not_in_form(&nested("blockquote", most + 1, ""));
    // A void element opens nothing, and a closed one is open no more.
    taken(&nested("blockquote", most, "<br><hr><img>"));
    taken(&nested("blockquote", most - 1, &"<p></p>".repeat(3)));
}

// ── The parts of a table ─────────────────────────────────────────────────────

/// The elements round a place where `parent` is the element opened last.
fn around(parent: &str, inside: &str) -> String {
    let path: &[&str] = match parent {
        "" => &[],
        "table" => &["table"],
        "caption" => &["table", "caption"],
        "thead" => &["table", "thead"],
        "tbody" => &["table", "tbody"],
        "tfoot" => &["table", "tfoot"],
        "tr" => &["table", "tr"],
        "td" => &["table", "tr", "td"],
        "th" => &["table", "tr", "th"],
        other => return format!("<{other}>{inside}</{other}>"),
    };
    let open: String = path.iter().map(|n| format!("<{n}>")).collect();
    let close: String = path.iter().rev().map(|n| format!("</{n}>")).collect();
    format!("{open}{inside}{close}")
}

#[test]
fn every_part_of_a_table_stands_in_its_places_alone() {
    let places = list()["fragmentForm"]["tableParts"].clone();
    let parents = [
        "",
        "p",
        "blockquote",
        "table",
        "caption",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "td",
        "th",
    ];
    for (part, allowed) in places.as_object().unwrap() {
        let allowed: Vec<&str> = allowed
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        for parent in parents {
            let fragment = around(parent, &format!("<{part}></{part}>"));
            if allowed.contains(&parent) {
                taken(&fragment);
            } else {
                not_in_form(&fragment);
            }
        }
    }
}

#[test]
fn nothing_but_white_space_stands_directly_in_what_holds_the_parts() {
    for parent in ["table", "thead", "tbody", "tfoot", "tr"] {
        taken(&around(parent, " \t\n\u{c}\r "));
        for text in ["x", ">", "\u{a0}", "\u{b}", "&nbsp;", " x ", "\u{3000}"] {
            not_in_form(&around(parent, text));
        }
        for element in [
            "<p></p>",
            "<br>",
            "<hr>",
            "<img>",
            "<b></b>",
            "<table></table>",
            "<a></a>",
        ] {
            not_in_form(&around(parent, element));
        }
    }
    // Before a part and after it too.
    not_in_form("<table><tr></tr>x</table>");
    not_in_form("<table>x<tr></tr></table>");
    not_in_form("<table><tr><td></td>x</tr></table>");
    taken("<table><tr><td>x<p>y</p></td> </tr></table>");
    taken("<table><caption>x<p>y</p></caption></table>");
}

// ── Link attributes a parser would copy ──────────────────────────────────────

/// A link whose attributes are `size` characters, its space, name and quotes included.
fn link(size: usize, letter: char) -> String {
    let title = letter.to_string().repeat(size - r#" title="""#.len());
    format!(r#"<a title="{title}">"#)
}

#[test]
fn the_characters_of_open_links_are_summed_at_every_start_tag() {
    let most = number("/fragmentForm/maxCopiedLinkCharacters");
    let size = 1024;
    let tags = most / size;
    assert_eq!(size * tags, most, "the recipe assumes the number divides");
    // Characters are code points: two bytes, or a surrogate pair elsewhere, count once.
    for letter in ['a', 'é', '😀'] {
        let at = format!("{}{}</a>", link(size, letter), "<br>".repeat(tags));
        taken(&at);
        not_in_form(&format!(
            "{}{}</a>",
            link(size, letter),
            "<br>".repeat(tags + 1)
        ));
        not_in_form(&format!(
            "{}{}</a>",
            link(size + 1, letter),
            "<br>".repeat(tags)
        ));
    }
    // Both attributes count, and both links of two: each start tag counts what is open before it.
    let two = format!(r#"<a href="{}">"#, "a".repeat(size - r#" href="""#.len()));
    let both = format!("{}{two}", link(size, 'a'));
    // The second link's tag copies the first (1), every `br` both (2).
    let brs = (tags - 1) / 2;
    taken(&format!("{both}{}</a></a><br>", "<br>".repeat(brs)));
    not_in_form(&format!("{both}{}</a></a>", "<br>".repeat(brs + 1)));
}

#[test]
fn a_closed_link_is_copied_no_more() {
    let most = number("/fragmentForm/maxCopiedLinkCharacters");
    let closed = format!("{}</a>{}", link(most / 16, 'a'), "<br>".repeat(100));
    taken(&closed);
    taken(&closed.repeat(2));
    // Nothing else opens a link's count.
    taken(&format!(
        r#"<img title="{}">{}"#,
        "a".repeat(most / 16),
        "<br>".repeat(100)
    ));
}

// ── Marks a parser would open again ──────────────────────────────────────────

/// `marks` formatting elements, `plain` blockquotes, and `tags` `br`: every `br` adds
/// `marks * (marks + plain)`, and the start tags before it their own share.
fn reopening(marks: &[&str], plain: usize, tags: usize) -> (String, usize) {
    let mut fragment = String::new();
    let (mut sum, mut formatting, mut open) = (0, 0, 0);
    for name in marks
        .iter()
        .copied()
        .chain(std::iter::repeat_n("blockquote", plain))
    {
        sum += formatting * open;
        fragment.push_str(&format!("<{name}>"));
        formatting += usize::from(name != "blockquote");
        open += 1;
    }
    sum += tags * formatting * open;
    fragment.push_str(&"<br>".repeat(tags));
    for name in std::iter::repeat_n("blockquote", plain).chain(marks.iter().rev().copied()) {
        fragment.push_str(&format!("</{name}>"));
    }
    (fragment, sum)
}

#[test]
fn marks_open_times_elements_open_is_summed_over_every_start_tag() {
    let most = number("/fragmentForm/maxReopenedWork");
    // One mark among 512 open: each `br` adds 512, and the inline elements' sum stays far under its own.
    let (_, opening) = reopening(&["b"], 511, 0);
    let (mut at, sum) = reopening(&["b"], 511, (most - opening) / 512);
    // The rest, to the number: outside them, one mark and one element open, one a `br`.
    at.push_str(&format!("<b>{}</b>", "<br>".repeat(most - sum)));
    taken(&at);
    at.push_str("<b><br></b>");
    not_in_form(&at);
    // Every formatting element of the list counts.
    for name in words("/fragmentForm/formattingElements") {
        let (over, sum) = reopening(&[&name], 511, most / 512 + 1);
        assert!(sum > most);
        not_in_form(&over);
    }
    // `sub`, `sup` and `mark` are not opened again.
    for name in ["sub", "sup", "mark"] {
        let fragment = format!(
            "{}{}{}",
            format!("<{name}>").repeat(30),
            "<br>".repeat(4_000),
            format!("</{name}>").repeat(30)
        );
        taken(&fragment);
    }
    // A closed one counts no more.
    taken(&format!(
        "{}{}",
        "<b></b>".repeat(100),
        nested("blockquote", 512, &"<br>".repeat(5_000))
    ));
}

// ── Spans ────────────────────────────────────────────────────────────────────

fn row(cells: &str) -> String {
    format!("<table><tbody><tr>{cells}</tr></tbody></table>")
}

fn cell(columns: usize, rows: usize) -> String {
    format!(r#"<td colspan="{columns}" rowspan="{rows}"></td>"#)
}

#[test]
fn the_grid_places_of_all_cells_are_summed() {
    let most = number("/fragmentForm/maxSpanCells");
    let widest = number("/rules/span/max");
    let big = cell(widest, widest);
    let left = most - widest * widest;
    let rest = format!("{}{}", cell(widest, left / widest), cell(left % widest, 1));
    taken(&row(&format!("{big}{rest}")));
    for one_more in ["<td></td>", "<th></th>", r#"<th colspan="1"></th>"#] {
        not_in_form(&row(&format!("{big}{rest}{one_more}")));
    }
    // Over tables, and on `th` as on `td`.
    let tables = row(&format!(
        r#"<th colspan="{widest}" rowspan="{widest}"></th>"#
    ));
    not_in_form(&tables.repeat(2));
    // One span alone multiplies by 1.
    let wide = format!(r#"<td colspan="{widest}"></td>"#).repeat(most / widest);
    taken(&row(&wide));
    not_in_form(&row(&format!("{wide}{}", cell(widest, 1))));
    let tall = format!(r#"<td rowspan="{widest}"></td>"#).repeat(most / widest + 1);
    not_in_form(&row(&tall));
}

#[test]
fn a_span_is_written_as_a_number_of_the_rule() {
    let min = number("/rules/span/min");
    let max = number("/rules/span/max");
    for span in [min, 9, 10, 100, max] {
        taken(&row(&format!(r#"<td colspan="{span}"></td>"#)));
        taken(&row(&format!(r#"<th rowspan="{span}"></th>"#)));
    }
    for span in [
        "0",
        "",
        "01",
        "1000",
        "99999999999999999999",
        "-1",
        "+1",
        "1.5",
        " 1",
        "1 ",
        "a",
        "&#57;",
        "&#57;99",
        "１",
    ] {
        not_in_form(&row(&format!(r#"<td colspan="{span}"></td>"#)));
        not_in_form(&row(&format!(r#"<td rowspan="{span}"></td>"#)));
    }
    not_in_form(&row(&format!(r#"<td colspan="{}"></td>"#, max + 1)));
}

// ── Inline elements a browser draws again on every line ──────────────────────

/// A text of `lines` line feeds, each counted as 64 characters, inside `name`.
fn lines_in(name: &str, lines: usize, more: &str) -> String {
    format!("<{name}>{}{more}</{name}>", "\n".repeat(lines))
}

#[test]
fn every_begun_64_characters_of_text_count_each_open_inline_element() {
    let most = number("/fragmentForm/maxInlineWork");
    for name in words("/fragmentForm/inlineElements") {
        taken(&lines_in(&name, most, ""));
        not_in_form(&lines_in(&name, most, "a"));
    }
    for name in ["p", "blockquote", "pre", "li", "figure"] {
        taken(&lines_in(name, 2 * most, ""));
    }
    // One line short of the number: up to 64 more characters begin one group, the 65th a second.
    taken(&lines_in("sub", most - 1, &"a".repeat(64)));
    not_in_form(&lines_in("sub", most - 1, &"a".repeat(65)));
    // Characters are code points.
    taken(&lines_in("sub", most - 1, &"😀".repeat(64)));
    not_in_form(&lines_in("sub", most - 1, &"😀".repeat(65)));
    // Two open: twice as much, and the second one's start tag counts the first.
    let lines = "\n".repeat(most / 2 - 1);
    taken(&format!("<sub><sup>{lines}</sup></sub>"));
    not_in_form(&format!("<sub><sup>{lines}a</sup></sub>"));
}

#[test]
fn a_line_break_and_a_reference_that_can_write_one_count_as_64_characters() {
    let most = number("/fragmentForm/maxInlineWork");
    // One group short of the number. Each of these and one letter are under 64 characters as written,
    // and over them with one of theirs counted as 64.
    for line in [
        "\n",
        "\r",
        "&#10;",
        "&#xa;",
        "&NewLine;",
        "&",
        "&quot;",
        "&apos;",
        "&AMP;",
        "&Lt;",
        "&amp",
        // Without its semicolon it is none of the four a cleaner writes (review 374, finding 3).
        "&nbsp",
        "&ltx",
        "& amp;",
        "&&lt;",
    ] {
        not_in_form(&lines_in("sub", most - 1, &format!("{line}a")));
    }
    // A form feed, a tab, the four references a cleaner writes and the other separators are letters.
    for letters in ["\u{c}", "\t", "\u{b}", "\u{2028}", "\u{2029}", "\u{85}"] {
        taken(&lines_in("sub", most - 1, &letters.repeat(64)));
    }
    for reference in ["&amp;", "&lt;", "&gt;", "&nbsp;"] {
        let times = 64 / reference.len();
        let fill = 64 - times * reference.len();
        let text = format!("{}{}", reference.repeat(times), "a".repeat(fill));
        taken(&lines_in("sub", most - 1, &text));
        not_in_form(&lines_in("sub", most - 1, &format!("{text}a")));
    }
    // A reference in a value is not text.
    taken(&format!(
        r#"<sub><a title="{}"></a></sub>"#,
        "\n&#10;".repeat(most / 2)
    ));
}

#[test]
fn every_start_tag_counts_the_inline_elements_open_before_it() {
    let most = number("/fragmentForm/maxInlineWork");
    let tags = 40_000;
    let at = format!(
        "<sub>{}{}</sub>",
        "<br>".repeat(tags),
        "\n".repeat(most - tags)
    );
    taken(&at);
    not_in_form(&format!("{at}<sub><br></sub>"));
    // Nothing counts once it is closed, and an end tag counts nothing.
    taken(&format!("<sub></sub>{}", "\n".repeat(2 * most)));
    taken(&format!(
        "{}{}",
        "<sub></sub>".repeat(20_000),
        lines_in("sub", most, "")
    ));
}

// ── The `src` of an `img`, and the images a fragment shows ───────────────────

#[test]
fn the_src_of_an_img_is_judged_as_written() {
    for src in [
        "image:0",
        "image:12",
        "image:200",
        "image:99999999999999999999999",
    ] {
        taken(&format!(r#"<img src="{src}">"#));
    }
    for src in [
        "image:00",
        "image:01",
        "image:",
        "IMAGE:0",
        "Image:0",
        "image:0 ",
        " image:0",
        "image:-1",
        "image:+1",
        "image:0x1",
        "image&#58;0",
        "image&#x3a;0",
        "image&colon;0",
        "image:&#48;",
        "&#105;mage:0",
        "image:１",
        "",
        "data:image/png;base64,AA==",
        "https://example.test/a.png",
    ] {
        not_in_form(&format!(r#"<img src="{src}">"#));
        not_in_form(&format!(r#"<img alt="x" src="{src}">"#));
    }
    // No other value is judged in the form.
    taken(r#"<img alt="&#48;" title="image&#58;0">"#);
}

#[test]
fn the_images_named_are_summed_after_the_form_and_the_counts_before_it() {
    let most = number("/limits/imageBytesShown");
    let image = vec![0u8; most / 4];
    let images: [&[u8]; 1] = [&image];
    let four = r#"<img src="image:0">"#.repeat(4);
    assert_eq!(refused(&four, &images), None);
    let five = r#"<img src="image:0">"#.repeat(5);
    assert_eq!(refused(&five, &images), Some("image_bytes_shown"));
    // A number of N or more names nothing; an image of any type counts.
    assert_eq!(
        refused(&format!(r#"{four}<img src="image:1">"#), &images),
        None
    );
    // Out of the form, the form names the refusal; over a count, the count does.
    assert_eq!(
        refused(&format!("{five}<div></div>"), &images),
        Some("fragment_form")
    );
    assert_eq!(
        refused(&format!("<div></div>{five}"), &images),
        Some("fragment_form")
    );
    let tags = number("/limits/formattingTagsWithAttributes") + 1;
    assert_eq!(
        refused(&format!("{}<div>", "<b x>".repeat(tags)), &[]),
        Some("formatting_tags")
    );
    let less = number("/limits/lessThanSigns") + 1;
    assert_eq!(refused(&"<div>".repeat(less), &[]), Some("less_than_count"));
}

// ── What the cleaner writes ──────────────────────────────────────────────────

/// Task 374, point 2: on every honest set, what `ammonia` writes is itself in the form. `get` does not
/// judge it again: the sums bound what the fragment makes a parser do, and the fragment is judged
/// before the one parse there is.
#[test]
fn what_the_cleaner_writes_for_every_honest_fragment_is_in_the_form() {
    let vectors: Value = serde_json::from_str(VECTORS_JSON).unwrap();
    let fragments: Value = serde_json::from_str(FRAGMENTS_JSON).unwrap();
    let mut honest = Vec::new();
    for case in vectors["valid"].as_array().unwrap() {
        // A recipe's runs are cut to 200: the same markup, and no megabyte for an unoptimised cleaner.
        let fragment = match case["recipe"].get("fragment") {
            None => read(&container_of(case)).unwrap().fragment.to_owned(),
            Some(part) => {
                let mut fragment = part["head"].as_str().unwrap().to_owned();
                for run in [Some(part), part.get("then")].into_iter().flatten() {
                    let times = run["count"].as_u64().unwrap().min(200) as usize;
                    fragment += &run["fill"].as_str().unwrap().repeat(times);
                    fragment += run["tail"].as_str().unwrap();
                }
                fragment
            }
        };
        honest.push((case["name"].to_string(), fragment));
    }
    for case in fragments["fragments"].as_array().unwrap() {
        // The given outputs, and the harmless inputs: what a page a person reads holds.
        if let Some(output) = case["output"].as_str() {
            honest.push((format!("{} output", case["id"]), output.to_owned()));
        }
        if case["kind"] == "harmless" {
            let input = case["input"].as_str().unwrap();
            honest.push((format!("{} input", case["id"]), input.to_owned()));
        }
    }
    assert!(honest.len() > 200, "{}", honest.len());
    let image: &[u8] = b"x";
    let mut wrong = Vec::new();
    for (name, fragment) in honest {
        let cleaned = clean(&fragment, &[true; 200]);
        // An empty fragment is what a cleaner returns for nothing; no container holds it.
        if cleaned.is_empty() {
            continue;
        }
        if let Some(code) = refused(&cleaned, &[image; 200]) {
            wrong.push(format!("{name}: {code}: {}", shortened(&cleaned)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// ── Time: the recipes that crashed or stalled a cleaner, and the worst fragments ─────

/// Judge a fragment and hold the time to the bound of the release build, which the gates run; a debug
/// build only must not hang.
fn judged_quickly(name: &str, fragment: &str, want: Option<&str>) {
    let images: [&[u8]; 1] = [b"x"];
    let bytes = container(fragment.as_bytes(), &images);
    let started = Instant::now();
    let got = judge(&bytes).err().map(Refusal::code);
    let took = started.elapsed();
    assert_eq!(got, want, "{name}");
    let bound = Duration::from_millis(100);
    let bound = if cfg!(debug_assertions) {
        bound * 30
    } else {
        bound
    };
    assert!(took < bound, "{name}: {took:?}");
    eprintln!("{name}: {} bytes in {took:?}", fragment.len());
}

#[test]
fn the_recipes_that_crashed_or_stalled_a_cleaner_are_refused_at_once() {
    let form = Some("fragment_form");
    let times = |part: &str, n: usize| part.repeat(n);
    // Row 220 (review 364, M2): a long title on a link, copied into every paragraph after it.
    for letters in [1_000, 10_000, 50_000, 800_000] {
        let title = times("a", letters);
        let paragraphs = times("<p>x</p>", 24_000);
        let open = format!(r#"<p><a title="{title}">{paragraphs}"#);
        judged_quickly("link title", &open, form);
        judged_quickly("link title, closed", &format!("{open}</a></p>"), form);
    }
    // Review 364, a parser's work.
    // As many as a fragment holds.
    let attributes: String = (0..140_000).map(|n| format!(" a{n:x}")).collect();
    judged_quickly("attributes", &format!("x<body{attributes}>"), form);
    judged_quickly("attributes on p", &format!("x<p{attributes}>"), form);
    judged_quickly("nested div", &times("<div>", 49_999), form);
    judged_quickly("nobr div", &times("<nobr><div>", 24_900), form);
    judged_quickly("a div", &times("<a><div>", 24_900), form);
    // Review 372: spans, and inline elements round many lines.
    for rows in [30, 100, 300, 1_000] {
        let row = r#"<tr><td colspan="999" rowspan="999"></td></tr>"#;
        let table = format!("<table><tbody>{}</tbody></table>", times(row, rows));
        judged_quickly("spans", &table, form);
    }
    let wide = times(r#"<td colspan="999"></td>"#, 23_000);
    judged_quickly(
        "one wide row",
        &format!("<table><tr>{wide}</tr></table>"),
        form,
    );
    for subs in [67, 500] {
        let fragment = format!(
            "{}{}{}",
            times("<sub>", subs),
            times("<p>x</p>y ", 15_000),
            times("</sub>", subs)
        );
        judged_quickly("sub round lines", &fragment, form);
    }
    // Review 359 and 369: unclosed marks, and text where no text stands in a table.
    judged_quickly(
        "marks",
        &format!("<p>{}{}", times("<b x=i>", 24_500), times("<p>x", 24_500)),
        Some("formatting_tags"),
    );
    judged_quickly(
        "text in a table",
        &format!("<table>{}</table>", times("x<tr></tr>", 20_000)),
        form,
    );
}

#[test]
fn a_mebibyte_of_the_worst_fragments_is_judged_within_100_ms() {
    let most = number("/limits/fragmentBytes");
    let fill = |head: &str, part: &str, tail: &str| {
        let times = (most - head.len() - tail.len()) / part.len();
        format!("{head}{}{tail}", part.repeat(times))
    };
    let deep = times_of("<blockquote>", 511);
    let undeep = times_of("</blockquote>", 511);
    let form = Some("fragment_form");
    for (name, fragment, want) in [
        ("text", fill("", "a", ""), None),
        ("line feeds", fill("", "\n", ""), None),
        ("ampersands", fill("", "&", ""), None),
        ("line feeds in pre", fill("<pre>", "\n", "</pre>"), None),
        ("ampersands in sub", fill("<sub>", "&", "</sub>"), form),
        ("wide letters in sub", fill("<sub>", "😀", "</sub>"), None),
        (
            "less-than in a value",
            fill(r#"<a title=""#, "<", r#""></a>"#),
            Some("less_than_count"),
        ),
        ("long value", fill(r#"<a title=""#, "a", r#""></a>"#), None),
        (
            "br",
            format!(
                "{deep}{}{undeep}{}",
                times_of("<br>", 48_900),
                times_of("x", 800_000)
            ),
            None,
        ),
        (
            "pairs",
            fill("", &format!("<p>{}</p>", times_of("a", 50)), ""),
            None,
        ),
        (
            "images",
            times_of(r#"<img src="image:0" alt="aaaaaaaaaa">"#, 24_000),
            None,
        ),
        ("short pairs", times_of("<p></p>", 25_000), None),
        (
            "cells",
            format!(
                "<table><tr>{}</tr></table>",
                times_of(r#"<td colspan="9" rowspan="4"></td>"#, 24_000)
            ),
            None,
        ),
        ("unfinished tag", fill("<a ", "a", ""), form),
        ("unfinished value", fill(r#"<a title=""#, "a", ""), form),
        ("spaces in a table", fill("<table>", " ", "</table>"), None),
    ] {
        judged_quickly(name, &fragment, want);
    }
}
