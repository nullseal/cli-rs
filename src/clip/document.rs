//! The file a clip is saved as (contract section 6): the fixed head, the cleaned fragment with its
//! images embedded and our `rel` on every link, and the fixed tail. The head, the tail, the style and
//! the policy line are the data of `clip-document.json`, which the website writes byte for byte too.

use std::sync::LazyLock;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;

use super::clean::{clean, image_number};
use super::container::Clip;
use super::list::LIST;
use super::markup::{rewrite_start_tags, StartTag};
use super::pixels::shown_types;
use crate::envelope::EnvelopeError;

/// What a link gets from us; the clip's own `rel` does not pass the cleaner.
const LINK_REL: &str = "noopener noreferrer";

struct Fixed {
    head: String,
    tail: String,
}

#[derive(Deserialize)]
struct Parts {
    policy: String,
    style: String,
    head: String,
    tail: String,
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let parts: Parts = serde_json::from_str(include_str!("clip-document.json"))
        .expect("the embedded document, which the tests read");
    Fixed {
        head: parts
            .head
            .replace("{policy}", &parts.policy)
            .replace("{style}", &parts.style),
        tail: parts.tail,
    }
});

/// The whole file of `clip`: one page that runs no script, asks for nothing and names no address
/// outside its links. An image of no known type, or too large to draw, leaves its `alt` text. A clip
/// that would write more bytes of images than the list allows is refused as damaged: `read` judges
/// that on the raw text, and here it is counted again at every place an image is embedded, whatever
/// the parser made of the text. Nothing is embedded past the limit.
pub fn document(clip: &Clip<'_>) -> Result<String, EnvelopeError> {
    let types = shown_types(&clip.images);
    let shown: Vec<bool> = types.iter().map(Option::is_some).collect();
    let cleaned = clean(clip.fragment, &shown);
    // The bytes of images that may still be embedded; `None` once a place has asked for more.
    let mut left = Some(LIST.limits.image_bytes_shown);
    let body = rewrite_start_tags(&cleaned, |tag, out| match tag.name {
        "a" => {
            let mut link = StartTag {
                name: tag.name,
                attributes: tag.attributes.clone(),
            };
            link.attributes.push(("rel", LINK_REL));
            link.write(out, |_, value, out| out.push_str(value));
            true
        }
        "img" => {
            tag.write(out, |name, value, out| {
                match image_number(value).filter(|_| name == "src") {
                    // The cleaner kept `image:n` only for an image of a known type.
                    Some(n) => {
                        if let (Some(Some(kind)), Some(image)) = (types.get(n), clip.images.get(n))
                        {
                            left = left.and_then(|left| left.checked_sub(image.len()));
                            if left.is_some() {
                                out.push_str("data:image/");
                                out.push_str(kind);
                                out.push_str(";base64,");
                                B64.encode_string(image, out);
                            }
                        }
                    }
                    None => out.push_str(value),
                }
            });
            true
        }
        _ => false,
    });
    left.ok_or(EnvelopeError::Damaged)?;
    Ok([FIXED.head.as_str(), &body, &FIXED.tail].concat())
}
