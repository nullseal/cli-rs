//! The read of a clipboard where `DISPLAY` is read (task 336): X11 by `x11rb`, Wayland by
//! `wl-clipboard-rs`. All that decides stands above "The display" and is tested; the code below it
//! sends, waits, reads and hands over what it saw. No wait in here has an end: `Limited` in the
//! parent gives the whole read one.

use std::ffi::OsStr;
use std::io::Read;
use std::path::PathBuf;

use wl_clipboard_rs::{paste, utils::is_primary_selection_supported};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ConnectionExt, CreateWindowAux, EventMask, Property, WindowClass,
};
use x11rb::protocol::Event;
use x11rb::rust_connection::RustConnection;

use super::{Backend, ClipboardError, WriteError};

/// The formats of a text, best first, as arboard orders them.
const TEXT: [&str; 6] = [
    "UTF8_STRING",
    "text/plain;charset=utf-8",
    "text/plain;charset=UTF-8",
    "STRING",
    "TEXT",
    "text/plain",
];
const FILES: &str = "text/uri-list";

/// What one request gave. `None`: nothing of this kind is there.
type Content = Result<Option<Vec<u8>>, ClipboardError>;

/// What the X11 display said, as far as the reader cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Happened {
    /// The answer to the request.
    Answer {
        refused: bool,
    },
    /// Our property got a new value.
    NewValue,
    Other,
}

/// Of what type the content of our property is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The one asked for.
    Asked,
    /// The content comes in parts.
    Incr,
    /// There is no property.
    NoProperty,
    Other,
}

/// The X11 clipboard, as the reader sees it.
trait Selection {
    fn ask(&mut self, format: &str) -> Result<(), ClipboardError>;
    /// Waits for as long as it takes.
    fn wait(&mut self) -> Result<Happened, ClipboardError>;
    /// Take what the property holds; that it is gone tells the owner to go on.
    fn take(&mut self) -> Result<(Kind, Vec<u8>), ClipboardError>;
}

/// One format, whole or not at all. A transfer that has started is never given up for another
/// request: it ends whole, or the read ends with an error. So a part can never be taken for one of
/// another transfer, and the start of a text never for the whole.
fn fetch(selection: &mut impl Selection, format: &str) -> Content {
    selection.ask(format)?;
    // What happens to the property before the answer is of no use.
    let refused = loop {
        if let Happened::Answer { refused } = selection.wait()? {
            break refused;
        }
    };
    if refused {
        return Ok(None);
    }
    match selection.take()? {
        (Kind::Asked, whole) => return Ok(Some(whole)),
        (Kind::Incr, _) => {}
        // Some programs answer every request with what they have, and say what it is.
        _ => return Ok(None),
    }
    // `None` once a part is of another type: read on to the end, which leaves the owner free for
    // the next request, and then not the format asked for.
    let mut all = Some(Vec::new());
    loop {
        if selection.wait()? != Happened::NewValue {
            continue;
        }
        let part = match selection.take()? {
            (Kind::Asked, part) => part,
            (Kind::Other, part) => {
                all = None;
                part
            }
            // No property at all is not an empty one, which would be the end.
            (Kind::NoProperty, _) => continue,
            (Kind::Incr, _) => return Err(ClipboardError::Unreadable),
        };
        if part.is_empty() {
            return Ok(all);
        }
        if let Some(all) = &mut all {
            all.extend(part);
        }
    }
}

fn fetch_text(selection: &mut impl Selection) -> Result<String, ClipboardError> {
    for format in TEXT {
        if let Some(bytes) = fetch(selection, format)? {
            // `STRING` is Latin-1.
            return if format == "STRING" {
                Ok(bytes.into_iter().map(char::from).collect())
            } else {
                utf8(bytes)
            };
        }
    }
    Err(ClipboardError::NoText)
}

fn utf8(bytes: Vec<u8>) -> Result<String, ClipboardError> {
    String::from_utf8(bytes).map_err(unreadable)
}

fn unreadable<E>(_: E) -> ClipboardError {
    ClipboardError::Unreadable
}

/// The files of a URI list. Only whether there is one counts; the paths are never shown.
fn paths(list: &[u8]) -> Vec<PathBuf> {
    list.split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"file://"))
        .map(|path| PathBuf::from(String::from_utf8_lossy(path).trim_end()))
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum Choice<'a> {
    Wayland,
    X11(&'a str),
}

/// Which clipboard is read. Wayland when `WAYLAND_DISPLAY` is set and `probe` finds a compositor
/// that lets a program without a window read, else X11. An empty variable is not set.
fn choose<'a>(
    wayland: Option<&OsStr>,
    probe: impl FnOnce() -> bool,
    display: Option<&'a str>,
) -> Result<Choice<'a>, ClipboardError> {
    let wayland = wayland.is_some_and(|name| !name.is_empty());
    if wayland && probe() {
        return Ok(Choice::Wayland);
    }
    match display.filter(|name| !name.is_empty()) {
        Some(name) => Ok(Choice::X11(name)),
        None if wayland => Err(ClipboardError::Unreadable),
        None => Err(ClipboardError::NoDisplay),
    }
}

/// The name the display is opened by. `x11rb` takes what follows `unix:` for the path of a socket,
/// and `unix:N` means `:N`.
fn display_name(display: &str) -> &str {
    display.strip_prefix("unix").unwrap_or(display)
}

/// What an X11 event means; `property` is the one the content is asked into.
fn happened(event: &Event, property: Atom) -> Happened {
    match event {
        Event::SelectionNotify(e) => Happened::Answer {
            refused: e.property == x11rb::NONE,
        },
        Event::PropertyNotify(e) if e.atom == property && e.state == Property::NEW_VALUE => {
            Happened::NewValue
        }
        _ => Happened::Other,
    }
}

/// What the type `of` a property means; `asked` is never `NONE`.
fn kind(of: Atom, asked: Atom, incr: Atom) -> Kind {
    match of {
        of if of == incr => Kind::Incr,
        of if of == asked => Kind::Asked,
        x11rb::NONE => Kind::NoProperty,
        _ => Kind::Other,
    }
}

/// What a Wayland request gave: the content that comes through `answer`, read to its end.
fn received(answer: Result<impl Read, paste::Error>) -> Content {
    match answer {
        Ok(mut pipe) => {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).map_err(unreadable)?;
            Ok(Some(bytes))
        }
        // These two say that nothing of this kind is there; every other error is one of reading.
        Err(paste::Error::ClipboardEmpty | paste::Error::NoMimeType) => Ok(None),
        Err(e) => Err(unreadable(e)),
    }
}

/// The clipboard that is read.
pub(super) enum Linux<S = X11> {
    /// With the error of the file request: after it nothing more is asked.
    X11(S, Option<ClipboardError>),
    Wayland(fn(paste::MimeType) -> Content),
}

#[allow(private_bounds)]
impl<S: Selection> Backend for Linux<S> {
    fn files(&mut self) -> Result<Vec<PathBuf>, ()> {
        let list = match self {
            Self::X11(selection, broken) => fetch(selection, FILES).map_err(|e| *broken = Some(e)),
            Self::Wayland(get) => get(paste::MimeType::Specific(FILES)).map_err(drop),
        };
        Ok(paths(&list?.ok_or(())?))
    }

    fn text(&mut self) -> Result<String, ClipboardError> {
        match self {
            // The caller goes on past a file list it cannot have; a broken transfer ends the read.
            Self::X11(selection, broken) => {
                broken.take().map_or_else(|| fetch_text(selection), Err)
            }
            // Never X11 instead: it may hold something older, perhaps a secret.
            Self::Wayland(get) => {
                utf8(get(paste::MimeType::Text)?.ok_or(ClipboardError::NoTextOnWayland)?)
            }
        }
    }

    fn probe(&mut self) -> Result<(), ()> {
        Err(())
    }

    /// Not here: `get --clipboard` is refused before the clipboard is opened.
    fn write_marked(&mut self, _text: &str) -> Result<(), WriteError> {
        Err(WriteError::NothingWritten)
    }

    fn empty(&mut self) -> Result<(), ()> {
        Err(())
    }
}

// ── The display ──

/// `display` is one that `is_local_display` accepts, or none.
#[cfg_attr(test, allow(dead_code))] // Only `system` calls it, and a test build panics there.
pub(super) fn open(display: Option<&str>) -> Result<Linux, ClipboardError> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY");
    let probe = || is_primary_selection_supported().is_ok();
    Ok(match choose(wayland.as_deref(), probe, display)? {
        Choice::Wayland => Linux::Wayland(wayland_get),
        Choice::X11(name) => Linux::X11(X11::open(name)?, None),
    })
}

fn wayland_get(kind: paste::MimeType) -> Content {
    let answer = paste::get_contents(
        paste::ClipboardType::Regular,
        paste::Seat::Unspecified,
        kind,
    );
    received(answer.map(|(pipe, _)| pipe))
}

/// A window of our own without a screen, and the property a content is asked into.
pub(super) struct X11 {
    conn: RustConnection,
    window: u32,
    selection: Atom,
    property: Atom,
    incr: Atom,
    asked: Atom,
}

fn atom(conn: &RustConnection, name: &str) -> Result<Atom, ClipboardError> {
    Ok(conn
        .intern_atom(false, name.as_bytes())
        .map_err(unreadable)?
        .reply()
        .map_err(unreadable)?
        .atom)
}

impl X11 {
    fn open(display: &str) -> Result<Self, ClipboardError> {
        let (conn, screen) =
            RustConnection::connect(Some(display_name(display))).map_err(unreadable)?;
        let window = conn.generate_id().map_err(unreadable)?;
        let root = conn
            .setup()
            .roots
            .get(screen)
            .ok_or(ClipboardError::Unreadable)?
            .root;
        let events = CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE);
        conn.create_window(
            0,
            window,
            root,
            0,
            0,
            1,
            1,
            0,
            WindowClass::INPUT_ONLY,
            0,
            &events,
        )
        .map_err(unreadable)?;
        let (selection, property, incr) = (
            atom(&conn, "CLIPBOARD")?,
            atom(&conn, "NULLSEAL_CLIPBOARD")?,
            atom(&conn, "INCR")?,
        );
        Ok(Self {
            conn,
            window,
            selection,
            property,
            incr,
            asked: x11rb::NONE,
        })
    }
}

impl Selection for X11 {
    fn ask(&mut self, format: &str) -> Result<(), ClipboardError> {
        self.asked = atom(&self.conn, format)?;
        self.conn
            .convert_selection(
                self.window,
                self.selection,
                self.asked,
                self.property,
                x11rb::CURRENT_TIME,
            )
            .map_err(unreadable)?;
        self.conn.flush().map_err(unreadable)
    }

    fn wait(&mut self) -> Result<Happened, ClipboardError> {
        Ok(happened(
            &self.conn.wait_for_event().map_err(unreadable)?,
            self.property,
        ))
    }

    fn take(&mut self) -> Result<(Kind, Vec<u8>), ClipboardError> {
        let got = self.conn.get_property(
            true,
            self.window,
            self.property,
            AtomEnum::ANY,
            0,
            u32::MAX / 4,
        );
        let got = got.map_err(unreadable)?.reply().map_err(unreadable)?;
        Ok((kind(got.type_, self.asked, self.incr), got.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use x11rb::protocol::xproto::{PropertyNotifyEvent, SelectionNotifyEvent};

    const ANSWER: Happened = Happened::Answer { refused: false };
    const REFUSED: Happened = Happened::Answer { refused: true };

    /// What the display does next; a `take` hands over what stands with it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Happens(Happened),
        Holds(Kind, &'static [u8]),
        /// The connection breaks.
        Breaks,
        /// The request cannot be sent.
        Unsent,
    }
    use Step::{Breaks, Happens, Holds, Unsent};

    /// An owner that plays a script: the format of each request, and what follows it. Unlike a
    /// real display it ends a wait that has no more steps, with `NoAnswer`.
    struct Played {
        script: VecDeque<(&'static str, Vec<Step>)>,
        now: VecDeque<Step>,
    }

    impl Played {
        fn new(script: Vec<(&'static str, Vec<Step>)>) -> Self {
            Self {
                script: script.into(),
                now: VecDeque::new(),
            }
        }
    }

    impl Selection for Played {
        fn ask(&mut self, format: &str) -> Result<(), ClipboardError> {
            assert!(
                self.now.is_empty(),
                "asked for {format} before the transfer had ended"
            );
            let (wanted, steps) = self
                .script
                .pop_front()
                .expect("one request more than expected");
            assert_eq!(wanted, format);
            self.now = steps.into();
            if matches!(self.now.front(), Some(Unsent)) {
                return Err(ClipboardError::Unreadable);
            }
            Ok(())
        }

        fn wait(&mut self) -> Result<Happened, ClipboardError> {
            match self.now.pop_front() {
                Some(Happens(happened)) => Ok(happened),
                Some(Breaks) => Err(ClipboardError::Unreadable),
                other => {
                    assert_eq!(other, None, "a wait where something else was expected");
                    Err(ClipboardError::NoAnswer)
                }
            }
        }

        fn take(&mut self) -> Result<(Kind, Vec<u8>), ClipboardError> {
            match self.now.pop_front() {
                Some(Holds(kind, bytes)) => Ok((kind, bytes.to_vec())),
                other => {
                    assert_eq!(
                        other,
                        Some(Breaks),
                        "the property was not expected to be taken"
                    );
                    Err(ClipboardError::Unreadable)
                }
            }
        }
    }

    fn played(script: Vec<(&'static str, Vec<Step>)>) -> Result<String, ClipboardError> {
        let mut owner = Played::new(script);
        let got = fetch_text(&mut owner);
        assert!(
            owner.script.is_empty(),
            "not every request was made: {got:?}"
        );
        got
    }

    fn whole(bytes: &'static [u8]) -> Vec<Step> {
        vec![Happens(ANSWER), Holds(Kind::Asked, bytes)]
    }

    /// An announcement of parts, and the parts.
    fn parts(parts: &[&'static [u8]]) -> Vec<Step> {
        let mut steps = vec![Happens(ANSWER), Holds(Kind::Incr, b"")];
        steps.extend(
            parts
                .iter()
                .flat_map(|part| [Happens(Happened::NewValue), Holds(Kind::Asked, part)]),
        );
        steps
    }

    fn utf8_string(steps: Vec<Step>) -> Result<String, ClipboardError> {
        played(vec![("UTF8_STRING", steps)])
    }

    #[test]
    fn a_text_in_parts_is_whole_or_not_read_at_all() {
        assert_eq!(
            utf8_string(parts(&[b"made-", b"up", b""])),
            Ok("made-up".to_owned())
        );
        assert_eq!(utf8_string(parts(&[b""])), Ok(String::new()));
        // The owner stops halfway: no other format is asked for, and the start is not the text.
        assert_eq!(
            utf8_string(parts(&[b"made-"])),
            Err(ClipboardError::NoAnswer)
        );
        let mut broken = parts(&[b"made-"]);
        broken.push(Breaks);
        assert_eq!(utf8_string(broken), Err(ClipboardError::Unreadable));
    }

    /// At each call of the display, before a text has started to come and after.
    #[test]
    fn a_display_that_fails_ends_the_read() {
        let mut in_parts = parts(&[]);
        in_parts.extend([Happens(Happened::NewValue), Breaks]);
        for steps in [
            vec![Unsent],
            vec![Breaks],
            vec![Happens(ANSWER), Breaks],
            in_parts,
        ] {
            assert_eq!(utf8_string(steps), Err(ClipboardError::Unreadable));
        }
    }

    #[test]
    fn what_else_happens_is_passed_over() {
        let mut steps = vec![Happens(Happened::NewValue), Happens(Happened::Other)];
        steps.extend(parts(&[]));
        steps.extend([Happens(Happened::Other), Happens(REFUSED)]);
        steps.extend([Happens(Happened::NewValue), Holds(Kind::Asked, b"made-up")]);
        steps.extend([Happens(Happened::NewValue), Holds(Kind::Asked, b"")]);
        assert_eq!(utf8_string(steps), Ok("made-up".to_owned()));
    }

    #[test]
    fn no_property_is_not_the_end_of_a_text_in_parts() {
        let mut steps = parts(&[b"made-"]);
        steps.extend([Happens(Happened::NewValue), Holds(Kind::NoProperty, b"")]);
        assert_eq!(utf8_string(steps.clone()), Err(ClipboardError::NoAnswer));
        steps.extend([Happens(Happened::NewValue), Holds(Kind::Asked, b"up")]);
        steps.extend([Happens(Happened::NewValue), Holds(Kind::Asked, b"")]);
        assert_eq!(utf8_string(steps), Ok("made-up".to_owned()));
    }

    /// An announcement of parts, and parts that are all of another type.
    fn other_parts(parts: &[&'static [u8]]) -> Vec<Step> {
        let mut steps = vec![Happens(ANSWER), Holds(Kind::Incr, b"")];
        steps.extend(
            parts
                .iter()
                .flat_map(|part| [Happens(Happened::NewValue), Holds(Kind::Other, part)]),
        );
        steps
    }

    /// `Played` panics when the next format is asked for before the transfer has ended.
    #[test]
    fn parts_of_another_type_are_read_to_their_end_and_are_a_refusal() {
        let next = || ("text/plain;charset=utf-8", whole(b"made-up"));
        // Also when only one part is, the first, a later one or the empty one at the end.
        let part = |kind, bytes| [Happens(Happened::NewValue), Holds(kind, bytes)];
        let mixed = |kinds: [Kind; 3]| {
            let mut steps = parts(&[]);
            for (kind, bytes) in kinds.into_iter().zip([&b"an "[..], b"image", b""]) {
                steps.extend(part(kind, bytes));
            }
            steps
        };
        use Kind::{Asked, Other};
        for kinds in [
            [Other, Other, Other],
            [Other, Asked, Asked],
            [Asked, Other, Asked],
            [Asked, Asked, Other],
        ] {
            let got = played(vec![("UTF8_STRING", mixed(kinds)), next()]);
            assert_eq!(got, Ok("made-up".to_owned()), "{kinds:?}");
        }
        // The owner stops halfway: no other format is asked for.
        assert_eq!(
            utf8_string(other_parts(&[b"an "])),
            Err(ClipboardError::NoAnswer)
        );
    }

    #[test]
    fn a_second_announcement_of_parts_cannot_be_read() {
        let mut steps = parts(&[b"made-"]);
        steps.extend([Happens(Happened::NewValue), Holds(Kind::Incr, b"")]);
        assert_eq!(utf8_string(steps), Err(ClipboardError::Unreadable));
    }

    /// The first `n` formats, each refused.
    fn refusals(n: usize) -> Vec<(&'static str, Vec<Step>)> {
        TEXT[..n]
            .iter()
            .map(|format| (*format, vec![Happens(REFUSED)]))
            .collect()
    }

    #[test]
    fn a_refused_format_leads_to_the_next_and_the_order_is_that_of_the_formats() {
        assert_eq!(
            TEXT,
            [
                "UTF8_STRING",
                "text/plain;charset=utf-8",
                "text/plain;charset=UTF-8",
                "STRING",
                "TEXT",
                "text/plain"
            ]
        );
        let mut last = refusals(5);
        last.push(("text/plain", whole(b"made-up")));
        assert_eq!(played(last), Ok("made-up".to_owned()));
        assert_eq!(played(refusals(6)), Err(ClipboardError::NoText));
    }

    #[test]
    fn an_answer_of_another_type_is_a_refusal() {
        for kind in [Kind::Other, Kind::NoProperty] {
            let other = vec![Happens(ANSWER), Holds(kind, b"an image")];
            let got = played(vec![
                ("UTF8_STRING", other),
                ("text/plain;charset=utf-8", whole(b"made-up")),
            ]);
            assert_eq!(got, Ok("made-up".to_owned()), "{kind:?}");
        }
    }

    #[test]
    fn a_string_is_latin_1_and_anything_else_must_be_utf_8() {
        let mut latin = refusals(3);
        latin.push(("STRING", whole(&[b'c', 0xe9])));
        assert_eq!(played(latin), Ok("cé".to_owned()));
        assert_eq!(
            utf8_string(whole(&[b'c', 0xe9])),
            Err(ClipboardError::Unreadable)
        );
        let mut unsaid = refusals(4);
        unsaid.push(("TEXT", whole(&[0xe9])));
        assert_eq!(played(unsaid), Err(ClipboardError::Unreadable));
    }

    fn x11(script: Vec<(&'static str, Vec<Step>)>) -> Linux<Played> {
        Linux::X11(Played::new(script), None)
    }

    #[test]
    fn the_x11_clipboard_gives_its_files_and_its_text() {
        let mut held = x11(vec![("text/uri-list", whole(b"file:///x/a.txt\r\n"))]);
        assert_eq!(held.files(), Ok(vec![PathBuf::from("/x/a.txt")]));
        let mut held = x11(vec![
            ("text/uri-list", vec![Happens(REFUSED)]),
            ("UTF8_STRING", whole(b"made-up")),
        ]);
        assert_eq!(held.files(), Err(()));
        assert_eq!(held.text(), Ok("made-up".to_owned()));
    }

    /// The caller passes over a list it cannot have, so the reader holds the error.
    #[test]
    fn after_a_file_list_that_broke_nothing_more_is_asked() {
        let mut held = x11(vec![("text/uri-list", parts(&[b"file:"]))]);
        assert_eq!(held.files(), Err(()));
        assert_eq!(held.text(), Err(ClipboardError::NoAnswer));
    }

    /// `xclip` answers every request with its text, the one for the file list too, and says that it
    /// is `UTF8_STRING`. A long text comes in parts each time.
    #[test]
    fn a_text_that_also_answers_the_file_list_in_parts_is_read() {
        use crate::clipboard::{Clipboard, Guarded};
        let open = || {
            Ok(x11(vec![
                (
                    "text/uri-list",
                    other_parts(&[b"file:///made-", b"up", b""]),
                ),
                ("UTF8_STRING", parts(&[b"file:///made-", b"up", b""])),
            ]))
        };
        let mut held = Guarded {
            keeps_copies: false,
            over_ssh: false,
            display: None,
            open,
        };
        assert_eq!(held.read(), Ok("file:///made-up".to_owned()));
    }

    /// A list of many files is longer than one reply.
    #[test]
    fn a_file_list_in_parts_is_a_file_list() {
        let mut held = x11(vec![(
            "text/uri-list",
            parts(&[b"file:///x/a", b".txt\r\n", b""]),
        )]);
        assert_eq!(held.files(), Ok(vec![PathBuf::from("/x/a.txt")]));
    }

    /// Through the rules of the parent: a file manager also offers the path as a text.
    #[test]
    fn copied_files_are_refused_before_any_text_is_asked_for() {
        use crate::clipboard::{Clipboard, Guarded};
        let list = || vec![("text/uri-list", whole(b"file:///x/a.txt\r\n"))];
        let open = || Ok(x11(list()));
        let mut held = Guarded {
            keeps_copies: false,
            over_ssh: false,
            display: None,
            open,
        };
        // The script has one request: a second one, for a text, would panic.
        assert_eq!(held.read(), Err(ClipboardError::Files));
    }

    /// A Wayland clipboard that holds a text, one without, one that holds a file and one that fails.
    fn text_only(kind: paste::MimeType) -> Content {
        Ok((kind == paste::MimeType::Text).then(|| b"made-up".to_vec()))
    }

    fn a_file(kind: paste::MimeType) -> Content {
        Ok((kind == paste::MimeType::Specific("text/uri-list"))
            .then(|| b"file:///x/a.txt".to_vec()))
    }

    #[test]
    fn the_wayland_clipboard_gives_its_files_and_its_text_and_has_no_other_to_fall_back_to() {
        let wayland = |get| Linux::<Played>::Wayland(get);
        assert_eq!(wayland(a_file).files(), Ok(vec![PathBuf::from("/x/a.txt")]));
        assert_eq!(wayland(text_only).files(), Err(()));
        assert_eq!(wayland(text_only).text(), Ok("made-up".to_owned()));
        assert_eq!(wayland(a_file).text(), Err(ClipboardError::NoTextOnWayland));
        let mut failing = wayland(|_| Err(ClipboardError::Unreadable));
        assert_eq!(failing.files(), Err(()));
        assert_eq!(failing.text(), Err(ClipboardError::Unreadable));
        assert_eq!(
            wayland(|_| Ok(Some(vec![0xe9]))).text(),
            Err(ClipboardError::Unreadable)
        );
    }

    #[test]
    fn nothing_is_written_to_a_clipboard_here() {
        let mut held = x11(Vec::new());
        assert_eq!(held.probe(), Err(()));
        assert_eq!(
            held.write_marked("made-up"),
            Err(WriteError::NothingWritten)
        );
        assert_eq!(held.empty(), Err(()));
    }

    #[test]
    fn only_file_addresses_are_files() {
        assert_eq!(
            paths(b"file:///x/a.txt\r\nhttps://example.test/\r\n"),
            [PathBuf::from("/x/a.txt")]
        );
        assert!(paths(b"made-up text").is_empty());
    }

    #[test]
    fn the_choice_of_the_clipboard() {
        use ClipboardError::{NoDisplay, Unreadable};
        // WAYLAND_DISPLAY, the probe (`None`: not to be asked), DISPLAY, the choice.
        type Row = (
            Option<&'static str>,
            Option<bool>,
            Option<&'static str>,
            Result<Choice<'static>, ClipboardError>,
        );
        let table: [Row; 10] = [
            (
                Some("wayland-9"),
                Some(true),
                Some(":9"),
                Ok(Choice::Wayland),
            ),
            (Some("wayland-9"), Some(true), None, Ok(Choice::Wayland)),
            (
                Some("wayland-9"),
                Some(false),
                Some(":9"),
                Ok(Choice::X11(":9")),
            ),
            (Some("wayland-9"), Some(false), Some(""), Err(Unreadable)),
            (Some("wayland-9"), Some(false), None, Err(Unreadable)),
            (Some(""), None, Some(":9"), Ok(Choice::X11(":9"))),
            (Some(""), None, None, Err(NoDisplay)),
            (None, None, Some(":9"), Ok(Choice::X11(":9"))),
            (None, None, Some(""), Err(NoDisplay)),
            (None, None, None, Err(NoDisplay)),
        ];
        for (wayland, found, display, want) in table {
            let row = format!("{wayland:?} {found:?} {display:?}");
            let probe = || found.expect("the probe was not to be asked");
            assert_eq!(
                choose(wayland.map(OsStr::new), probe, display),
                want,
                "{row}"
            );
        }
    }

    #[test]
    fn the_unix_prefix_is_dropped_before_a_display_is_opened() {
        for (display, name) in [
            ("unix:9", ":9"),
            ("unix:9.0", ":9.0"),
            (":9", ":9"),
            (":9.1", ":9.1"),
        ] {
            assert_eq!(display_name(display), name);
        }
    }

    #[test]
    fn what_an_x11_event_means() {
        let answer = |property| {
            Event::SelectionNotify(SelectionNotifyEvent {
                response_type: 31,
                sequence: 0,
                time: 0,
                requestor: 1,
                selection: 2,
                target: 3,
                property,
            })
        };
        let changed = |atom, state| {
            Event::PropertyNotify(PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 1,
                atom,
                time: 0,
                state,
            })
        };
        assert_eq!(happened(&answer(7), 7), ANSWER);
        assert_eq!(happened(&answer(x11rb::NONE), 7), REFUSED);
        assert_eq!(
            happened(&changed(7, Property::NEW_VALUE), 7),
            Happened::NewValue
        );
        assert_eq!(happened(&changed(7, Property::DELETE), 7), Happened::Other);
        assert_eq!(
            happened(&changed(8, Property::NEW_VALUE), 7),
            Happened::Other
        );
        assert_eq!(happened(&Event::Unknown(Vec::new()), 7), Happened::Other);
    }

    #[test]
    fn what_the_type_of_a_property_means() {
        let (asked, incr) = (5, 6);
        for (of, want) in [
            (5, Kind::Asked),
            (6, Kind::Incr),
            (x11rb::NONE, Kind::NoProperty),
            (7, Kind::Other),
        ] {
            assert_eq!(kind(of, asked, incr), want, "{of}");
        }
    }

    /// A pipe that breaks.
    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn the_wayland_errors_that_mean_nothing_is_there() {
        assert_eq!(received(Ok(&b"made-up"[..])), Ok(Some(b"made-up".to_vec())));
        assert_eq!(received(Ok(Broken)), Err(ClipboardError::Unreadable));
        for nothing in [paste::Error::ClipboardEmpty, paste::Error::NoMimeType] {
            assert_eq!(received(Err::<Broken, _>(nothing)), Ok(None));
        }
        let io = || std::io::Error::from(std::io::ErrorKind::Other);
        for error in [
            paste::Error::NoSeats,
            paste::Error::SeatNotFound,
            paste::Error::PrimarySelectionUnsupported,
            paste::Error::MissingProtocol {
                name: "made-up",
                version: 1,
            },
            paste::Error::SocketOpenError(io()),
            paste::Error::PipeCreation(io()),
        ] {
            assert_eq!(
                received(Err::<Broken, _>(error)),
                Err(ClipboardError::Unreadable)
            );
        }
    }
}
