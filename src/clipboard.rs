//! The system clipboard, behind a small seam (task 319): `share --clipboard` reads the
//! copied text here and nowhere else, and `get --clipboard` writes a received one (task 320). The
//! text is content: it is never logged or put in an error.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

use crate::commands::{display, log};
use crate::commands::share::MAX_TEXT_LENGTH;

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;

/// Why the clipboard gave no text to share. Our own words, never the library's.
#[derive(Debug, PartialEq, Eq)]
pub enum ClipboardError {
    /// Empty, an image, or (on macOS and Windows) not readable at all.
    NoText,
    /// No text on Wayland, which is read alone even when X11 holds one.
    #[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
    NoTextOnWayland,
    /// Linux without a display.
    #[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
    NoDisplay,
    /// The clipboard cannot be opened, or what it holds is not a text as it should be.
    #[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
    Unreadable,
    /// The program that holds the text, or the display server, did not answer in time.
    #[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
    NoAnswer,
    /// Over SSH the clipboard is the one of the computer the user is connected to, not their own.
    OverSsh,
    /// Copied files: a read can return their list of paths as if it were text.
    Files,
    /// `DISPLAY` names a host: the text could cross the network in the clear.
    RemoteDisplay,
    /// Spaces and line breaks only.
    OnlySpaces,
    /// Longer than a text may be: the number of characters.
    TooLong(usize),
    /// The text is the password: the password was the last thing copied.
    IsPassword,
}

impl fmt::Display for ClipboardError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::NoText => {
                f.write_str("The clipboard holds no text. Copy some text first, or pipe it in: nullseal share - --stdin")?;
                f.write_str(no_text_addition(cfg!(target_os = "macos")))
            }
            Self::NoTextOnWayland => f.write_str(
                "The Wayland clipboard holds no text. Copy some text first, or pipe it in: nullseal share - --stdin",
            ),
            Self::NoDisplay => f.write_str(
                "There is no desktop session here, so there is no clipboard to read. Pipe the text in instead: nullseal share - --stdin",
            ),
            Self::Unreadable => f.write_str("The clipboard cannot be read. Pipe the text in instead: nullseal share - --stdin"),
            Self::NoAnswer => f.write_str(
                "The clipboard did not answer within 10 seconds. Copy the text again, or pipe it in: nullseal share - --stdin",
            ),
            Self::OverSsh => f.write_str(
                "share --clipboard does not work over SSH: it would read the clipboard of the other computer. Pipe the text in instead: nullseal share - --stdin",
            ),
            Self::Files => f.write_str("The clipboard holds files, not text. Share a file with --file <path>."),
            Self::RemoteDisplay => f.write_str(
                "This display may be on another computer, and its clipboard could cross the network unencrypted. Pipe the text in instead: nullseal share - --stdin",
            ),
            Self::OnlySpaces => f.write_str("The clipboard holds only spaces."),
            Self::TooLong(n) => write!(f, "The clipboard holds {n} characters; a text can have at most {MAX_TEXT_LENGTH}."),
            Self::IsPassword => f.write_str(
                "The clipboard holds the password, not the text to share. Copy the text and try again.",
            ),
        }
    }
}

impl std::error::Error for ClipboardError {}

/// What a Mac says more when there is no text.
fn no_text_addition(on_macos: bool) -> &'static str {
    if on_macos {
        ". The terminal may also not be allowed to read the clipboard."
    } else {
        ""
    }
}

/// Why `get --clipboard` is refused, before anything is asked or requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyRefused {
    /// On Linux a copied text lives only as long as the program that copied it.
    NotOnLinux,
    /// The clipboard is the one of the computer the user is connected to, not their own.
    OverSsh,
    CannotOpen,
}

impl fmt::Display for CopyRefused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::NotOnLinux => "get --clipboard does not work on Linux yet: a copied text is gone when the command ends.",
            Self::OverSsh => "get --clipboard does not work over SSH: the text would go to the clipboard of the other computer.",
            Self::CannotOpen => "The clipboard cannot be opened.",
        })?;
        f.write_str(" Run get without --clipboard to print the text.")
    }
}

/// A text that was not copied as it should be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// Nothing of the text is there: what the clipboard holds, if anything, is not ours to clear.
    NothingWritten,
    /// The text, or a part of it, may be there, and without its marks.
    #[cfg_attr(not(any(windows, target_os = "macos", test)), allow(dead_code))]
    Unfinished,
}

/// The clipboard as the commands see it. One that does not say otherwise cannot be copied to.
pub trait Clipboard {
    fn read(&mut self) -> Result<String, ClipboardError>;

    /// Whether a text can be copied, as far as that can be known without reading or writing.
    fn check(&mut self) -> Result<(), CopyRefused> {
        Err(CopyRefused::CannotOpen)
    }

    /// Put `text` there, marked so that the system neither stores it nor sends it on.
    fn write(&mut self, _text: &str) -> Result<(), WriteError> {
        Err(WriteError::NothingWritten)
    }

    /// Empty it; an error means that what was there may still be.
    fn clear(&mut self) -> Result<(), ()> {
        Err(())
    }
}

/// A mark of a copied text on Windows: what it keeps the text away from.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowsMark {
    /// The programs that watch the clipboard.
    Monitors,
    /// The user's other devices.
    Cloud,
    /// The clipboard history (Win+V).
    History,
}

#[cfg(any(windows, test))]
const WINDOWS_MARKS: [WindowsMark; 3] = [WindowsMark::Monitors, WindowsMark::Cloud, WindowsMark::History];

#[cfg(any(windows, test))]
impl WindowsMark {
    /// The clipboard format that carries it.
    fn format(self) -> &'static str {
        match self {
            Self::Monitors => "ExcludeClipboardContentFromMonitorProcessing",
            Self::Cloud => "CanUploadToCloudClipboard",
            Self::History => "CanIncludeInClipboardHistory",
        }
    }
}

/// A step of a copy on macOS.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacStep {
    /// Empty it, for contents that stay on this device: no Universal Clipboard.
    ThisDeviceOnly,
    /// The mark by which clipboard managers know a secret (nspasteboard.org).
    Concealed,
    Text,
}

/// The marks first: no program sees the text without them.
#[cfg(any(target_os = "macos", test))]
const MAC_STEPS: [MacStep; 3] = [MacStep::ThisDeviceOnly, MacStep::Concealed, MacStep::Text];

/// What a system clipboard offers, so the rules over it can be tested without one.
trait Backend {
    /// The copied files; an error means there is no file list.
    fn files(&mut self) -> Result<Vec<PathBuf>, ()>;
    /// The text, or why there is none.
    fn text(&mut self) -> Result<String, ClipboardError>;
    /// Open it and close it again, nothing else.
    fn probe(&mut self) -> Result<(), ()>;
    fn write_marked(&mut self, text: &str) -> Result<(), WriteError>;
    fn empty(&mut self) -> Result<(), ()>;
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
impl Backend for arboard::Clipboard {
    // The read of `share --clipboard` (this and `text`) is not under `caught`; only its opening is
    // (`system()`). An exception here ends the program, and nothing is lost by it.
    fn files(&mut self) -> Result<Vec<PathBuf>, ()> {
        self.get().file_list().map_err(drop)
    }

    fn text(&mut self) -> Result<String, ClipboardError> {
        self.get_text().map_err(|_| ClipboardError::NoText)
    }

    fn probe(&mut self) -> Result<(), ()> {
        // On macOS the library has the clipboard in hand once it is made. On Windows it is
        // opened anew for each call, and another program can hold it.
        #[cfg(windows)]
        {
            if !windows::on_a_visible_desktop() {
                return Err(());
            }
            windows::probe()?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn write_marked(&mut self, text: &str) -> Result<(), WriteError> {
        use arboard::SetExtWindows;
        // The library says nothing when Windows does not know the format of a mark.
        if !WINDOWS_MARKS.iter().all(|mark| windows::register(mark.format())) {
            return Err(WriteError::NothingWritten);
        }
        let copy = WINDOWS_MARKS.iter().fold(self.set(), |copy, mark| match mark {
            WindowsMark::Monitors => copy.exclude_from_monitoring(),
            WindowsMark::Cloud => copy.exclude_from_cloud(),
            WindowsMark::History => copy.exclude_from_history(),
        });
        // The library puts the text there first and then the marks, all before others can look.
        // When a mark fails it leaves the text without it.
        copy.text(text).map_err(|e| match e {
            arboard::Error::ClipboardOccupied => WriteError::NothingWritten,
            _ => WriteError::Unfinished,
        })
    }

    /// Not by the library, which has no "this device only" and sets the mark after the text.
    #[cfg(target_os = "macos")]
    fn write_marked(&mut self, text: &str) -> Result<(), WriteError> {
        use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions, NSPasteboardTypeString};
        use objc2_foundation::{ns_string, NSString};
        // The library was made, so there is a pasteboard: this call does not find none.
        let pasteboard = caught(NSPasteboard::generalPasteboard).ok_or(WriteError::NothingWritten)?;
        write_steps(
            &mut |step| {
                caught(|| match step {
                    MacStep::ThisDeviceOnly => {
                        pasteboard.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
                        true
                    }
                    MacStep::Concealed => pasteboard.setString_forType(ns_string!(""), ns_string!("org.nspasteboard.ConcealedType")),
                    // SAFETY: a constant string of the system.
                    MacStep::Text => pasteboard.setString_forType(&NSString::from_str(text), unsafe { NSPasteboardTypeString }),
                })
            },
            &mut || caught(|| pasteboard.changeCount()),
        )
    }

    /// Not on Linux: `check` refuses there.
    #[cfg(not(any(windows, target_os = "macos")))]
    fn write_marked(&mut self, _text: &str) -> Result<(), WriteError> {
        Err(WriteError::NothingWritten)
    }

    fn empty(&mut self) -> Result<(), ()> {
        caught(|| self.clear()).ok_or(())?.map_err(drop)
    }
}

/// Run a call of the system; `None` when it raised an exception (macOS documents that the
/// pasteboard may, when it cannot be reached). Rust cannot catch one by itself: the process would
/// end, and a one-time text with it. Catching needs unwinding (see `Cargo.toml`).
#[cfg(target_os = "macos")]
fn caught<T>(call: impl FnOnce() -> T) -> Option<T> {
    objc2::exception::catch(std::panic::AssertUnwindSafe(call)).ok()
}

/// Only macOS raises.
#[cfg(not(unix))]
fn caught<T>(call: impl FnOnce() -> T) -> Option<T> {
    Some(call())
}

/// The steps of a copy on macOS, and what one that stops leaves. `step` is `None` when the system
/// raised an exception and `Some(false)` when it said no. `count` reads the pasteboard's change
/// count, `None` when it cannot. When in doubt the answer is `Unfinished`, so that it is cleared: a
/// text that may be there matters more than another program's copy.
#[cfg(any(target_os = "macos", test))]
fn write_steps(
    step: &mut dyn FnMut(MacStep) -> Option<bool>,
    count: &mut dyn FnMut() -> Option<isize>,
) -> Result<(), WriteError> {
    // The count after our last step that was done. Asked each time, as we do not know whether our
    // own writes move it.
    let mut ours = None;
    for next in MAC_STEPS {
        let error = match step(next) {
            Some(true) => {
                ours = count();
                continue;
            }
            // Before the text step nothing of the text can be there.
            _ if next != MacStep::Text => WriteError::NothingWritten,
            // An exception at the text step: the count is not asked.
            None => WriteError::Unfinished,
            // Another program has the clipboard only when both counts are known and differ.
            Some(false) if ours.zip(count()).is_some_and(|(ours, now)| ours != now) => WriteError::NothingWritten,
            Some(false) => WriteError::Unfinished,
        };
        return Err(error);
    }
    Ok(())
}

/// The calls the library does not offer.
#[cfg(windows)]
mod windows {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, OpenClipboard, RegisterClipboardFormatW};
    use windows_sys::Win32::System::StationsAndDesktops::{
        GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
    };

    /// Whether Windows knows the clipboard format `name`, now and until the user signs out.
    pub fn register(name: &str) -> bool {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: a string that ends with a NUL and outlives the call.
        unsafe { RegisterClipboardFormatW(name.as_ptr()) != 0 }
    }

    /// `WSF_VISIBLE`: the window station has a screen.
    const VISIBLE: u32 = 1;

    /// Each window station has a clipboard of its own. In one without a screen (a service, a
    /// remote shell) opening and writing succeed, and nobody can paste the text.
    pub fn on_a_visible_desktop() -> bool {
        let mut flags = USEROBJECTFLAGS { fInherit: 0, fReserved: 0, dwFlags: 0 };
        // SAFETY: the handle of the station is not ours to close, and `flags` is as large as said.
        let known = unsafe {
            let size = std::mem::size_of::<USEROBJECTFLAGS>() as u32;
            GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS, (&raw mut flags).cast(), size, std::ptr::null_mut())
        };
        known != 0 && flags.dwFlags & VISIBLE != 0
    }

    /// As often as the library tries (Chromium's numbers): others hold the clipboard for a moment.
    pub fn probe() -> Result<(), ()> {
        for attempt in 0..6 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            // SAFETY: no pointer is passed (no owner window), and what was opened is closed at
            // once on the same thread.
            unsafe {
                if OpenClipboard(std::ptr::null_mut()) != 0 {
                    CloseClipboard();
                    return Ok(());
                }
            }
        }
        Err(())
    }
}

/// The rules of a read: SSH and the display first (before the clipboard is opened), then files, then text.
struct Guarded<O> {
    /// Whether a copied text outlives this program here.
    keeps_copies: bool,
    /// Whether this program was started over SSH.
    over_ssh: bool,
    display: Option<OsString>,
    open: O,
}

impl<O> Guarded<O> {
    /// Whether a copied text could be pasted by the user. Decided without opening anything.
    fn takes_copies(&self) -> Result<(), CopyRefused> {
        if !self.keeps_copies {
            return Err(CopyRefused::NotOnLinux);
        }
        if self.over_ssh {
            return Err(CopyRefused::OverSsh);
        }
        Ok(())
    }
}

impl<B: Backend, O: FnMut() -> Result<B, ClipboardError>> Clipboard for Guarded<O> {
    fn read(&mut self) -> Result<String, ClipboardError> {
        // Not on Linux: there `DISPLAY` decides, and without a display there is nothing to read.
        if self.keeps_copies && self.over_ssh {
            return Err(ClipboardError::OverSsh);
        }
        // An empty `DISPLAY` is no display. One that is not Unicode is one we do not know.
        if let Some(display) = self.display.as_deref().filter(|d| !d.is_empty()) {
            if !display.to_str().is_some_and(is_local_display) {
                return Err(ClipboardError::RemoteDisplay);
            }
        }
        let mut clipboard = (self.open)()?;
        // Only a list that names a file counts: an X11 owner that answers any request with its
        // text, or a list of web addresses, gives an empty one.
        if clipboard.files().is_ok_and(|files| !files.is_empty()) {
            return Err(ClipboardError::Files);
        }
        clipboard.text()
    }

    fn check(&mut self) -> Result<(), CopyRefused> {
        self.takes_copies()?;
        (self.open)().map_err(drop).and_then(|mut clipboard| clipboard.probe()).map_err(|()| CopyRefused::CannotOpen)
    }

    fn write(&mut self, text: &str) -> Result<(), WriteError> {
        self.takes_copies().map_err(|_| WriteError::NothingWritten)?;
        (self.open)().map_err(|_| WriteError::NothingWritten)?.write_marked(text)
    }

    fn clear(&mut self) -> Result<(), ()> {
        self.takes_copies().map_err(drop)?;
        (self.open)().map_err(drop)?.empty()
    }
}

/// Whether an X11 `DISPLAY` is on this computer: `:N`, `:N.S`, `unix:N`, `unix:N.S`.
/// Anything else, known or not, is not.
fn is_local_display(display: &str) -> bool {
    let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u16>().is_ok();
    let Some((host, rest)) = display.split_once(':') else { return false };
    let (server, screen) = rest.split_once('.').unwrap_or((rest, "0"));
    matches!(host, "" | "unix") && number(server) && number(screen)
}

/// All that is ever said of a text on the clipboard: `24 characters, 1 line`.
fn counts(text: &str) -> String {
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    let (characters, lines) = (text.chars().count(), text.lines().count());
    format!("{characters} character{}, {lines} line{}", plural(characters), plural(lines))
}

/// The content of `share --clipboard` and its password, in this order: read, check, say what
/// was read, and only then ask for the password. A user may copy the password from a password
/// manager while the question waits; read late, the password would be shared. The text is
/// returned exactly as read, and `say` gets counts, never the text. `pipe` says nothing and
/// asks nothing.
pub fn content_and_password(
    clipboard: &mut dyn Clipboard,
    given: Option<String>,
    pipe: bool,
    say: &mut dyn FnMut(&str),
    ask: &mut dyn FnMut() -> String,
) -> Result<(String, String), ClipboardError> {
    let text = clipboard.read()?;
    if text.is_empty() {
        return Err(ClipboardError::NoText);
    }
    // As `share` decides it, so that its own refusals never come after the question.
    if text.trim().is_empty() {
        return Err(ClipboardError::OnlySpaces);
    }
    let characters = text.chars().count();
    if characters > MAX_TEXT_LENGTH {
        return Err(ClipboardError::TooLong(characters));
    }
    let password = if pipe {
        given.unwrap_or_default()
    } else {
        say(&format!("Read from the clipboard: {}", counts(&text)));
        given.unwrap_or_else(ask)
    };
    // A password copied with its line break is still the password; the shared text is not trimmed.
    if text == password || text.trim_end_matches(['\r', '\n']) == password {
        return Err(ClipboardError::IsPassword);
    }
    Ok((text, password))
}

/// What `get` hands over for a content that is not text.
const NOT_TEXT: &str = "(binary data)";

/// What became of the text that `get --clipboard` received.
enum Delivered {
    /// None came: a file, a folder or a sync.
    NoText,
    NotText,
    Copied,
    /// The copy failed, so the text was printed.
    Printed,
}

/// Copy a received text, or print it when that fails: it may be the only one there is. `get`
/// tells the sender that the content is safe only after this returns.
fn copy_or_print(clipboard: &mut dyn Clipboard, print: &mut dyn FnMut(&str), text: &str) -> Delivered {
    if text == NOT_TEXT {
        print(text);
        return Delivered::NotText;
    }
    // Windows programs paste a text only up to its first NUL.
    let written = if text.contains('\0') { Err(WriteError::NothingWritten) } else { clipboard.write(text) };
    let Err(error) = written else {
        log::step(&format!("Copied to the clipboard: {}", counts(text)));
        return Delivered::Copied;
    };
    // Printed first: until then the text exists only in memory, and the clearing can take a while.
    print(text);
    let clean = error == WriteError::NothingWritten || clipboard.clear().is_ok();
    let rest = if clean { "" } else { " Part of the text may be on the clipboard." };
    display::warn(&format!("The text could not be copied to the clipboard, so it is shown instead.{rest}"));
    Delivered::Printed
}

/// `get --clipboard`: check that the clipboard can take a text, run `get`, and copy the text it
/// receives. The exit code. `print` writes a text to stdout, as `get` without the option does.
pub async fn get_and_copy(
    clipboard: &mut dyn Clipboard,
    print: &mut dyn FnMut(&str),
    get: impl AsyncFnOnce(&mut dyn FnMut(&str)) -> anyhow::Result<()>,
) -> i32 {
    // First of all: a one-time share is used up by the request that delivers it.
    if let Err(refused) = clipboard.check() {
        log::error(&refused.to_string());
        return 1;
    }
    let mut delivered = Delivered::NoText;
    if let Err(e) = get(&mut |text: &str| delivered = copy_or_print(clipboard, print, text)).await {
        log::error(&e.to_string());
        return 1;
    }
    match delivered {
        Delivered::Copied => 0,
        Delivered::Printed => 1,
        Delivered::NoText | Delivered::NotText => {
            display::warn("Nothing was copied: --clipboard is for texts.");
            0
        }
    }
}

/// How long a read on Linux may take in all.
#[cfg(all(unix, not(target_os = "macos")))]
const READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// A clipboard whose read has an end. On Linux another program holds the text and may never hand
/// it over, and the display server may never answer. The read runs on a thread of its own, which
/// ends with this program; a second read finds no clipboard.
#[cfg(all(unix, not(target_os = "macos")))]
struct Limited<C>(Option<C>, std::time::Duration);

#[cfg(all(unix, not(target_os = "macos")))]
impl<C: Clipboard + Send + 'static> Clipboard for Limited<C> {
    fn read(&mut self) -> Result<String, ClipboardError> {
        use std::sync::mpsc::{channel, RecvTimeoutError};
        let mut inner = self.0.take().ok_or(ClipboardError::Unreadable)?;
        let (done, answer) = channel();
        std::thread::spawn(move || done.send(inner.read()));
        answer.recv_timeout(self.1).unwrap_or_else(|e| {
            // Not in time, or the reader died.
            Err(if e == RecvTimeoutError::Timeout { ClipboardError::NoAnswer } else { ClipboardError::Unreadable })
        })
    }

    fn check(&mut self) -> Result<(), CopyRefused> {
        self.0.as_mut().map_or(Err(CopyRefused::CannotOpen), Clipboard::check)
    }
}

/// Whether the program was started over SSH, by the value of `SSH_CONNECTION`.
fn started_over_ssh(connection: Option<OsString>) -> bool {
    connection.is_some_and(|connection| !connection.is_empty())
}

/// The real clipboard. `async_main` calls it for `get --clipboard` and hands it to
/// `prepare_share`, which calls it for `share --clipboard`. A test build panics here, so that no
/// test can read the clipboard of whoever runs the suite.
pub fn system() -> Box<dyn Clipboard> {
    #[cfg(test)]
    panic!("a test must not touch the real clipboard");
    #[cfg(not(test))]
    {
        // Only X11 reads `DISPLAY`; macOS and Windows have no such thing.
        #[cfg(all(unix, not(target_os = "macos")))]
        let display = std::env::var_os("DISPLAY");
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        let display = None;
        let keeps_copies = cfg!(any(windows, target_os = "macos"));
        // Set by the SSH server, on every system.
        let over_ssh = started_over_ssh(std::env::var_os("SSH_CONNECTION"));
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        return Box::new(Guarded {
            keeps_copies,
            over_ssh,
            display,
            open: || caught(arboard::Clipboard::new).and_then(Result::ok).ok_or(ClipboardError::NoText),
        });
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let shown = display.clone();
            let open = move || linux::open(shown.as_deref().and_then(|d| d.to_str()));
            Box::new(Limited(Some(Guarded { keeps_copies, over_ssh, display, open }), READ_LIMIT))
        }
    }
}

/// A clipboard in memory for the tests of `get --clipboard`, and what happened, in order.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn note(event: &'static str) {
        EVENTS.with(|e| e.borrow_mut().push(event));
    }

    pub(crate) fn take_events() -> Vec<&'static str> {
        EVENTS.with(|e| std::mem::take(&mut *e.borrow_mut()))
    }

    /// What the user had copied before.
    pub(crate) const BEFORE: &str = "the user's own";

    pub(crate) struct Fake {
        pub refused: Option<CopyRefused>,
        pub fails: Option<WriteError>,
        pub clear_fails: bool,
        pub holds: String,
    }

    impl Fake {
        pub(crate) fn new() -> Self {
            Self { refused: None, fails: None, clear_fails: false, holds: BEFORE.to_owned() }
        }

        /// One whose write fails with `error`.
        pub(crate) fn failing(error: WriteError) -> Self {
            Self { fails: Some(error), ..Self::new() }
        }
    }

    impl Clipboard for Fake {
        fn read(&mut self) -> Result<String, ClipboardError> {
            panic!("get --clipboard never reads the clipboard");
        }

        fn check(&mut self) -> Result<(), CopyRefused> {
            note("check");
            self.refused.map_or(Ok(()), Err)
        }

        /// As Windows does it: a write that fails halfway leaves the text there.
        fn write(&mut self, text: &str) -> Result<(), WriteError> {
            note("write");
            if self.fails != Some(WriteError::NothingWritten) {
                self.holds = text.to_owned();
            }
            self.fails.map_or(Ok(()), Err)
        }

        fn clear(&mut self) -> Result<(), ()> {
            note("clear");
            if self.clear_fails {
                return Err(());
            }
            self.holds.clear();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    /// The guard of the tests of `get --clipboard`: a `get` that reads the clipboard fails them.
    #[test]
    #[should_panic(expected = "get --clipboard never reads the clipboard")]
    fn the_fake_of_get_clipboard_fails_a_read() {
        let _ = fake::Fake::new().read();
    }

    /// A clipboard in memory, holding `files` and `text`.
    #[derive(Clone, Default)]
    struct Held {
        files: Option<Vec<PathBuf>>,
        text: Option<String>,
        /// Another program holds the clipboard.
        busy: bool,
        written: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl Backend for Held {
        fn files(&mut self) -> Result<Vec<PathBuf>, ()> {
            self.files.clone().ok_or(())
        }

        fn text(&mut self) -> Result<String, ClipboardError> {
            self.text.clone().ok_or(ClipboardError::NoText)
        }

        fn probe(&mut self) -> Result<(), ()> {
            if self.busy { Err(()) } else { Ok(()) }
        }

        fn write_marked(&mut self, text: &str) -> Result<(), WriteError> {
            self.probe().map_err(|()| WriteError::NothingWritten)?;
            self.written.borrow_mut().push(text.to_owned());
            Ok(())
        }

        fn empty(&mut self) -> Result<(), ()> {
            self.probe()?;
            self.written.borrow_mut().clear();
            Ok(())
        }
    }

    /// Read `held` with `display`; also how often the clipboard was opened.
    fn read(display: Option<&OsStr>, held: Held) -> (Result<String, ClipboardError>, usize) {
        read_over(false, display, held)
    }

    /// The same, started over SSH or not.
    fn read_over(over_ssh: bool, display: Option<&OsStr>, held: Held) -> (Result<String, ClipboardError>, usize) {
        let mut opened = 0;
        let got = Guarded {
            keeps_copies: true,
            over_ssh,
            display: display.map(OsStr::to_owned),
            open: || {
                opened += 1;
                Ok(held.clone())
            },
        }
        .read();
        (got, opened)
    }

    fn held(files: Option<&[&str]>, text: Option<&str>) -> Held {
        Held { files: files.map(|f| f.iter().map(PathBuf::from).collect()), text: text.map(str::to_owned), ..Held::default() }
    }

    #[test]
    fn the_display_table() {
        for local in [":0", ":0.0", ":99", ":10.1", "unix:0", "unix:0.0"] {
            assert!(is_local_display(local), "{local:?}");
        }
        for other in [
            "host:0", "localhost:10.0", "localhost:0", "127.0.0.1:0", "[::1]:0", "::1:0", "::0", "tcp/host:0", "tcp/:0",
            "unix/:0", "unix/host:0", "unix::0", "/tmp/.X11-unix/X0", "wayland-0", "0", ":", ":.0", ":0.", ":0.x", ":x", ": 0", " :0",
            ":0 ", ":+0", ":-1", "",
        ] {
            assert!(!is_local_display(other), "{other:?}");
        }
    }

    #[test]
    fn a_display_that_names_a_host_is_refused_before_the_clipboard_is_opened() {
        for display in ["localhost:10.0", "host:0"] {
            let got = read(Some(OsStr::new(display)), held(None, Some("made-up")));
            assert_eq!(got, (Err(ClipboardError::RemoteDisplay), 0), "{display}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_display_that_is_not_unicode_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        let got = read(Some(OsStr::from_bytes(b":0\xff")), held(None, Some("made-up")));
        assert_eq!(got, (Err(ClipboardError::RemoteDisplay), 0));
    }

    #[test]
    fn a_local_display_an_empty_one_and_none_are_read() {
        for display in [Some(":0"), Some(""), None] {
            let got = read(display.map(OsStr::new), held(None, Some("made-up")));
            assert_eq!(got, (Ok("made-up".to_owned()), 1), "{display:?}");
        }
    }

    #[test]
    fn copied_files_are_refused_even_when_their_list_also_reads_as_text() {
        let got = read(None, held(Some(&["/x/a.txt"]), Some("file:///x/a.txt\r\n")));
        assert_eq!(got.0, Err(ClipboardError::Files));
    }

    /// An X11 owner that answers the file request with plain text gives a list with no file.
    #[test]
    fn an_empty_file_list_is_not_files() {
        assert_eq!(read(None, held(Some(&[]), Some("made-up"))).0, Ok("made-up".to_owned()));
    }

    #[test]
    fn over_ssh_nothing_is_opened_on_macos_and_windows_and_linux_goes_by_the_display() {
        let read = |keeps_copies, display: Option<&str>| {
            let mut opened = 0;
            let open = || {
                opened += 1;
                Ok(held(None, Some("made-up")))
            };
            let got = Guarded { keeps_copies, over_ssh: true, display: display.map(OsString::from), open }.read();
            (got, opened)
        };
        assert_eq!(read(true, None), (Err(ClipboardError::OverSsh), 0));
        // SSH is asked first: a display that names a host does not change the sentence.
        assert_eq!(read(true, Some("localhost:10.0")), (Err(ClipboardError::OverSsh), 0));
        assert_eq!(read(false, Some("localhost:10.0")), (Err(ClipboardError::RemoteDisplay), 0));
        assert_eq!(read(false, Some(":0")), (Ok("made-up".to_owned()), 1));
    }

    #[test]
    fn a_read_over_ssh_opens_nothing_where_copies_last() {
        assert_eq!(read_over(true, None, held(None, Some("made-up"))), (Err(ClipboardError::OverSsh), 0));
    }

    #[test]
    fn a_display_number_above_16_bits_is_not_local() {
        for local in [":65535", ":0.65535"] {
            assert!(is_local_display(local), "{local:?}");
        }
        for other in [":65536", ":0.65536"] {
            assert!(!is_local_display(other), "{other:?}");
        }
    }

    #[test]
    fn the_sentence_of_a_text_that_is_the_password() {
        assert_eq!(
            ClipboardError::IsPassword.to_string(),
            "The clipboard holds the password, not the text to share. Copy the text and try again."
        );
    }

    #[test]
    fn only_a_mac_adds_to_the_sentence_of_no_text() {
        assert_eq!(no_text_addition(true), ". The terminal may also not be allowed to read the clipboard.");
        assert_eq!(no_text_addition(false), "");
    }

    #[test]
    fn a_call_is_over_ssh_when_ssh_connection_is_set_and_not_empty() {
        assert!(!started_over_ssh(None));
        assert!(!started_over_ssh(Some(OsString::new())));
        assert!(started_over_ssh(Some(OsString::from("made-up"))));
    }

    /// Somewhere to write that fails once, at the first write.
    struct FailsFirst(bool);

    impl fmt::Write for FailsFirst {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            if std::mem::replace(&mut self.0, true) { Ok(()) } else { Err(fmt::Error) }
        }
    }

    /// The two sentences that are written in two parts stop at the first part that cannot be written.
    #[test]
    fn a_sentence_that_cannot_be_written_is_an_error() {
        use fmt::Write;
        assert_eq!(write!(FailsFirst(false), "{}", CopyRefused::NotOnLinux), Err(fmt::Error));
        assert_eq!(write!(FailsFirst(false), "{}", ClipboardError::NoText), Err(fmt::Error));
    }

    #[test]
    fn no_text_is_no_text_and_a_clipboard_that_cannot_be_opened_says_why() {
        assert_eq!(read(None, held(None, None)).0, Err(ClipboardError::NoText));
        for why in [
            ClipboardError::NoText,
            ClipboardError::NoTextOnWayland,
            ClipboardError::NoDisplay,
            ClipboardError::Unreadable,
            ClipboardError::NoAnswer,
        ] {
            let want = format!("{why:?}");
            let mut why = Some(why);
            let open = move || Err::<Held, _>(why.take().expect("opened once"));
            let got = Guarded { keeps_copies: true, over_ssh: false, display: None, open }.read();
            assert_eq!(format!("{:?}", got.unwrap_err()), want);
        }
    }

    // ── the limit of a read (task 336) ──

    /// A clipboard that answers `None` never, `Some("")` by dying, and otherwise what it holds.
    #[cfg(all(unix, not(target_os = "macos")))]
    struct Answers(Option<&'static str>);

    #[cfg(all(unix, not(target_os = "macos")))]
    impl Clipboard for Answers {
        fn read(&mut self) -> Result<String, ClipboardError> {
            let Some(text) = self.0 else {
                loop {
                    std::thread::park();
                }
            };
            assert!(!text.is_empty(), "a reader that dies");
            Ok(text.to_owned())
        }

        fn check(&mut self) -> Result<(), CopyRefused> {
            Err(CopyRefused::NotOnLinux)
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_clipboard_that_does_not_answer_is_given_up() {
        use std::time::Duration;
        assert_eq!(Limited(Some(Answers(None)), Duration::from_millis(50)).read(), Err(ClipboardError::NoAnswer));
        // The sentence names the limit.
        assert_eq!(READ_LIMIT, Duration::from_secs(10));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_reader_that_answers_is_heard_one_that_dies_is_unreadable_and_none_reads_twice() {
        let limit = std::time::Duration::from_secs(60);
        let mut clipboard = Limited(Some(Answers(Some("made-up"))), limit);
        assert_eq!(clipboard.check(), Err(CopyRefused::NotOnLinux));
        assert_eq!(clipboard.read(), Ok("made-up".to_owned()));
        assert_eq!(clipboard.read(), Err(ClipboardError::Unreadable));
        assert_eq!(clipboard.check(), Err(CopyRefused::CannotOpen));
        assert_eq!(Limited(Some(Answers(Some(""))), limit).read(), Err(ClipboardError::Unreadable));
    }

    /// The fake would take a write and a clear; `Limited` hands it neither.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_clipboard_with_a_limit_takes_no_write_and_no_clear() {
        let _ = fake::take_events();
        let mut clipboard = Limited(Some(fake::Fake::new()), std::time::Duration::from_secs(60));
        assert_eq!(clipboard.write("made-up"), Err(WriteError::NothingWritten));
        assert_eq!(clipboard.clear(), Err(()));
        assert_eq!(fake::take_events(), [""; 0]);
    }

    // ── read, check, say, then ask ──

    /// A clipboard whose text changes when the password is asked for, and the events in order.
    struct Script {
        text: std::rc::Rc<std::cell::RefCell<Result<String, ClipboardError>>>,
        events: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl Clipboard for Script {
        fn read(&mut self) -> Result<String, ClipboardError> {
            self.events.borrow_mut().push("read".to_owned());
            match &*self.text.borrow() {
                Ok(t) => Ok(t.clone()),
                Err(ClipboardError::Files) => Err(ClipboardError::Files),
                Err(_) => Err(ClipboardError::NoText),
            }
        }
    }

    struct Run {
        got: Result<(String, String), ClipboardError>,
        events: Vec<String>,
    }

    /// `content_and_password` over `text`; a password question answers `typed`, and the
    /// password is copied over the text while it waits.
    fn run(text: Result<&str, ClipboardError>, given: Option<&str>, pipe: bool, typed: &str) -> Run {
        let text = std::rc::Rc::new(std::cell::RefCell::new(text.map(str::to_owned)));
        let events = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut clipboard = Script { text: text.clone(), events: events.clone() };
        let got = content_and_password(
            &mut clipboard,
            given.map(str::to_owned),
            pipe,
            &mut |line| events.borrow_mut().push(line.to_owned()),
            &mut || {
                events.borrow_mut().push("ask".to_owned());
                *text.borrow_mut() = Ok(typed.to_owned());
                typed.to_owned()
            },
        );
        let events = events.borrow().clone();
        Run { got, events }
    }

    fn pair(a: &str, b: &str) -> Result<(String, String), ClipboardError> {
        Ok((a.to_owned(), b.to_owned()))
    }

    #[test]
    fn the_text_is_read_and_counted_before_the_password_is_asked_and_the_first_text_is_shared() {
        let run = run(Ok("the text to share canary!"), None, false, "typed-pw");
        assert_eq!(run.events, ["read", "Read from the clipboard: 25 characters, 1 line", "ask"]);
        assert_eq!(run.got, pair("the text to share canary!", "typed-pw"));
    }

    #[test]
    fn a_given_password_is_not_asked_for() {
        let run = run(Ok("made-up"), Some("given-pw"), false, "x");
        assert_eq!(run.events, ["read", "Read from the clipboard: 7 characters, 1 line"]);
        assert_eq!(run.got, pair("made-up", "given-pw"));
    }

    #[test]
    fn pipe_says_nothing_and_asks_nothing() {
        for (given, password) in [(Some("given-pw"), "given-pw"), (None, "")] {
            let run = run(Ok("made-up"), given, true, "x");
            assert_eq!(run.events, ["read"]);
            assert_eq!(run.got, pair("made-up", password));
        }
    }

    #[test]
    fn the_count_line() {
        for (text, line) in [
            ("a", "1 character, 1 line"),
            ("ab\n", "3 characters, 1 line"),
            ("ab\r\n", "4 characters, 1 line"),
            ("a\nb", "3 characters, 2 lines"),
            ("a\n\n", "3 characters, 2 lines"),
            ("é🔑", "2 characters, 1 line"),
        ] {
            let run = run(Ok(text), Some("given-pw"), false, "x");
            assert_eq!(run.events[1], format!("Read from the clipboard: {line}"), "{text:?}");
        }
    }

    #[test]
    fn the_text_is_shared_exactly_as_read() {
        for text in ["a\r\nb\r\n", "trailing\n", "nul\0inside", "  spaces around  ", "\temoji 🔑 é\r"] {
            assert_eq!(run(Ok(text), Some("given-pw"), false, "x").got, pair(text, "given-pw"), "{text:?}");
        }
    }

    #[test]
    fn a_text_that_cannot_be_shared_is_refused_before_the_password_is_asked() {
        let too_long = "é".repeat(MAX_TEXT_LENGTH + 1);
        for (text, want, sentence) in [
            (Err(ClipboardError::NoText), ClipboardError::NoText, "The clipboard holds no text. Copy some text first, or pipe it in: nullseal share - --stdin"),
            (Ok(""), ClipboardError::NoText, "The clipboard holds no text."),
            (Err(ClipboardError::Files), ClipboardError::Files, "The clipboard holds files, not text. Share a file with --file <path>."),
            (Ok(" \r\n\t\u{a0} "), ClipboardError::OnlySpaces, "The clipboard holds only spaces."),
            (
                Ok(too_long.as_str()),
                ClipboardError::TooLong(100_001),
                "The clipboard holds 100001 characters; a text can have at most 100000.",
            ),
        ] {
            let run = run(text, None, false, "typed-pw");
            assert_eq!(run.events, ["read"], "{want:?}: nothing said, nothing asked");
            assert!(want.to_string().starts_with(sentence), "{want}");
            assert_eq!(run.got, Err(want));
        }
    }

    #[test]
    fn the_sentences_that_send_the_user_to_stdin_name_a_call_that_works() {
        let none = ClipboardError::NoText.to_string();
        if cfg!(target_os = "macos") {
            assert!(none.contains("nullseal share - --stdin. The terminal may also"), "{none}");
        } else {
            assert_eq!(none, "The clipboard holds no text. Copy some text first, or pipe it in: nullseal share - --stdin");
        }
        assert_eq!(
            ClipboardError::RemoteDisplay.to_string(),
            "This display may be on another computer, and its clipboard could cross the network unencrypted. Pipe the text in instead: nullseal share - --stdin"
        );
        // Each is a fixed sentence: none can hold a text.
        for (error, sentence) in [
            (
                ClipboardError::NoTextOnWayland,
                "The Wayland clipboard holds no text. Copy some text first, or pipe it in: nullseal share - --stdin",
            ),
            (
                ClipboardError::NoDisplay,
                "There is no desktop session here, so there is no clipboard to read. Pipe the text in instead: nullseal share - --stdin",
            ),
            (ClipboardError::Unreadable, "The clipboard cannot be read. Pipe the text in instead: nullseal share - --stdin"),
            (
                ClipboardError::NoAnswer,
                "The clipboard did not answer within 10 seconds. Copy the text again, or pipe it in: nullseal share - --stdin",
            ),
        ] {
            assert_eq!(error.to_string(), sentence);
        }
    }

    #[test]
    fn the_sentence_of_a_read_over_ssh() {
        assert_eq!(
            ClipboardError::OverSsh.to_string(),
            "share --clipboard does not work over SSH: it would read the clipboard of the other computer. Pipe the text in instead: nullseal share - --stdin"
        );
    }

    /// Characters, not bytes: 100,000 two-byte characters are shared.
    #[test]
    fn a_text_of_the_longest_length_is_shared() {
        let longest = "é".repeat(MAX_TEXT_LENGTH);
        assert_eq!(run(Ok(&longest), Some("given-pw"), false, "x").got, pair(&longest, "given-pw"));
    }

    #[test]
    fn the_password_as_the_text_is_refused() {
        let asked = run(Ok("s3cret-pw"), None, false, "s3cret-pw");
        assert_eq!(asked.got, Err(ClipboardError::IsPassword));
        assert_eq!(asked.events.last().unwrap(), "ask");
        assert_eq!(run(Ok("s3cret-pw"), Some("s3cret-pw"), false, "x").got, Err(ClipboardError::IsPassword));
        assert_eq!(run(Ok("s3cret-pw"), Some("s3cret-pw"), true, "x").got, Err(ClipboardError::IsPassword));
        // Copied with its line break, it is still the password.
        for copied in ["s3cret-pw\n", "s3cret-pw\r\n"] {
            assert_eq!(run(Ok(copied), Some("s3cret-pw"), false, "x").got, Err(ClipboardError::IsPassword), "{copied:?}");
        }
        // So is one that itself ends with a line break.
        assert_eq!(run(Ok("s3cret-pw\n"), Some("s3cret-pw\n"), false, "x").got, Err(ClipboardError::IsPassword));
    }

    #[test]
    fn no_refusal_and_no_line_holds_the_text() {
        let canary = "CLIPBOARD-CANARY";
        let long = canary.repeat(10_000);
        let _ = crate::commands::log::take_captured();
        for run in [
            run(Ok(canary), Some("given-pw"), false, "x"),
            run(Ok(canary), Some(canary), false, "x"),
            run(Ok(&long), None, false, "x"),
        ] {
            let shown = format!("{:?} {}", run.events, run.got.err().map(|e| format!("{e} {e:?}")).unwrap_or_default());
            assert!(!shown.contains(canary), "{shown}");
        }
        // The logger itself, at any verbosity: a refusal logs nothing of the text.
        let logged = crate::commands::log::take_captured();
        assert!(logged.iter().all(|l| !l.contains(canary)), "a refusal logged the text");
    }

    // ── get --clipboard (task 320) ──

    /// The check of a clipboard that keeps copies or not, over SSH or not, and is `held`, or
    /// cannot be made. Also how often it was opened.
    fn check(keeps_copies: bool, over_ssh: bool, held: Option<Held>) -> (Result<(), CopyRefused>, usize) {
        let mut opened = 0;
        let got = Guarded {
            keeps_copies,
            over_ssh,
            display: None,
            open: || {
                opened += 1;
                held.clone().ok_or(ClipboardError::Unreadable)
            },
        }
        .check();
        (got, opened)
    }

    #[test]
    fn a_copy_is_refused_where_it_would_not_last_and_where_the_clipboard_cannot_be_opened() {
        let busy = Held { busy: true, ..Held::default() };
        assert_eq!(check(true, false, Some(Held::default())), (Ok(()), 1));
        assert_eq!(check(true, false, Some(busy)), (Err(CopyRefused::CannotOpen), 1));
        assert_eq!(check(true, false, None), (Err(CopyRefused::CannotOpen), 1));
        // Never opened, and Linux comes first: there a copy does not work without SSH either.
        for held in [Some(Held::default()), None] {
            assert_eq!(check(true, true, held.clone()), (Err(CopyRefused::OverSsh), 0));
            assert_eq!(check(false, false, held.clone()), (Err(CopyRefused::NotOnLinux), 0));
            assert_eq!(check(false, true, held), (Err(CopyRefused::NotOnLinux), 0));
        }
    }

    #[test]
    fn the_sentences_of_a_refused_copy() {
        assert_eq!(
            CopyRefused::NotOnLinux.to_string(),
            "get --clipboard does not work on Linux yet: a copied text is gone when the command ends. Run get without --clipboard to print the text."
        );
        assert_eq!(
            CopyRefused::OverSsh.to_string(),
            "get --clipboard does not work over SSH: the text would go to the clipboard of the other computer. Run get without --clipboard to print the text."
        );
        assert_eq!(
            CopyRefused::CannotOpen.to_string(),
            "The clipboard cannot be opened. Run get without --clipboard to print the text."
        );
    }

    #[test]
    fn a_clipboard_that_can_only_be_read_refuses_a_copy() {
        let mut script = Script { text: std::rc::Rc::new(std::cell::RefCell::new(Ok(String::new()))), events: Default::default() };
        assert_eq!(script.check(), Err(CopyRefused::CannotOpen));
        assert_eq!(script.write("made-up"), Err(WriteError::NothingWritten));
        assert_eq!(script.clear(), Err(()));
    }

    /// What reaches the system clipboard. A real one cannot be written in a test, so the marks
    /// are held by the lists below, from which the real writers take them.
    #[test]
    fn a_text_is_written_as_it_is_and_cleared_where_copies_last() {
        let text = "a\r\nb 🔑\r\n";
        let open = |keeps_copies, over_ssh, held: Option<Held>| Guarded { keeps_copies, over_ssh, display: None, open: move || held.clone().ok_or(ClipboardError::Unreadable) };
        let held = Held::default();
        let mut clipboard = open(true, false, Some(held.clone()));
        assert_eq!(clipboard.write(text), Ok(()));
        assert_eq!(*held.written.borrow(), [text]);
        assert_eq!(clipboard.clear(), Ok(()));
        assert!(held.written.borrow().is_empty());

        let busy = Held { busy: true, ..Held::default() };
        let refusing = [(true, false, Some(busy)), (true, false, None), (false, false, Some(held.clone())), (true, true, Some(held.clone()))];
        for (keeps_copies, over_ssh, held) in refusing {
            let mut clipboard = open(keeps_copies, over_ssh, held);
            assert_eq!((clipboard.write(text), clipboard.clear()), (Err(WriteError::NothingWritten), Err(())));
        }
        assert!(held.written.borrow().is_empty(), "nothing is written on Linux or over SSH");
    }

    #[test]
    fn the_marks_of_each_system() {
        assert_eq!(
            WINDOWS_MARKS.map(WindowsMark::format),
            ["ExcludeClipboardContentFromMonitorProcessing", "CanUploadToCloudClipboard", "CanIncludeInClipboardHistory"]
        );
        assert_eq!(MAC_STEPS, [MacStep::ThisDeviceOnly, MacStep::Concealed, MacStep::Text]);
    }

    /// `write_steps` over steps that end as `ends` says and reads of the change count that give
    /// `counts`, in order. Also what it asked for, in order.
    fn mac_copy(ends: [Option<bool>; 3], counts: &[Option<isize>]) -> (Result<(), WriteError>, Vec<String>) {
        let asked = std::cell::RefCell::new(Vec::new());
        let mut counts = counts.iter();
        let got = write_steps(
            &mut |step| {
                asked.borrow_mut().push(format!("{step:?}"));
                ends[MAC_STEPS.iter().position(|s| *s == step).expect("a step of the list")]
            },
            &mut || {
                asked.borrow_mut().push("count".to_owned());
                *counts.next().expect("no more reads of the count than listed")
            },
        );
        (got, asked.into_inner())
    }

    const DONE: Option<bool> = Some(true);
    const NO: Option<bool> = Some(false);
    const RAISED: Option<bool> = None;

    #[test]
    fn a_copy_on_macos_reads_the_count_after_each_step_that_is_done() {
        let got = mac_copy([DONE; 3], &[Some(1), Some(2), Some(3)]);
        assert_eq!(got.0, Ok(()));
        assert_eq!(got.1, ["ThisDeviceOnly", "count", "Concealed", "count", "Text", "count"]);
    }

    /// Nothing of the text can be there yet, so nothing is cleared, and the count is not asked.
    #[test]
    fn a_copy_on_macos_that_stops_before_the_text_wrote_nothing() {
        for end in [NO, RAISED] {
            let got = mac_copy([end, DONE, DONE], &[]);
            assert_eq!(got, (Err(WriteError::NothingWritten), vec!["ThisDeviceOnly".to_owned()]), "{end:?}");
            // Whether or not another program has taken the clipboard since.
            let got = mac_copy([DONE, end, DONE], &[Some(1)]);
            assert_eq!(got.0, Err(WriteError::NothingWritten), "{end:?}");
            assert_eq!(got.1, ["ThisDeviceOnly", "count", "Concealed"], "{end:?}");
        }
    }

    /// The counts: after step 1, after step 2, and after the NO.
    #[test]
    fn a_no_at_the_text_on_macos_is_cleared_unless_another_program_has_the_clipboard() {
        for (counts, want) in [
            // Our own steps moved the count, and nothing has since.
            ([Some(1), Some(2), Some(2)], WriteError::Unfinished),
            // Our own writes do not move it.
            ([Some(1), Some(1), Some(1)], WriteError::Unfinished),
            ([Some(1), Some(2), Some(3)], WriteError::NothingWritten),
            // A count that could not be read, after step 2 or now.
            ([Some(1), None, Some(3)], WriteError::Unfinished),
            ([Some(1), Some(2), None], WriteError::Unfinished),
            ([None, None, None], WriteError::Unfinished),
        ] {
            let got = mac_copy([DONE, DONE, NO], &counts);
            assert_eq!(got.0, Err(want), "{counts:?}");
            assert_eq!(got.1, ["ThisDeviceOnly", "count", "Concealed", "count", "Text", "count"], "{counts:?}");
        }
    }

    #[test]
    fn an_exception_at_the_text_on_macos_is_cleared_without_asking_the_count() {
        let got = mac_copy([DONE, DONE, RAISED], &[Some(1), Some(2)]);
        assert_eq!(got.0, Err(WriteError::Unfinished));
        assert_eq!(got.1, ["ThisDeviceOnly", "count", "Concealed", "count", "Text"]);
    }

    // The two tests below are the only proof that an exception is caught in our build. They touch no
    // pasteboard. The Mac trial runs them by the prefix `mac_exception_`, which no other test has.

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_exception_thrown_is_caught() {
        use objc2::exception::{throw, Exception};
        use objc2::rc::Retained;
        use objc2::runtime::NSObject;
        // SAFETY: any object can be thrown, and nothing is asked of this one.
        let thrown: Retained<Exception> = unsafe { Retained::cast_unchecked(NSObject::new()) };
        assert_eq!(caught(|| -> () { throw(thrown) }), None);
        assert_eq!(caught(|| 7), Some(7));
    }

    /// One the system raises itself: a part of a string from beyond its end.
    #[cfg(target_os = "macos")]
    #[test]
    fn mac_exception_of_the_system_is_caught() {
        use objc2_foundation::NSString;
        assert!(caught(|| NSString::from_str("a").substringFromIndex(5)).is_none());
        assert_eq!(caught(|| 7), Some(7));
    }

    #[test]
    fn the_counts_of_a_copied_text_and_of_a_read_one_are_the_same() {
        assert_eq!(counts("a"), "1 character, 1 line");
        assert_eq!(counts("é🔑\r\nb\r\n"), "7 characters, 2 lines");
    }

    #[test]
    #[should_panic(expected = "a test must not touch the real clipboard")]
    fn a_test_cannot_make_the_real_clipboard() {
        let _ = system();
    }
}
