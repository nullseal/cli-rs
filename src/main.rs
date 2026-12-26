use clap::{Args, Parser, Subcommand};
use std::io::{self, Write};

mod answers;
mod api;
mod api_share;
mod archive;
mod clip;
mod clipboard;
mod commands;
mod crypto;
mod envelope;
/// Wire-tap regression tests for the encryption invariant (CLAUDE.md).
#[cfg(test)]
mod encryption_invariant;
/// Test-only fake core (HTTP routes + `/p2p` signaling) for the join-proof tests.
#[cfg(test)]
mod fake_core;
mod get_route;
mod ids;
mod local;
mod local_server;
mod p2p;
mod retry;
mod safe_dir;
mod share_proof;
mod site;
mod tls_provider;
mod transfer;
mod walker;
mod webrtc;

#[derive(Parser)]
#[command(name = "nullseal", about = "Encrypted sharing CLI", version,
    after_help = "\x1b[1;4mGlobal options:\x1b[0m
      --pipe             Machine-friendly: result to stdout, no logs (conflicts with --verbose)
      --verbose          Verbose: print the full lifecycle/transport event stream
      --stdin            Read content from stdin instead of argument

\x1b[1;4mShare options:\x1b[0m
  -p, --password <PW>    Encryption password (prompted if omitted)
      --upload           Short-time upload (default)
      --p2p              Peer-to-peer transfer via server signaling
      --local            Fully local transfer (implies --p2p)
  -m, --mode <MODE>      Mode alias: upload | p2p | local
      --text             Share as text (default)
      --file             Share as file
      --pwd              Share as a password-type secret
      --clipboard        Share the text on the clipboard
      --zip              Pack a directory into one <folder>.zip and share that
                         (all modes; required for folders in upload mode)
      --sync             Transfer a directory's files directly, no archive; unchanged
                         files are skipped by hash (--p2p / --local only)
      --exclude <PAT>    Exclude files matching a gitignore-style pattern
                         (repeatable; requires --zip or --sync)
      --exclude-from <F> Read gitignore-style patterns from a file (repeatable;
                         requires --zip or --sync; applied before --exclude)
  -t, --type <TYPE>      Type alias: txt | file | pwd | zip | sync
  -T, --ttl <TTL>        Expiration: e.g. 1h, 24h, 3d, 7d, or never (default: 24h;
                         max: server-configured, default 7d; never requires the
                         server's no-expiry opt-in; upload mode only)
  -1, --one-time         One-time read (always on for server shares)
  -a, --address <ADDR>   Bind address for local transfer

\x1b[1;4mGet options:\x1b[0m
  -p, --password <PW>    Encryption password (prompted if omitted)
  -o, --output <DIR>     Output directory for received files
      --local            Discover sender via mDNS on local network
  -a, --address <ADDR>   Direct host:port for local transfer (skips mDNS)
      --no-extract       Keep a received folder share as <folder>.zip (skip auto-extract;
                         ignored on a --sync transfer, where there is no archive)
      --replace-delete   Mirror: overwrite same-name files AND delete files in the
                         destination that the sender no longer has
  -y, --yes              Confirm a --replace-delete prune whose source list is empty
      --clipboard        Put a received text on the clipboard instead of printing it (macOS, Windows)

\x1b[1;4mManage options:\x1b[0m
  -c, --command <CMD>    Action: replace | destroy
      --replace          Replace share content (shorthand for -c replace)
      --destroy          Destroy share permanently (shorthand for -c destroy)
  -y, --yes              Skip the destroy confirmation prompt (for scripts)
  -p, --password <PW>    Encryption password (required for replace)
      --text             Replace with text content (default)
      --file             Replace with file content
      --pwd              Replace with a password-type secret
  -t, --type <TYPE>      Type alias: txt | file | pwd (must match original)

\x1b[1;4mCheck options:\x1b[0m
  nullseal check server          Full backend diagnostic (config, DNS, TCP/TLS,
                                 web, core API, create-session, signaling, STUN, TURN)
  nullseal check turn            STUN/TURN reachability subset (is UDP/relay blocked?)
                                 and the relay port test (result does not change the exit code)
  -s, --server <URL>             Override core API base (default: CLI_APPS_CORE_URL)
      --verbose                  Full per-probe checklist + IPs/URLs/srflx/relayed-addr
  Exit 0 only when the critical checks pass; non-zero otherwise.

\x1b[1;4mExamples:\x1b[0m
  nullseal share \"hello world\" -p mypass
  nullseal share --clipboard
  nullseal share \"secret\" -p mypass -T 1h
  nullseal share \"secret\" -p mypass -T never
  nullseal share ./doc.pdf -p mypass --file
  nullseal share ./myfolder -p mypass --zip
  nullseal share ./myfolder -p mypass --zip --exclude '*.log' --exclude 'node_modules/'
  nullseal share ./myfolder -p mypass --sync --local
  nullseal share ./myfolder -p mypass --sync --local -a 192.168.1.5 \\
      --exclude-from ~/.nullseal-ignore
  nullseal get <SYNC-URL> -p mypass -o ./mirror --replace-delete
  nullseal share \"secret\" -p mypass --p2p
  nullseal share \"secret\" -p mypass --local
  nullseal share \"secret\" -p mypass --local -a 192.168.1.5
  nullseal get <URL> -p mypass
  nullseal get <URL> --clipboard
  nullseal get -p mypass --local
  nullseal manage \"id@secret\" --replace \"new content\" -p mypass
  nullseal manage \"id@secret\" --destroy
  nullseal check server
  nullseal check server --verbose
  nullseal check turn
  nullseal check server -s https://core.staging.nullseal.com"
)]
struct Cli {
    /// Machine-friendly output: write only the result to stdout, no logs, exit code only
    #[arg(long, global = true)]
    pipe: bool,

    /// Verbose output: print the full lifecycle/transport event stream (conflicts with --pipe)
    #[arg(long, global = true, conflicts_with = "pipe")]
    verbose: bool,

    /// Read content from stdin instead of argument
    #[arg(long, global = true)]
    stdin: bool,

    /// Force relay-only mode (TURN relay, no direct/srflx candidates)
    #[arg(long, global = true, hide = true)]
    relay_only: bool,

    #[command(subcommand)]
    command: Commands,
}

// The arguments of `share`, a struct of their own so that the order of a call can be tested.
// No doc comment: clap would take it for the help of the command.
#[derive(Args)]
struct ShareArgs {
    #[arg(required_unless_present = "clipboard")]
    content: Option<String>,
    #[arg(long, conflicts_with_all = ["content", "stdin", "file", "zip", "sync"], help = "Share the text on the clipboard")]
    clipboard: bool,
    #[arg(short, long, help = "Encryption password (prompted if omitted)")]
    password: Option<String>,
    // -- value-based flags --
    #[arg(short, long, help = "Transfer mode (alias for the booleans): upload | p2p | local")]
    mode: Option<String>,
    #[arg(short = 't', long = "type", help = "Content type (alias for the booleans): txt | file | pwd | zip | sync")]
    content_type: Option<String>,
    // -- boolean flags --
    #[arg(long, help = "Share as file")]
    file: bool,
    #[arg(long, help = "Share as text (default)")]
    text: bool,
    #[arg(long, help = "Share as a password-type secret")]
    pwd: bool,
    #[arg(long, help = "Pack a directory into a zip and share it as <folder>.zip (required for folder shares in upload mode)")]
    zip: bool,
    #[arg(long, help = "Transfer a directory's files directly, no archive; unchanged files are skipped by hash (--p2p / --local only)")]
    sync: bool,
    #[arg(long = "exclude", value_name = "PATTERN",
          help = "Exclude files matching a gitignore-style pattern (repeatable; requires --zip or --sync)")]
    exclude: Vec<String>,
    #[arg(long = "exclude-from", value_name = "FILE",
          help = "Read gitignore-style patterns from a file (repeatable; requires --zip or --sync)")]
    exclude_from: Vec<String>,
    #[arg(long, help = "Peer-to-peer transfer via server signaling")]
    p2p: bool,
    #[arg(long, help = "Short-time upload (default)")]
    upload: bool,
    #[arg(long, help = "Fully local transfer (implies --p2p)")]
    local: bool,
    #[arg(short = 'a', long = "address",
          help = "Bind address for local transfer (default: auto-detect)")]
    address: Option<String>,
    #[arg(short = 'T', long = "ttl",
          help = "Expiration: e.g. 1h, 24h, 3d, 7d, or never (default: 24h; max: server-configured, default 7d; never requires the server's no-expiry opt-in and applies to upload shares only)")]
    ttl: Option<String>,
    #[arg(short = '1', long = "one-time", default_value_t = true,
          help = "One-time read (always on for server shares)")]
    one_time: bool,
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "Encrypt and share content")]
    Share(ShareArgs),
    #[command(about = "Retrieve and decrypt a share")]
    Get {
        #[arg(help = "Share URL or share ID (omit with --local to discover)")]
        url: Option<String>,
        #[arg(short, long, help = "Encryption password (prompted if omitted)")]
        password: Option<String>,
        #[arg(short, long, help = "Output directory for received files")]
        output: Option<String>,
        // -- boolean flag --
        #[arg(long, help = "Discover sender via mDNS on local network (or use -a for a direct address)")]
        local: bool,
        #[arg(short = 'a', long = "address",
              help = "Direct host:port for local transfer (skip mDNS discovery)")]
        address: Option<String>,
        #[arg(long = "no-extract", help = "Keep a received folder share as <folder>.zip (skip auto-extract; ignored on a --sync transfer)")]
        no_extract: bool,
        #[arg(long = "replace-delete",
              help = "Mirror the sender: overwrite same-name files and delete destination files the sender no longer has")]
        replace_delete: bool,
        #[arg(short = 'y', long = "yes",
              help = "Confirm a --replace-delete prune whose source file list is empty")]
        yes: bool,
        #[arg(long, help = "Put a received text on the clipboard instead of printing it (macOS, Windows)")]
        clipboard: bool,
    },
    #[command(about = "Replace or destroy a share using an owner code")]
    Manage {
        #[arg(help = "Owner code (format: shareId@secret)")]
        owner_code: String,
        #[arg(short, long, help = "Encryption password (required for replace)")]
        password: Option<String>,
        #[arg(help = "New content (for replace)")]
        content: Option<String>,
        // -- action flags --
        #[arg(short = 'c', long = "command", help = "Action: replace or destroy")]
        action: Option<String>,
        #[arg(long, help = "Replace share content (shorthand for -c replace)")]
        replace: bool,
        #[arg(long, help = "Destroy share permanently (shorthand for -c destroy)")]
        destroy: bool,
        #[arg(short = 'y', long = "yes", help = "Skip the destroy confirmation prompt")]
        yes: bool,
        // -- content type (must match the original share) --
        #[arg(short = 't', long = "type", help = "Content type (alias for the booleans): txt | file | pwd")]
        content_type: Option<String>,
        #[arg(long, help = "Replace with text content (default)")]
        text: bool,
        #[arg(long, help = "Replace with file content")]
        file: bool,
        #[arg(long, help = "Replace with a password-type secret")]
        pwd: bool,
    },
    #[command(about = "Diagnose backend connectivity (server reachable? can create a session? STUN/TURN?)")]
    Check {
        #[command(subcommand)]
        target: CheckTarget,
    },
}

#[derive(Subcommand)]
enum CheckTarget {
    #[command(about = "Full diagnostic: config, DNS, TCP/TLS, web, core API, create-session, signaling, STUN, TURN")]
    Server {
        #[arg(short = 's', long = "server", help = "Override the core API base URL (default: CLI_APPS_CORE_URL)")]
        server: Option<String>,
    },
    #[command(about = "STUN/TURN reachability subset: DNS + STUN Binding + TURN Allocate + relay port test (is UDP/relay blocked?)")]
    Turn {
        #[arg(short = 's', long = "server", help = "Override the core API base URL (default: CLI_APPS_CORE_URL)")]
        server: Option<String>,
    },
}

/// The two refusals clap cannot see for `share --clipboard`: a `--stdin` given before the
/// command, and the `-t` aliases of the conflicting flags.
fn clipboard_conflict(stdin: bool, content_type: Option<&str>) -> Option<&'static str> {
    // The type first: `clipboard_args.rs` relies on `--stdin` to refuse if this ever breaks.
    if matches!(content_type, Some("file" | "zip" | "sync")) {
        return Some("--clipboard shares a text or a password: -t file, -t zip and -t sync cannot be used with it");
    }
    stdin.then_some("--clipboard and --stdin are mutually exclusive")
}

/// A `share` call whose arguments are in order, with its content and its password.
struct Prepared {
    content: String,
    password: String,
    content_type: &'static str,
    p2p: bool,
    local: bool,
    address: Option<String>,
    ttl: Option<String>,
    one_time: bool,
    exclude: Vec<String>,
}

/// Everything `share` does before the transfer, in this order: the refusals that need only the
/// arguments (and the content argument or stdin), then the clipboard, then the password. So a wrong
/// call reads no clipboard and asks for nothing. An error is said by the caller, which exits 1.
fn prepare_share(
    args: ShareArgs,
    stdin_content: Option<String>,
    pipe: bool,
    system: &mut dyn FnMut() -> Box<dyn clipboard::Clipboard>,
    say: &mut dyn FnMut(&str),
    ask: &mut dyn FnMut() -> String,
) -> anyhow::Result<Prepared> {
    let ShareArgs { content, clipboard, password, mode, content_type, file, text, pwd, zip, sync, exclude, exclude_from, p2p, upload, local, address, ttl, one_time } = args;
    // clap requires the content when `--clipboard` is absent; with it, there is none yet.
    let argument = stdin_content.unwrap_or_else(|| content.unwrap_or_default());

    // Validate the -t/--type alias value up front. `zip` and `sync` are
    // first-class aliases of the two folder flags (task 058).
    if let Some(ref t) = content_type {
        if !matches!(t.as_str(), "txt" | "file" | "pwd" | "zip" | "sync") {
            anyhow::bail!("Unknown content type: {t}. Supported: txt, file, pwd, zip, sync");
        }
    }
    // Validate the -m/--mode alias value (upload | p2p | local; `u` = upload back-compat).
    if let Some(ref m) = mode {
        if !matches!(m.as_str(), "upload" | "u" | "p2p" | "local") {
            anyhow::bail!("Unknown mode: {m}. Supported: upload, p2p, local");
        }
    }
    // Merge transfer mode: --upload/--p2p/--local booleans + -m/--mode alias.
    // NB: don't fold `local` into `p2p` — dispatch routes `--local` to run_local
    // regardless, and `p2p` alone picks the mode only on the non-local branch. Folding
    // it made `--local --upload` trip the `p2p && upload` check (wrong message).
    // Merged BEFORE the folder validators so the `--sync` mode gate (task
    // 058: sync needs --p2p/--local) sees the effective mode, aliases
    // included.
    let local = local || matches!(mode.as_deref(), Some("local"));
    let p2p = p2p || matches!(mode.as_deref(), Some("p2p"));
    let upload = upload || matches!(mode.as_deref(), Some("upload" | "u"));
    if p2p && upload {
        anyhow::bail!("--p2p and --upload are mutually exclusive");
    }
    if local && upload {
        anyhow::bail!("--local and --upload are mutually exclusive");
    }
    // `-T never` names a server-share property (task 080): outside
    // upload mode there is no stored share, so it is a usage error.
    // Numeric TTL forms keep their historical behavior on --p2p/--local
    // (ignored). Checked here because the --local dispatch below never
    // reaches share::run_inner's own gate.
    commands::share::validate_ttl_mode(ttl.as_deref(), p2p, local)?;
    // Merge the folder-mode aliases into their booleans (task 058), the
    // same way `-m/--mode` is merged above. This MUST happen before every
    // validator below, or `-t zip` / `-t sync` would slip past each gate
    // that only inspects the booleans.
    let zip = zip || matches!(content_type.as_deref(), Some("zip"));
    let sync = sync || matches!(content_type.as_deref(), Some("sync"));
    // Folder modes (task 051 `--zip`, task 058 `--sync`): a directory
    // without either flag is a hard error naming both — no auto-detection,
    // no silent fall-back to sharing the path as text. All the combination
    // rules live in share::validate_folder_flags.
    // A clipboard text is not looked at: one that names a folder is shared as it is.
    commands::share::validate_folder_flags(
        zip, sync, text, pwd, content_type.as_deref(), p2p, local, address.is_some(), &argument,
    )?;
    // `--exclude` / `--exclude-from` filter the shared folder tree (tasks
    // 052 / 058), so they are only meaningful with `--zip` or `--sync` —
    // reject them otherwise instead of silently ignoring them.
    commands::share::validate_exclude_flag(zip, sync, &exclude)?;
    commands::share::validate_exclude_from_flag(zip, sync, &exclude_from)?;
    // Resolve --exclude-from files into patterns here, in the command
    // layer: `walker::walk` stays pure and shared with archive::pack.
    // Order (lowest → highest): .nullsealignore → each --exclude-from file
    // → --exclude. A missing file is a hard error, never a silent skip.
    let exclude = commands::share::resolve_exclude_patterns(&exclude_from, &exclude)?;
    // Merge content type: --file/--text/--pwd booleans + -t/--type alias.
    let file = file || matches!(content_type.as_deref(), Some("file"));
    let text = text || matches!(content_type.as_deref(), Some("txt"));
    let pwd = pwd || matches!(content_type.as_deref(), Some("pwd"));
    if (file as u8 + text as u8 + pwd as u8) > 1 {
        anyhow::bail!("--file, --text and --pwd are mutually exclusive");
    }
    let resolved_content_type = if sync {
        "sync"
    } else if zip {
        "zip"
    } else if file {
        "file"
    } else if pwd {
        // `share` takes the flag word (`pwd`) and maps it to the wire word itself.
        "pwd"
    } else {
        "txt"
    };
    if !local && address.is_some() {
        anyhow::bail!("-a/--address requires --local");
    }
    // An upload's `-T` is read here too: its form needs neither the content nor the password.
    if !local && !p2p {
        commands::share::check_ttl_form(ttl.as_deref())?;
    }

    // Only now: nothing above needs them.
    let (content, password) = if clipboard {
        clipboard::content_and_password(system().as_mut(), password, pipe, say, ask)?
    } else {
        let password = if pipe { password.unwrap_or_default() } else { password.unwrap_or_else(ask) };
        (argument, password)
    };
    Ok(Prepared { content, password, content_type: resolved_content_type, p2p, local, address, ttl, one_time, exclude })
}

fn prompt_password() -> String {
    // Same margin as the log column it sits in. (task 067)
    eprint!("{}\x1b[1;33m› Password:\x1b[0m ", commands::log::MARGIN);
    io::stderr().flush().ok();
    rpassword::read_password().unwrap_or_default()
}

/// Outcome of the destroy confirmation gate.
enum DestroyConfirm {
    /// User typed yes/y at the interactive prompt.
    Confirmed,
    /// User typed anything else at the interactive prompt → print "Aborted.".
    Declined,
    /// stdin is not a TTY and --yes was not passed → refuse without hanging.
    NoTty,
}

/// Interactive confirmation gate for `manage … --destroy`.
///
/// Prints the warning + prompt to stderr (stdout stays machine-clean) and reads
/// a line from stdin. Returns `Confirmed` only when the user types `yes`/`y`
/// (case-insensitive, trimmed). If stdin is not a TTY we return `NoTty` rather
/// than hang on a read that would never receive input from a human.
fn confirm_destroy() -> DestroyConfirm {
    use std::io::IsTerminal;
    if !io::stdin().is_terminal() {
        eprintln!(
            "{}Refusing to destroy without confirmation. Re-run with --yes.",
            commands::log::MARGIN
        );
        return DestroyConfirm::NoTty;
    }
    eprint!(
        "{}This permanently destroys the share and cannot be undone. Type 'yes' to confirm: ",
        commands::log::MARGIN
    );
    io::stderr().flush().ok();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return DestroyConfirm::Declined;
    }
    if matches!(line.trim().to_ascii_lowercase().as_str(), "yes" | "y") {
        DestroyConfirm::Confirmed
    } else {
        DestroyConfirm::Declined
    }
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async_main());
}

async fn async_main() {
    let cli = Cli::parse();
    let pipe_mode = cli.pipe;
    let relay_only = cli.relay_only;

    // Establish the global verbosity for the leveled logger. `--pipe` wins (it
    // already conflicts with `--verbose` at the clap layer, so they can't both be
    // set, but this ordering is explicit).
    let verbosity = if cli.pipe {
        commands::log::Verbosity::Pipe
    } else if cli.verbose {
        commands::log::Verbosity::Verbose
    } else {
        commands::log::Verbosity::Normal
    };
    commands::log::init(verbosity);

    // Before stdin is read: the two refusals clap cannot see.
    if let Commands::Share(ShareArgs { clipboard: true, content_type, .. }) = &cli.command {
        if let Some(sentence) = clipboard_conflict(cli.stdin, content_type.as_deref()) {
            commands::log::error(sentence);
            std::process::exit(1);
        }
    }

    // Read from stdin if --stdin flag is set
    let stdin_content = if cli.stdin {
        use std::io::Read;
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf).ok();
        Some(buf)
    } else {
        None
    };

    let result = match cli.command {
        // `check` owns its own output + exit code (verdict-driven). It prints in the
        // active mode and exits directly, so it never reaches the generic Result
        // handling below.
        Commands::Check { target } => {
            let code = match target {
                CheckTarget::Server { server } => {
                    commands::check::run(commands::check::Target::Server, server).await
                }
                CheckTarget::Turn { server } => {
                    commands::check::run(commands::check::Target::Turn, server).await
                }
            };
            std::process::exit(code);
        }
        Commands::Share(args) => {
            match prepare_share(args, stdin_content, pipe_mode, &mut clipboard::system, &mut commands::log::step, &mut prompt_password) {
                Err(e) => Err(e),
                Ok(share) if share.local => {
                    commands::share::run_local_with_excludes(share.content, share.password, share.content_type, share.address, &share.exclude, &mut |s| commands::log::result(s)).await
                }
                Ok(share) => {
                    let mode = if share.p2p { "p2p" } else { "u" };
                    commands::share::run_with_excludes(share.content, share.password, mode, share.content_type, None, share.ttl, share.one_time, relay_only, &share.exclude, &mut |s| commands::log::result(s)).await
                }
            }
        }
        Commands::Manage { owner_code, password, content, action, replace, destroy, yes, content_type, text, file, pwd } => {
            // Resolve action from -c flag or boolean shorthands
            let resolved_action = if destroy {
                "destroy".to_string()
            } else if replace {
                "replace".to_string()
            } else if let Some(a) = action {
                a
            } else {
                commands::log::error("Missing action. Use --replace or --destroy (or -c replace / -c destroy).");
                std::process::exit(1);
            };

            if resolved_action != "replace" && resolved_action != "destroy" {
                commands::log::error(&format!("Unknown action: {resolved_action}. Supported: replace, destroy"));
                std::process::exit(1);
            }

            // Destroy is irreversible: require an explicit confirmation unless --yes
            // is given. Non-TTY without --yes refuses (see confirm_destroy) rather
            // than blocking on a prompt that no human can answer.
            if resolved_action == "destroy" && !yes {
                match confirm_destroy() {
                    DestroyConfirm::Confirmed => {}
                    DestroyConfirm::Declined => {
                        eprintln!("{}Aborted.", commands::log::MARGIN);
                        std::process::exit(1);
                    }
                    DestroyConfirm::NoTty => std::process::exit(1),
                }
            }

            let password = if resolved_action == "replace" {
                Some(password.unwrap_or_else(prompt_password))
            } else {
                password
            };

            // Validate the -t/--type alias and resolve content type from the
            // --text/--file/--pwd booleans (must match the original share).
            if let Some(ref t) = content_type {
                if !matches!(t.as_str(), "txt" | "file" | "pwd") {
                    commands::log::error(&format!("Unknown content type: {t}. Supported: txt, file, pwd"));
                    std::process::exit(1);
                }
            }
            let file = file || matches!(content_type.as_deref(), Some("file"));
            let text = text || matches!(content_type.as_deref(), Some("txt"));
            let pwd = pwd || matches!(content_type.as_deref(), Some("pwd"));
            if (file as u8 + text as u8 + pwd as u8) > 1 {
                commands::log::error("--file, --text and --pwd are mutually exclusive");
                std::process::exit(1);
            }
            let content_type_flag = if file {
                "file".to_string()
            } else if pwd {
                "pwd".to_string()
            } else {
                "txt".to_string()
            };

            commands::manage::run(owner_code, resolved_action, content, password, content_type_flag, None, &mut |s| commands::log::result(s)).await
        }
        Commands::Get { url, password, output, local, address, no_extract, replace_delete, yes, clipboard } => {
            // Asked for only when a flow needs it (task 120): an upload share is
            // looked up first, so a wait or a missing share never prompts. In pipe
            // mode there is no prompt: an empty password, which the length check refuses.
            let mut ask = || commands::get::ask_for_password(pipe_mode, &mut prompt_password);
            if yes && !replace_delete {
                commands::log::error("-y/--yes only applies to --replace-delete");
                std::process::exit(1);
            }
            let extract_opts = commands::get::ExtractOpts { no_extract, replace_delete, yes };

            let mut print = |s: &str| commands::log::result(s);
            // `out` takes a received text.
            let get = async |out: &mut dyn FnMut(&str)| {
                if local {
                    if url.is_some() {
                        commands::display::warn("Ignoring URL argument — using local transfer.");
                    }
                    commands::get::run_local(password.unwrap_or_else(&mut ask), output, address, extract_opts, out).await
                } else {
                    if address.is_some() {
                        commands::log::error("-a/--address requires --local");
                        std::process::exit(1);
                    }
                    let url = url.unwrap_or_else(|| {
                        commands::log::error("Missing <URL>. Provide a share URL or use --local for local discovery.");
                        std::process::exit(1);
                    });
                    commands::get::run(url, password, &mut ask, output, None, relay_only, extract_opts, out).await
                }
            };
            if clipboard {
                match clipboard::get_and_copy(clipboard::system().as_mut(), &mut print, get).await {
                    0 => Ok(()),
                    code => std::process::exit(code),
                }
            } else {
                get(&mut print).await
            }
        }
    };

    if let Err(e) = result {
        // `error` is pipe-aware (suppressed in Pipe → exit code only).
        commands::log::error(&format!("{e}"));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// `-a` takes a bind IP only (the README and `--local` drop a port), so the
    /// `--sync` example must not show one (task 153).
    #[test]
    fn the_sync_example_in_the_help_gives_a_bare_ip_to_dash_a() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("--sync --local -a 192.168.1.5 \\\n"), "{help}");
        assert!(!help.contains("192.168.1.5:9000"), "{help}");
    }

    // ── share --clipboard (task 319) ─────────────────────────────────────

    fn parse(args: &str) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(args.split(' '))
    }

    #[test]
    fn the_argument_table_of_share_clipboard() {
        for allowed in [
            "nullseal share --clipboard",
            "nullseal share --clipboard --text",
            "nullseal share --clipboard --pwd",
            "nullseal share --clipboard -t txt",
            "nullseal share --clipboard -t pwd",
            "nullseal share --clipboard -p pw",
            "nullseal share --clipboard --upload",
            "nullseal share --clipboard --p2p",
            "nullseal share --clipboard --local",
            "nullseal share --clipboard --local -a 127.0.0.1",
            "nullseal share --clipboard -m p2p",
            "nullseal share --clipboard -T 1h",
            "nullseal --pipe share --clipboard",
            "nullseal share --clipboard --verbose",
            "nullseal share text",
            "nullseal --stdin share text",
        ] {
            let parsed = parse(allowed);
            assert!(parsed.is_ok(), "{allowed}: {}", parsed.err().unwrap());
        }
        for refused in [
            "nullseal share text --clipboard",
            "nullseal share --clipboard text",
            "nullseal share --clipboard --stdin",
            "nullseal share --clipboard --file",
            "nullseal share --clipboard --zip",
            "nullseal share --clipboard --sync",
        ] {
            let err = parse(refused).err().unwrap_or_else(|| panic!("{refused} was accepted"));
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict, "{refused}: {err}");
        }
        assert!(parse("nullseal share --copy").is_err());
    }

    /// The message a call without content printed before the option existed, character for character.
    #[test]
    fn a_share_without_content_says_what_it_said() {
        let err = parse("nullseal share").err().expect("content is required");
        assert_eq!(err.exit_code(), 2);
        assert_eq!(
            err.to_string(),
            "error: the following required arguments were not provided:\n  <CONTENT>\n\nUsage: nullseal share <CONTENT>\n\nFor more information, try '--help'.\n"
        );
    }

    #[test]
    fn the_two_refusals_clap_does_not_see() {
        assert_eq!(clipboard_conflict(true, None), Some("--clipboard and --stdin are mutually exclusive"));
        assert_eq!(clipboard_conflict(true, Some("txt")), Some("--clipboard and --stdin are mutually exclusive"));
        // The type is looked at first (the binary test holds stdin open behind it).
        assert!(clipboard_conflict(true, Some("file")).unwrap().contains("-t file"));
        for t in ["file", "zip", "sync"] {
            assert_eq!(
                clipboard_conflict(false, Some(t)),
                Some("--clipboard shares a text or a password: -t file, -t zip and -t sync cannot be used with it"),
                "{t}"
            );
        }
        // Unknown values keep the message they get today, further on.
        for t in [None, Some("txt"), Some("pwd"), Some("bogus")] {
            assert_eq!(clipboard_conflict(false, t), None, "{t:?}");
        }
    }

    #[test]
    fn the_help_names_the_clipboard_option() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("--clipboard        Share the text on the clipboard\n"), "{help}");
        assert!(help.contains("  nullseal share --clipboard\n"), "{help}");
    }

    // ── the order of `share` (row 156) ──

    /// `prepare_share` over `args`, with a clipboard that holds `held`: what it said, asked and read,
    /// in order, and how it ended.
    fn prepare_with(held: &str, stdin: Option<&str>, args: &[&str]) -> (Vec<String>, Result<(String, String), String>) {
        let (events, got) = prepared_with(held, stdin, args);
        (events, got.map(|s| (s.content, s.password)).map_err(|e| e.to_string()))
    }

    fn prepared_with(held: &str, stdin: Option<&str>, args: &[&str]) -> (Vec<String>, anyhow::Result<Prepared>) {
        struct Held(String, std::rc::Rc<std::cell::RefCell<Vec<String>>>);
        impl clipboard::Clipboard for Held {
            fn read(&mut self) -> Result<String, clipboard::ClipboardError> {
                self.1.borrow_mut().push("read".to_owned());
                Ok(self.0.clone())
            }
        }
        let events = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let cli = Cli::try_parse_from([&["nullseal", "share"], args].concat()).unwrap();
        let got = prepare_share(
            share_args(cli.command).unwrap(),
            stdin.map(str::to_owned),
            cli.pipe,
            &mut || Box::new(Held(held.to_owned(), events.clone())),
            &mut |line| events.borrow_mut().push(line.to_owned()),
            &mut || {
                events.borrow_mut().push("ask".to_owned());
                "typed-pw".to_owned()
            },
        );
        let events = events.borrow().clone();
        (events, got)
    }

    /// The arguments of a `share` call, out of clap's own parsing.
    fn share_args(command: Commands) -> Option<ShareArgs> {
        match command {
            Commands::Share(args) => Some(args),
            _ => None,
        }
    }

    #[test]
    fn only_a_share_call_has_share_arguments() {
        assert!(share_args(parse("nullseal get s/k7m29xqp4tna").unwrap().command).is_none());
    }

    fn prepare(args: &[&str]) -> (Vec<String>, Result<(String, String), String>) {
        prepare_with("made-up text", None, args)
    }

    #[test]
    fn a_wrong_share_call_is_refused_before_the_clipboard_is_read_and_the_password_asked() {
        for (wrong, sentence) in [
            (&["-t", "bogus"][..], "Unknown content type: bogus."),
            (&["-m", "bogus"], "Unknown mode: bogus."),
            (&["--p2p", "--upload"], "--p2p and --upload are mutually exclusive"),
            (&["--local", "--upload"], "--local and --upload are mutually exclusive"),
            (&["--p2p", "-T", "never"], "--ttl never applies to upload shares only"),
            (&["--local", "-T", "never"], "--ttl never applies to upload shares only"),
            (&["--exclude", "x"], "--exclude requires --zip or --sync"),
            (&["--exclude-from", "x"], "--exclude-from requires --zip or --sync"),
            (&["--text", "--pwd"], "--file, --text and --pwd are mutually exclusive"),
            (&["-a", "127.0.0.1"], "-a/--address requires --local"),
            (&["-T", "bogus"], "Invalid TTL format: \"bogus\"."),
            (&["-T", "0h"], "TTL must be at least 1h."),
        ] {
            for content in ["--clipboard", "made-up"] {
                let (events, got) = prepare(&[&[content], wrong].concat());
                assert!(got.as_ref().is_err_and(|e| e.starts_with(sentence)), "{content} {wrong:?}: {got:?}");
                assert_eq!(events, [""; 0], "{content} {wrong:?}");
            }
        }
        // The folder rules look at the content argument, never at a clipboard text.
        let (events, got) = prepare(&["."]);
        assert!(got.unwrap_err().contains("is a directory"));
        assert_eq!(events, [""; 0]);
    }

    /// Refusals 1 to 9 of a `share` call and then the form of an upload's `-T`: with two neighbours
    /// wrong in one call, the sentence of the earlier one comes. 7 (an `--exclude-from` file that
    /// cannot be read) and 8 (two of `--file`, `--text`, `--pwd`) cannot be wrong together: 7 needs
    /// `--zip` or `--sync`, and with either one `--text` and `--pwd` are refused by 5, so 6 and 8
    /// and 7 and 9 are pinned instead.
    #[test]
    fn of_two_wrong_things_in_a_share_call_the_earlier_one_is_said() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path().to_str().unwrap();
        let missing = format!("{folder}/missing");
        for (pair, args, sentence) in [
            ("1, 2", &["made-up", "-t", "bogus", "-m", "bogus"][..], "Unknown content type: bogus."),
            ("2, 3", &["made-up", "-m", "bogus", "--p2p", "--upload"], "Unknown mode: bogus."),
            ("3 p2p, 3 local", &["made-up", "--p2p", "--local", "--upload"], "--p2p and --upload are mutually exclusive"),
            ("3, 4", &["made-up", "--p2p", "--upload", "-T", "never"], "--p2p and --upload are mutually exclusive"),
            ("4, 5", &[folder, "--p2p", "-T", "never"], "--ttl never applies to upload shares only"),
            ("5, 6", &[folder, "--exclude", "x"], "is a directory"),
            ("6 exclude, 6 exclude-from", &["made-up", "--exclude", "x", "--exclude-from", &missing], "--exclude requires --zip or --sync"),
            ("6, 7", &["made-up", "--exclude-from", &missing], "--exclude-from requires --zip or --sync"),
            ("6, 8", &["made-up", "--exclude", "x", "--text", "--pwd"], "--exclude requires --zip or --sync"),
            ("7, 9", &[folder, "--zip", "--exclude-from", &missing, "-a", "127.0.0.1"], "cannot read --exclude-from file"),
            ("8, 9", &["made-up", "--text", "--pwd", "-a", "127.0.0.1"], "--file, --text and --pwd are mutually exclusive"),
            ("9, -T", &["made-up", "-a", "127.0.0.1", "-T", "bogus"], "-a/--address requires --local"),
        ] {
            let (events, got) = prepare(args);
            assert!(got.as_ref().is_err_and(|e| e.contains(sentence)), "{pair}: {got:?}");
            assert_eq!(events, [""; 0], "{pair}");
        }
    }

    #[test]
    fn a_right_share_call_reads_the_clipboard_then_asks() {
        let typed = |content: &str| Ok((content.to_owned(), "typed-pw".to_owned()));
        assert_eq!(prepare(&["--clipboard"]), (vec!["read".into(), "Read from the clipboard: 12 characters, 1 line".into(), "ask".into()], typed("made-up text")));
        assert_eq!(prepare(&["made-up"]), (vec!["ask".into()], typed("made-up")));
        // A TTL is not looked at for a direct transfer, as before.
        assert_eq!(prepare(&["made-up", "--p2p", "-T", "bogus"]), (vec!["ask".into()], typed("made-up")));
        assert_eq!(prepare(&["made-up", "--local", "-T", "bogus"]), (vec!["ask".into()], typed("made-up")));
    }

    /// The mode and the content type that a right call hands on, aliases included.
    #[test]
    fn a_right_share_call_hands_on_its_mode_and_content_type() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path().to_str().unwrap();
        for (args, expected) in [
            (&["made-up"][..], (false, false, "txt")),
            (&["made-up", "-t", "txt", "-m", "u"], (false, false, "txt")),
            (&["made-up", "--file", "-m", "upload"], (false, false, "file")),
            (&["made-up", "--pwd", "-m", "p2p"], (true, false, "pwd")),
            (&[folder, "--zip", "-m", "local"], (false, true, "zip")),
            (&[folder, "--sync", "--p2p"], (true, false, "sync")),
        ] {
            let got = prepared_with("", None, &[&["-p", "made-up-pw"], args].concat()).1.unwrap();
            assert_eq!((got.p2p, got.local, got.content_type), expected, "{args:?}");
        }
    }

    /// `-t zip`, `-t sync` and `-t file` count as their flags: the type that is handed on, and a
    /// refusal that only the flag meets.
    #[test]
    fn the_type_aliases_zip_sync_and_file_count_as_their_flags() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path().to_str().unwrap();
        for (args, content_type) in [
            (&[folder, "-t", "zip"][..], "zip"),
            (&[folder, "-t", "sync", "--p2p"], "sync"),
            (&["made-up", "-t", "file"], "file"),
        ] {
            let got = prepared_with("", None, &[&["-p", "made-up-pw"], args].concat()).1.unwrap();
            assert_eq!(got.content_type, content_type, "{args:?}");
        }
        for (args, sentence) in [
            (&[folder, "-t", "zip", "--text"][..], "--zip cannot be combined with --text"),
            (&[folder, "-t", "sync", "--p2p", "--text"], "--sync cannot be combined with --text"),
            (&["made-up", "-t", "file", "--text"], "--file, --text and --pwd are mutually exclusive"),
        ] {
            let got = prepare(args).1;
            assert!(got.as_ref().is_err_and(|e| e.contains(sentence)), "{args:?}: {got:?}");
        }
    }

    #[test]
    fn the_type_alias_txt_counts_as_text() {
        let (events, got) = prepare(&["made-up", "-t", "txt", "--pwd"]);
        assert_eq!(got, Err("--file, --text and --pwd are mutually exclusive".to_owned()));
        assert_eq!(events, [""; 0]);
    }

    /// The rest of what a right call hands on: a dropped pattern would ship a file the user excluded.
    #[test]
    fn a_right_share_call_hands_on_its_other_options() {
        let folder = tempfile::tempdir().unwrap();
        let patterns = folder.path().join("patterns");
        std::fs::write(&patterns, "from-file\n").unwrap();
        let (folder, patterns) = (folder.path().to_str().unwrap(), patterns.to_str().unwrap());
        let prepared = |args: &[&str]| prepared_with("made-up text", None, &[&["-p", "made-up-pw"], args].concat()).1.unwrap();
        let zip = prepared(&[folder, "--zip", "--local", "-a", "127.0.0.1", "--exclude", "flag", "--exclude-from", patterns]);
        assert_eq!((zip.address.as_deref(), zip.exclude), (Some("127.0.0.1"), vec!["from-file".to_owned(), "flag".to_owned()]));
        let upload = prepared(&["made-up", "-T", "1h"]);
        assert_eq!((upload.ttl.as_deref(), upload.one_time), (Some("1h"), true));
        for (args, content_type) in [(&["--clipboard"][..], "txt"), (&["--clipboard", "--pwd"], "pwd"), (&["--clipboard", "-t", "pwd"], "pwd")] {
            assert_eq!(prepared(args).content_type, content_type, "{args:?}");
        }
        // With `--text`, content that names a folder is a text.
        assert_eq!(prepared(&[folder, "--text"]).content_type, "txt");
        // With `--pipe` a clipboard text is neither announced nor followed by a question.
        assert_eq!(prepare(&["--clipboard", "--pipe"]), (vec!["read".into()], Ok(("made-up text".into(), String::new()))));
    }

    #[test]
    fn content_from_stdin_and_a_pipe_without_a_password() {
        assert_eq!(prepare_with("", Some("from stdin"), &["-"]), (vec!["ask".into()], Ok(("from stdin".into(), "typed-pw".into()))));
        assert_eq!(prepare(&["made-up", "--pipe"]), (vec![], Ok(("made-up".into(), String::new()))));
    }

    #[test]
    fn a_clipboard_text_that_names_a_folder_is_shared_as_a_text() {
        for args in [&["--clipboard", "-p", "made-up-pw"][..], &["--clipboard", "--pwd", "-p", "made-up-pw"]] {
            assert_eq!(prepare_with(".", None, args).1, Ok((".".into(), "made-up-pw".into())), "{args:?}");
        }
    }

    #[test]
    fn a_clipboard_that_is_refused_ends_the_call_with_its_sentence() {
        let (events, got) = prepare_with(" ", None, &["--clipboard"]);
        assert_eq!((events, got), (vec!["read".into()], Err("The clipboard holds only spaces.".into())));
    }

    // ── get --clipboard (tasks 320, 321) ──

    /// In process: on macOS and Windows no test may start the binary with the option.
    #[test]
    fn get_clipboard_goes_with_every_option_of_get() {
        let get = |args: &[&str]| {
            let cli = Cli::try_parse_from([&["nullseal"], args].concat()).map_err(|e| e.kind())?;
            Ok(matches!(cli.command, Commands::Get { clipboard: true, .. }))
        };
        for args in [
            &["get", "s/k7m29xqp4tna", "--clipboard"][..],
            &["get", "--clipboard", "--local"],
            &["get", "--local", "--clipboard", "-a", "127.0.0.1:1", "-p", "made-up-pw"],
            &["--pipe", "get", "s/k7m29xqp4tna", "--clipboard", "-p", "made-up-pw", "-o", "out"],
            &["--verbose", "get", "s/k7m29xqp4tna", "--clipboard", "--no-extract", "--replace-delete", "-y"],
        ] {
            assert_eq!(get(args), Ok(true), "{args:?}");
        }
        assert_eq!(get(&["get", "s/k7m29xqp4tna"]), Ok(false));
        let unknown = Err(clap::error::ErrorKind::UnknownArgument);
        assert_eq!(get(&["share", "made-up", "--copy"]), unknown);
        assert_eq!(get(&["share", "--clipboard", "--copy"]), unknown);
        assert_eq!(get(&["get", "s/k7m29xqp4tna", "--copy"]), unknown);
        assert_eq!(get(&["manage", "a@b", "--replace", "x", "--clipboard"]), unknown);
    }

    #[test]
    fn the_help_names_the_clipboard_option_of_get() {
        let help = Cli::command().render_long_help().to_string();
        let get = &help[help.find("Get options:").unwrap()..help.find("Manage options:").unwrap()];
        assert!(get.contains("--clipboard        Put a received text on the clipboard instead of printing it (macOS, Windows)\n"), "{get}");
        assert!(help.contains("  nullseal get <URL> --clipboard\n"), "{help}");
        // The same line in clap's own help of the command.
        let clap = Cli::command().find_subcommand_mut("get").unwrap().render_long_help().to_string();
        assert!(clap.contains("Put a received text on the clipboard instead of printing it (macOS, Windows)"), "{clap}");
    }
}
