# nullseal

Encrypted sharing CLI — send secrets, files, and folders securely from the terminal.

**Website:** https://nullseal.com

![Safety Proof](assets/safety-proof.png)

- **End-to-end encryption** — AES-256-GCM with PBKDF2-SHA256 (250 000 iterations). The server never sees plaintext or your password.
- **Three transfer modes** — short-time upload, WebRTC P2P (relayed signaling, direct data), or fully local (mDNS discovery, no server, plain TCP).
- **Folder sharing** — pack a directory into one archive (`--zip`) or transfer its files directly with hash-based change detection (`--sync`).
- **Automatic retry and resume** — P2P transfers retry up to 3 times on ICE/connection failure (backoff 1s/2s/4s) and skip already-delivered chunks.
- **Connectivity diagnostics** — `nullseal check server` / `nullseal check turn` tell you why a transfer can't connect.
- **Native binary** — single executable, no Node.js at run time. macOS (arm64, x64), Linux (x64, arm64), Windows (x64).
- **QR code output** — share URLs print as a QR code for phone scanning.

---

## Installation

```bash
# run without installing
npx nullseal share "hello" -p mypassword

# or install globally
npm install -g nullseal
nullseal --version
```

The npm package selects the prebuilt binary for your platform. Each platform binary is also a standalone tarball
(`npm pack @nullseal/linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`): extract it, `chmod +x
package/bin/nullseal`, and put it on your `$PATH`.

---

## Usage

```
nullseal share <content> [options]
nullseal get [<url>] [options]
nullseal manage <ownercode> [options]
nullseal check server|turn [options]
```

### Global options

| Option | Description |
|---|---|
| `--pipe` | Machine-friendly: only the result goes to stdout, no logs; failures signal via exit code (conflicts with `--verbose`) |
| `--verbose` | Print the full lifecycle/transport event stream (`· …` lines), including ICE diagnostics |
| `--stdin` | Read content from stdin instead of the argument (the positional argument is still required: `nullseal share - --stdin -p hunter2`) |

Default output sits between the two: milestones, the live progress bar, retries and errors on stderr; the payload on stdout and the share box on stderr.

With `share --pipe`, stdout is the link and then the owner code (an upload), the link alone (`--p2p`, also with
`--sync`) or `<ip>:<port>` alone (`--local`, also with `--sync`); stderr is empty. If no link can be built, line 1
is the bare share ID, which `get` accepts. With `--p2p` or `--local`, `$( … )` returns only when the transfer has
ended; a script that needs the link earlier sends stdout to a file and reads the link from it.

```bash
OUT=$(nullseal share "$TEXT" -p "$NULLSEAL_PW" --pipe) || exit 1
LINK=$(printf '%s\n' "$OUT" | sed -n 1p)
OWNER=$(printf '%s\n' "$OUT" | sed -n 2p)
```

### Share

| Option | Default | Description |
|---|---|---|
| `-p, --password` | (prompted) | Encryption password (min. 3 characters) |
| `--upload` | ✓ | Short-time upload (default) |
| `--p2p` | — | Peer-to-peer transfer via server signaling |
| `--local` | — | Fully local transfer (implies `--p2p`) |
| `-m, --mode` | `upload` | Mode alias: `upload` \| `p2p` \| `local` (`-m u` also accepted) |
| `--text` | ✓ | Share as text (default) |
| `--file` | — | Share as file |
| `--pwd` | — | Share as a password-type secret |
| `--zip` | — | Pack a directory into one `<folder>.zip` and share that |
| `--sync` | — | Transfer a directory's files directly, no archive (`--p2p` / `--local` only) |
| `--exclude <PATTERN>` | — | Exclude files matching a gitignore-style pattern (repeatable; requires `--zip` or `--sync`) |
| `--exclude-from <FILE>` | — | Read gitignore-style patterns from a file (repeatable; requires `--zip` or `--sync`) |
| `-t, --type` | `txt` | Type alias: `txt` \| `file` \| `pwd` \| `zip` \| `sync` |
| `-T, --ttl` | `24h` | Expiration: e.g. `1h`, `24h`, `3d`, `7d`, or `never` (max: server-configured, default 7d; `never` requires the server's no-expiry opt-in). Server shares only |
| `-1, --one-time` | ✓ | One-time read — always on for server shares, cannot be disabled from the CLI |
| `-a, --address` | (auto) | Bind **IP** for local mode (e.g. `192.168.1.5`); the port is always ephemeral |

`--file` / `--text` / `--pwd` are mutually exclusive, as are `--p2p` / `--upload` and `--zip` / `--sync`.
Multi-read shares can only be created from the web app. Server uploads are size-limited (the limit is fetched
from the backend, 10 MB by default); `--p2p` and `--local` have no size limit.

```bash
nullseal share "my secret" -p hunter2                 # upload; the recipient gets a link
nullseal share ./report.pdf --file -p hunter2 -T 1h   # a file, expiring in an hour
nullseal share "hello" --p2p -p hunter2               # signaling via the server, data direct
nullseal share "hello" --local -a 192.168.1.5 -p hunter2   # no internet; receiver finds it by mDNS
```

`--local` moves the data over one plain TCP connection (no UDP, no ICE). Both machines must run the same
nullseal release: an older one is refused with a message asking to update.

### Folder sharing

A directory argument needs one of two explicit modes. A bare directory is an error naming both: the CLI never
silently packs a folder and never falls back to sharing the path as text.

| Invocation | Behavior | Modes |
|---|---|---|
| `share ./folder --zip` | Pack into one `<folder>.zip` and send it through the normal single-file pipeline. | all modes — **required** for folders in upload mode |
| `share ./folder --sync` | Transfer the files individually, no archive; unchanged files are skipped by hash, so a repeat run moves only what changed. | `--p2p` / `--local` only |

`-t zip` and `-t sync` are aliases of the two flags. In upload mode the packed archive is checked against the
server limit; over `--p2p` and `--local` it streams with no cap.

```bash
nullseal share ./myfolder --zip -p hunter2 --exclude '*.log' --exclude 'node_modules/'
nullseal share ./myfolder --sync --local -a 192.168.1.5 --exclude-from ~/.nullseal-ignore -p hunter2
nullseal get <SYNC-URL> -p hunter2 -o ./mirror --replace-delete   # receive as a mirror
```

**Ignore rules.** Both modes share the same walker. A `.nullsealignore` file at the folder root is honored with
full gitignore syntax. `--exclude` and `--exclude-from` are additive on top of it, lowest to highest precedence:

```
.nullsealignore  →  each --exclude-from file in argument order  →  --exclude patterns
```

`--exclude-from` paths resolve relative to the current directory. A missing or unreadable file is a hard error
naming the path. `.gitignore` is deliberately **not** honored. Symlinks are never packed, synced or followed.

**Destination scoping.** The receiver works inside `<-o>/<shared folder name>`, creating it if absent. `-o` is the
*parent*, never the mirror itself, so `--replace-delete` can never touch anything outside that one folder.

**Sync links are CLI-only.** A `--sync --p2p` session mints a `/sync/<id>` link; the web app has no such route
(a browser gets a 404 by design).

**Restrictive networks.** `--local` carries its transfer over plain TCP and needs no UDP, STUN or ICE. Discovery
without `-a` uses mDNS (UDP multicast): on a network that blocks UDP the sender warns that it could not announce
(the share carries on), and the recipient connects with `nullseal get --local -a <host:port>` (the sender prints
that address). `--p2p` is WebRTC and still requires UDP.

There is no scheduler or watcher: repeat the command from cron/launchd; any failure exits non-zero. For
unattended runs use `--local` with mDNS: give the sender a bind IP (`-a <ip>`) and pass no `-a` on the receiver.

### Get

| Option | Default | Description |
|---|---|---|
| `-p, --password` | (prompted) | Decryption password |
| `-o, --output` | current dir | Output directory for received files (for folders, the *parent* of the created folder) |
| `--local` | — | Discover sender via mDNS on local network |
| `-a, --address` | (auto) | Direct `host:port` for local mode (skips mDNS discovery) |
| `--no-extract` | — | Keep a received folder share as `<folder>.zip` instead of extracting (ignored on `--sync`) |
| `--replace-delete` | — | Mirror the sender: overwrite same-name files **and** delete destination files the sender no longer has |
| `-y, --yes` | — | Confirm a `--replace-delete` prune whose source file list is empty |

A URL's path selects the mode: `/s/ID` → server, `/p2p/ID` → P2P, `/sync/ID` → folder sync. A bare code is
routed by its length: 8, 9, 10 or 12 characters is an upload share, 6 is a P2P (or sync) session; any other
length is refused at once, with no request to the server. The CLI prints IDs plain, with no dash; a dash or space
typed by hand, any case, and a `s/`, `p2p/` or `sync/` prefix are still accepted.

Online `share --p2p` and `share --sync` create a session: core issues the 6-character code and requires the
password proof from both sides to join. Three wrong passwords close the session for good; a side still waiting
stops with a message and the sender must share again. Too many failed attempts or unknown codes from one network
are refused for a while (the message names the wait).

For an upload ID, `get` first asks core about the share, before it asks for a password. If a wait is running it
prints `Too many wrong passwords. Try again in N seconds.` and exits 1; otherwise it asks for the password
(unless `-p` was given) and tries once: a wrong password prints `Wrong password. Try again in N seconds.` and
exits 1. The number is always core's: the CLI never waits and retries, never re-asks, never computes a wait.

A received folder share is extracted by default. A plain user-sent `.zip` (no folder marker) is saved as-is.
Without `--replace-delete`, files the sender no longer has are kept and reported.

```bash
nullseal get https://nullseal.com/s/k7m29xqp -p hunter2 -o ~/Downloads   # a server share, saved to ~/Downloads
nullseal get k7m9xq -p hunter2                       # join a P2P session by its 6-character code
nullseal get --local -p hunter2                      # pairs with 'share --local'
nullseal get --local -a 192.168.1.42:5555 -p hunter2 # direct connect, skips mDNS
```

### Manage

```
nullseal manage <ownercode> [options]
```

Replace or destroy an existing share using the owner code returned at creation.

| Option | Default | Description |
|---|---|---|
| `-c, --command` | — | Action: `replace` or `destroy` |
| `--replace` | — | Replace share content (shorthand for `-c replace`) |
| `--destroy` | — | Destroy share permanently (shorthand for `-c destroy`) |
| `-y, --yes` | — | Skip the destroy confirmation prompt (for scripts) |
| `-p, --password` | (prompted) | Encryption password (required for replace) |
| `--text` | ✓ | Replace with text content (default) |
| `--file` | — | Replace with file content |
| `--pwd` | — | Replace with a password-type secret |
| `-t, --type` | `txt` | Type alias: `txt` \| `file` \| `pwd` (must match the original) |

`--replace` sends the new content with a new password proof. `manage` has no folder types: `-t zip` / `-t sync`
are rejected.

```bash
nullseal manage "shareId@ownerSecret" --replace "new secret" -p hunter2
nullseal manage "shareId@ownerSecret" --destroy -y
```

### Check

```
nullseal check server [options]
nullseal check turn [options]
```

| Option | Description |
|---|---|
| `-s, --server <URL>` | Override the core API base (default: `CLI_APPS_CORE_URL`) |
| `--verbose` | Full per-probe checklist with IPs, URLs, srflx and relayed addresses |

`check server` walks the whole chain — resolved config, DNS, TCP/TLS, web GET, core API, create-session,
Socket.IO signaling, STUN Binding, TURN Allocate — and names the single most fundamental failing layer.
`check turn` runs the DNS + STUN + TURN subset only ("is UDP blocked?"). Every probe runs; none aborts the rest.
Exit code is 0 only when the critical server-chain checks pass; a STUN/TURN-only failure still exits 0 while
warning that P2P may fail.

---

## Security

The backend and frontend source code are intentionally kept private. **You do not need to trust the server** — all encryption and decryption happen locally inside the CLI before any data is sent or after it is received. The server only ever stores ciphertext it cannot read.

This repository is the only component you need to audit. You can clone it, read the source in [`src/crypto.rs`](src/crypto.rs), and build your own binary to verify the implementation.

| Property | Value |
|---|---|
| Cipher | AES-256-GCM |
| KDF | PBKDF2-SHA256, 250 000 iterations |
| Salt | 16 bytes, random per share |
| IV | 12 bytes, random per share |
| Encoding | Standard Base64 (RFC 4648) |
| Integrity | AES-GCM authenticates every chunk (and, on `--local`, its index); on an online `--p2p` transfer the recipient also checks a SHA-256 checksum of the content after decryption |

The encryption output is byte-identical to the Web Crypto API, so shares created in the browser and on the CLI are interoperable.

**Content integrity**: AES-GCM authenticates the content of every transfer. In an online `--p2p` transfer the sender also computes a SHA-256 checksum of the raw content before encryption and sends it in the DataChannel's first frame; the receiver recomputes it after decryption and stops with a "Checksum mismatch" error if they differ. An upload share is never given a hash of the plaintext.

**Password proof**: a salted proof of the password (PBKDF2, the same as an upload share's; never a bare hash) goes only to the server, in the session create, `verify` and the join. No password-derived value crosses the P2P DataChannel unencrypted; a wrong password is refused by the server before the channel opens (and a sender that sealed under another password, which the server accepted, ends the recipient at once with the wrong-password sentence). The recipient tells the server only that data is arriving (`p2p:progress`, the role and nothing else, at most once a second), so the server does not time out a healthy transfer.

**Local transfers**: on `--local` (a single payload and `--sync` alike) everything about the content (file name, size, every chunk, the resume request) is AES-GCM-sealed before it reaches the socket; only the key-agreement handshake is in the clear.

**Path safety**: every name that arrives (a received file, a folder share, a `--sync` path, a zip entry) must be one plain, portable name, on every platform. It is refused, never changed, and the run aborts without writing partial output, when it is absolute, has `..` or an empty part, a backslash, a nul or any control character, a colon (drive or stream marker), one of `< > " | ? *`, a trailing dot or space, or is a Windows device name (`CON`, `NUL`, `AUX`, `PRN`, `COM0`-`COM9`, `LPT0`-`LPT9`, `CONIN$`, `CONOUT$`, also with an extension). A shared folder, and a `--sync` root, may not start with a dot (`.ssh.zip` into `-o ~` would otherwise replace `~/.ssh`); dot-names inside a folder and dot-files sent as files are fine. The same rule runs **before sending**: `share` (upload, `--p2p`, `--local`, `--zip`, `--sync`) checks the file name, the folder name and every path it would send, and stops with a sentence naming the file and saying to rename it or leave it out with `--exclude` (nothing is created or sent). Zip archives are guarded against zip-slip the same way, and symlink entries are never materialised.

For maximum privacy, use `--local` — transfers stay entirely on your local network with no server involved.

---

## Building from source

Requires a current stable Rust (`rustup update stable`). The release builds also need Docker with BuildKit.

```bash
git clone https://github.com/nullseal/cli-rs
cd cli-rs
cargo build
./target/debug/nullseal --version
```

Release builds (static musl binaries on Linux, cross-compiled for macOS and Windows) run in Docker:

```bash
docker buildx build -f Dockerfile.linux --platform linux/amd64 --output dist/ .   # or linux/arm64
docker buildx build -f Dockerfile.darwin --output dist-darwin/ .
docker buildx build -f Dockerfile.windows --output dist-windows/ .
```

### Settings

| Variable | Description |
|---|---|
| `CLI_APPS_CORE_URL` | Backend API base URL (`check` also accepts `-s/--server` to override it) |
| `CLI_APPS_USER_URL` | Frontend base URL (used to generate share links) |

Both are read from the environment at run time, falling back to the value compiled in from the `.env` file in the
repository root (read by `build.rs`). Put your values in `.env` before building a release binary.

---

## License

See [LICENSE](LICENSE).
