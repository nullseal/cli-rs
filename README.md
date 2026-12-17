# nullseal

Encrypted sharing CLI — send secrets, files, and folders securely from the terminal.

**Website:** https://nullseal.com

![Safety Proof](assets/safety-proof.png)

- **End-to-end encryption** — AES-256-GCM with PBKDF2-SHA256 (250 000 iterations). The server never sees your content or your password (see Security for the little it does see).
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

```bash
nullseal share "my secret" -p hunter2                 # upload; the recipient gets a link
nullseal share ./report.pdf --file -p hunter2 -T 1h   # a file, expiring in an hour
nullseal share ./myfolder --zip -p hunter2 --exclude '*.log' --exclude 'node_modules/'
nullseal share "hello" --local -a 192.168.1.5 -p hunter2   # no internet; receiver finds it by mDNS
nullseal get https://nullseal.com/s/k7m29xqp -p hunter2 -o ~/Downloads   # a server share, saved to ~/Downloads
```

Run `nullseal --help` or `nullseal <command> --help` for every option; the npm page (https://www.npmjs.com/package/nullseal) lists them too.

---

## Security

The backend and frontend source code are intentionally kept private. **You do not need to trust the server** — all encryption and decryption happen locally inside the CLI before any data is sent or after it is received. The server stores ciphertext it cannot read. The few things it sees in the clear, such as a shared file's name, size and type and P2P progress signals, are listed in the privacy policy.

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

---

## Building from source

```bash
git clone https://github.com/nullseal/cli-rs
cd cli-rs
cargo build
./target/debug/nullseal --version
```

### Settings

| Variable | Description |
|---|---|
| `CLI_APPS_CORE_URL` | Backend API base URL (`check` also accepts `-s/--server` to override it) |
| `CLI_APPS_USER_URL` | Frontend base URL (used to generate share links) |

---

## License

See [LICENSE](LICENSE).
