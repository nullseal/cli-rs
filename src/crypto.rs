use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub(crate) const ITERATIONS: u32 = 250_000;
/// Inclusive floor on the PBKDF2 iteration count this build will accept from
/// *incoming* metadata (task 082).
///
/// It equals [`ITERATIONS`] because history says it can: `git log -S ITERATIONS`
/// shows the constant was introduced once at 250,000 and never changed, so no
/// share has ever been produced with a lower count and the floor cannot orphan
/// existing data.
///
/// It is a **floor, never a ceiling**. Raising [`ITERATIONS`] later must not
/// require touching any decrypt site: a higher declared count still verifies,
/// only a weaker one is refused.
///
/// This is defence in depth, not a fix for a live hole — the encrypt path uses
/// the compile-time [`ITERATIONS`], and a server that lies about the count
/// today only produces a wrong key and a clean AES-GCM auth failure. The fence
/// exists so that stays true if a crypto parameter ever moves server-side.
pub const MIN_KDF_ITERATIONS: u32 = 250_000;
/// The one key-derivation function this build implements, and the exact string
/// both clients write into `kdf` on encrypt (`user/src/lib/kdf-params.ts` writes
/// the same literal). Anything else is refused rather than silently ignored.
pub const KDF_PBKDF2: &str = "PBKDF2";
const SALT_LEN: usize = 16;
const IV_LEN: usize = 12;
const KEY_LEN: usize = 32;
/// Default chunk size for streaming encryption (16 KB plaintext per chunk).
pub const STREAM_CHUNK_SIZE: usize = 16 * 1024;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EncryptionMetadata {
    pub algorithm: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub iv: String,
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Wrong password or corrupted data")]
    DecryptFailed,
    /// Incoming metadata declared a PBKDF2 iteration count below
    /// [`MIN_KDF_ITERATIONS`]. Refused, never clamped — see
    /// [`validate_kdf_params`].
    #[error(
        "Refusing to decrypt: the metadata declares {declared} PBKDF2 iterations, below the minimum of {minimum}. The metadata may have been tampered with."
    )]
    WeakKdfParameters { declared: u32, minimum: u32 },
    /// Incoming metadata named a key-derivation function this build does not
    /// implement.
    #[error(
        "Refusing to decrypt: unsupported key derivation function \"{declared}\" (this build only supports \"{supported}\"). The metadata may have been tampered with."
    )]
    UnsupportedKdf { declared: String, supported: &'static str },
}

/// Fence the key-derivation parameters that arrive from **outside** the process
/// (task 082) before they are used to derive a key.
///
/// Reject, never clamp: clamping would derive a *different* key from the one
/// the sender used and surface as a confusing "wrong password", while rejecting
/// names the real problem.
pub fn validate_kdf_params(kdf: &str, iterations: u32) -> Result<(), CryptoError> {
    if kdf != KDF_PBKDF2 {
        return Err(CryptoError::UnsupportedKdf { declared: kdf.to_string(), supported: KDF_PBKDF2 });
    }
    if iterations < MIN_KDF_ITERATIONS {
        return Err(CryptoError::WeakKdfParameters {
            declared: iterations,
            minimum: MIN_KDF_ITERATIONS,
        });
    }
    Ok(())
}

pub struct EncryptResult {
    pub encrypted_payload: String,
    pub encryption_metadata: EncryptionMetadata,
}

/// The AES-256-GCM cipher for a 32-byte key slice (panics on another length, as
/// `GenericArray::from_slice` did). `new_from_slice` builds the cipher straight from the slice, so no
/// second copy of the key is made.
pub(crate) fn aes_cipher(key: &[u8]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("AES-256 key is 32 bytes")
}

/// A 12-byte GCM nonce from a slice (panics on another length, as `GenericArray::from_slice` did).
pub(crate) fn aes_nonce(nonce: &[u8]) -> Nonce<aes_gcm::aead::consts::U12> {
    Nonce::try_from(nonce).expect("GCM nonce is 12 bytes")
}

/// Lower-case hex of `bytes` (the digest types of sha2 0.11 no longer implement `LowerHex`).
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Fill `buf` from the operating system's CSPRNG (`rand::rngs::SysRng`: the `getrandom(2)` call, or the
/// platform's equivalent, on every call; no user-space generator and no seed). Panics if the system
/// source fails, as `OsRng` did: no salt, nonce or index is ever made from anything weaker.
pub(crate) fn os_fill(buf: &mut [u8]) {
    use rand::TryRng;
    rand::rngs::SysRng.try_fill_bytes(buf).expect("the operating system's random source failed");
}

/// A uniform `u64` from the operating system's CSPRNG (see [`os_fill`]).
fn os_u64() -> u64 {
    let mut bytes = [0u8; 8];
    os_fill(&mut bytes);
    u64::from_le_bytes(bytes)
}

pub(crate) fn derive_key(password: &str, salt: &[u8], iterations: u32) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut key);
    key
}

pub fn encrypt_bytes(plaintext: &[u8], password: &str) -> EncryptResult {
    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; IV_LEN];
    os_fill(&mut salt);
    os_fill(&mut iv);
    encrypt_bytes_with(&salt, &iv, plaintext, password)
}

fn encrypt_bytes_with(salt: &[u8], iv: &[u8], plaintext: &[u8], password: &str) -> EncryptResult {
    let key = derive_key(password, salt, ITERATIONS);
    let cipher = aes_cipher(&key);
    let ciphertext = cipher
        .encrypt(&aes_nonce(iv), plaintext)
        .expect("AES-GCM encryption should not fail");

    EncryptResult {
        encrypted_payload: B64.encode(&ciphertext),
        encryption_metadata: EncryptionMetadata {
            algorithm: "AES-GCM".into(),
            kdf: KDF_PBKDF2.into(),
            iterations: ITERATIONS,
            salt: B64.encode(salt),
            iv: B64.encode(iv),
        },
    }
}

pub fn decrypt_bytes(
    encrypted_payload: &str,
    metadata: &EncryptionMetadata,
    password: &str,
) -> Result<Vec<u8>, CryptoError> {
    // Decrypt site 1/6 (task 082): the whole `EncryptionMetadata` arrived from
    // outside — fence its KDF parameters before they reach `derive_key`.
    validate_kdf_params(&metadata.kdf, metadata.iterations)?;

    let salt = B64.decode(&metadata.salt).map_err(|_| CryptoError::DecryptFailed)?;
    let iv = B64.decode(&metadata.iv).map_err(|_| CryptoError::DecryptFailed)?;
    let ciphertext = B64.decode(encrypted_payload).map_err(|_| CryptoError::DecryptFailed)?;

    // The IV came from the server: a wrong length is a failed decryption (before any key
    // derivation is spent), never a panic in `aes_nonce`.
    if iv.len() != IV_LEN {
        return Err(CryptoError::DecryptFailed);
    }

    let key = derive_key(password, &salt, metadata.iterations);
    let cipher = aes_cipher(&key);

    cipher
        .decrypt(&aes_nonce(&iv), ciphertext.as_ref())
        .map_err(|_| CryptoError::DecryptFailed)
}

/// The unsalted proof P2P sessions sent before task 156. No command calls it;
/// tests keep it to assert that value appears in no request and no join.
#[cfg(test)]
pub fn sha256_hex(text: &str) -> String {
    hex_lower(&Sha256::digest(text.as_bytes()))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

/// The raw 32-byte SHA-256 of `data`: the body of the recipient's sealed confirmation
/// (task 166), the same value as the hex `contentChecksum` of the first frame.
pub fn sha256_raw(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ── The encryption invariant, enforced by the type system ─────────────────────
//
// "Nothing leaves the process unencrypted" (CLAUDE.md) would hold by
// convention alone if every transport took `Vec<u8>`: a future `peer.send_binary(
// plaintext)` would have compiled and shipped, and no test would have failed.
//
// The two newtypes below make that a **compile error** instead:
//
//   * [`Ciphertext`] — bytes that came out of AES-256-GCM. Private field, and
//     the only constructor is [`StreamCipher::encrypt_chunk`], so holding one
//     is proof that the cipher ran.
//   * [`Sealed`] — a complete transport message: protocol framing followed by
//     ciphertext. Private field, minted only in this module.
//
// Every byte-oriented transport API (`webrtc::{Sender,Receiver}Peer::
// send_binary`, `p2p::sender_adapter::SenderTransport::send_binary`,
// `commands::sync_tcp::write_sealed_for`) takes `Sealed`, so plaintext cannot be
// named where the wire is written.
//
// Do not add a public `Sealed::from_bytes`-style constructor: it would restore
// exactly the hole these types exist to close.

/// Raw AES-256-GCM ciphertext.
///
/// The field is private and the only way to obtain one is
/// [`StreamCipher::encrypt_chunk`] — a value of this type is therefore evidence
/// that the user's password-derived key was applied to the bytes inside.
///
/// Intentionally minimal: no `Clone`, no `Deref`, no `From<Vec<u8>>`. Every
/// trait added here widens the surface a future regression can slip through.
pub struct Ciphertext(Vec<u8>);

/// Longest wire header that may legally precede ciphertext inside a [`Sealed`]
/// message. The two framings in use are 9 bytes (`[tag][u64 index]`, P2P codec)
/// and 8 bytes (`[u64 frame index]`, sync sealer); the cap exists so a header
/// can never become a smuggling channel for user data.
const MAX_FRAME_HEADER_BYTES: usize = 16;

impl Ciphertext {
    /// Read-only view. Deliberately no `From<Ciphertext> for Vec<u8>` and no
    /// way back to a `Ciphertext` from bytes — see the module note above.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Test-only constructor so adapter tests can use an identity "cipher"
    /// instead of paying a 250k-round PBKDF2 derivation per case.
    ///
    /// `#[cfg(test)]` — absent from the shipping binary, so it cannot be used
    /// to put plaintext on a real wire.
    #[cfg(test)]
    pub fn test_only_from_bytes(bytes: Vec<u8>) -> Ciphertext {
        Ciphertext(bytes)
    }

    /// Wrap this ciphertext in its wire framing, producing a transport-ready
    /// [`Sealed`] message: `header` followed by the ciphertext.
    ///
    /// `header` is **protocol framing only** — a frame tag and an index or
    /// count. It must never carry user data (file names, paths, sizes of real
    /// files, manifest bytes); those belong inside the ciphertext. The length
    /// cap below is the mechanical half of that rule.
    ///
    /// # Panics
    /// If `header` is longer than [`MAX_FRAME_HEADER_BYTES`] — nothing that
    /// long is framing, so it is a programming error, not a runtime condition.
    pub fn into_sealed_frame(self, header: &[u8]) -> Sealed {
        assert!(
            header.len() <= MAX_FRAME_HEADER_BYTES,
            "a {}-byte frame header is not protocol framing — user data belongs inside the ciphertext",
            header.len()
        );
        let mut out = Vec::with_capacity(header.len() + self.0.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&self.0);
        Sealed(out)
    }
}

/// A complete message that is safe to hand to a transport: protocol framing
/// plus AES-256-GCM ciphertext derived from the user's password.
///
/// The field is private and this module has no constructor that accepts caller
/// bytes, so `Sealed` cannot be produced from plaintext outside `crypto`. Every
/// send API that puts bytes on a socket or DataChannel takes this type.
pub struct Sealed(Vec<u8>);

impl Sealed {
    /// The protocol's fixed-shape control frame: `[tag][u64 value]`.
    ///
    /// This is the **one** message on the binary wire that carries no
    /// ciphertext — the P2P `end` frame (`[0x02][u64 totalChunks]`). It is a
    /// named exception rather than an escape hatch: the signature is
    /// `(u8, u64)`, so the entire 9-byte output is one protocol tag and one
    /// counter. No user data can be expressed through it.
    pub fn protocol_control(tag: u8, value: u64) -> Sealed {
        let mut out = Vec::with_capacity(9);
        out.push(tag);
        out.extend_from_slice(&value.to_be_bytes());
        Sealed(out)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume the message for a transport that needs an owned buffer.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    // Deliberately no `from_bytes`, not even under `#[cfg(test)]`: tests that
    // need an identity cipher go through `Ciphertext::test_only_from_bytes`, so
    // every `Sealed` in the codebase — test or production — is still built by
    // the real framing path.
}

/// Never let a debug print spill ciphertext (or, worse, invite someone to log
/// the plaintext next to it).
impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sealed({} bytes)", self.0.len())
    }
}

impl std::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ciphertext({} bytes)", self.0.len())
    }
}

/// Test helper: does `haystack` contain `needle` anywhere?
///
/// Used by the encryption-invariant regression tests, which capture the exact
/// bytes handed to a transport and assert that a distinctive plaintext marker —
/// file content *and* file name — never appears in them.
#[cfg(test)]
pub fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

// ── Streaming Encryption ──────────────────────────────────────────────────────

/// Metadata sent once before streaming chunks.
/// Receiver uses this to derive the same key and decrypt each chunk.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct StreamEncryptionMetadata {
    pub algorithm: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub base_iv: String,
    pub chunk_size: usize,
    pub total_chunks: usize,
    pub total_plaintext_size: u64,
}

/// What a `--sync` hello carries in the clear (task 187, bug 7): the four key-agreement fields of
/// exception 1, and nothing else. A peer needs them to derive the key; the cipher and the chunk
/// size are this build's own constants, and the two counters have no value in a hello.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncKeyAgreement {
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub base_iv: String,
}

/// The cipher a stream announces (AES-256-GCM): the one this build uses.
pub const STREAM_ALGORITHM: &str = "AES-GCM";

impl StreamEncryptionMetadata {
    /// The four fields a `--sync` hello carries (see [`SyncKeyAgreement`]).
    pub fn sync_key_agreement(&self) -> SyncKeyAgreement {
        SyncKeyAgreement {
            kdf: self.kdf.clone(),
            iterations: self.iterations,
            salt: self.salt.clone(),
            base_iv: self.base_iv.clone(),
        }
    }
}

impl SyncKeyAgreement {
    /// The stream metadata a receiver of a `--sync` hello works with: the peer's four fields and this
    /// build's own constants for the rest (the sync path keeps no chunk bookkeeping).
    pub fn into_metadata(self) -> StreamEncryptionMetadata {
        StreamEncryptionMetadata {
            algorithm: STREAM_ALGORITHM.into(),
            kdf: self.kdf,
            iterations: self.iterations,
            salt: self.salt,
            base_iv: self.base_iv,
            chunk_size: STREAM_CHUNK_SIZE,
            total_chunks: 0,
            total_plaintext_size: 0,
        }
    }
}

/// The top bit of the nonce index of a message a recipient seals back under the
/// sender's stream key (task 160). A chunk index is below the chunk count, far below
/// 2^63 (that would be 2^77 bytes), so a reply's nonce is never a chunk's.
pub const REPLY_FLAG: u64 = 1 << 63;

/// A fresh reply nonce index: [`REPLY_FLAG`] with 63 bits from `draw`. All ones (`u64::MAX`,
/// the one index a counter might one day be asked to step past) is never taken: it is drawn again.
fn reply_index(mut draw: impl FnMut() -> u64) -> u64 {
    loop {
        let index = REPLY_FLAG | (draw() & !REPLY_FLAG);
        if index != u64::MAX {
            return index;
        }
    }
}

/// Per-chunk streaming encryptor.
/// Derives the AES-256-GCM key once from password + salt, then encrypts
/// each chunk with IV = base_iv XOR chunk_index.
pub struct StreamCipher {
    cipher: Aes256Gcm,
    base_iv: [u8; IV_LEN],
    salt: [u8; SALT_LEN],
    chunk_index: u64,
    total_chunks: usize,
    total_plaintext_size: u64,
    /// The PBKDF2 count this key was derived with, announced in [`StreamCipher::metadata`].
    iterations: u32,
}

impl StreamCipher {
    /// Create a new streaming encryptor for the given password and total plaintext size.
    pub fn new(password: &str, total_plaintext_size: u64) -> Self {
        let mut salt = [0u8; SALT_LEN];
        let mut base_iv = [0u8; IV_LEN];
        os_fill(&mut salt);
        os_fill(&mut base_iv);

        let key = derive_key(password, &salt, ITERATIONS);
        let cipher = aes_cipher(&key);

        let total_chunks = if total_plaintext_size == 0 {
            0
        } else {
            (total_plaintext_size as usize + STREAM_CHUNK_SIZE - 1) / STREAM_CHUNK_SIZE
        };

        Self {
            cipher,
            base_iv,
            salt,
            chunk_index: 0,
            total_chunks,
            total_plaintext_size,
            iterations: ITERATIONS,
        }
    }

    /// Create with explicit salt and base_iv (for deterministic tests and cross-compat).
    #[allow(dead_code)]
    pub fn with_params(
        password: &str,
        salt: [u8; SALT_LEN],
        base_iv: [u8; IV_LEN],
        total_plaintext_size: u64,
    ) -> Self {
        Self::with_iterations(password, salt, base_iv, total_plaintext_size, ITERATIONS)
    }

    /// [`StreamCipher::with_params`] with the PBKDF2 count given. Private: production
    /// encrypts with [`ITERATIONS`] only; the tests announce another count through it.
    fn with_iterations(
        password: &str,
        salt: [u8; SALT_LEN],
        base_iv: [u8; IV_LEN],
        total_plaintext_size: u64,
        iterations: u32,
    ) -> Self {
        let key = derive_key(password, &salt, iterations);
        let cipher = aes_cipher(&key);
        let total_chunks = (total_plaintext_size as usize).div_ceil(STREAM_CHUNK_SIZE);
        Self { cipher, base_iv, salt, chunk_index: 0, total_chunks, total_plaintext_size, iterations }
    }

    /// A stream key with another PBKDF2 count and a random salt and IV, announcing that count
    /// in its metadata (tests: a sender that is not this build).
    #[cfg(test)]
    pub(crate) fn with_iterations_for_test(password: &str, iterations: u32) -> Self {
        let (mut salt, mut base_iv) = ([0u8; SALT_LEN], [0u8; IV_LEN]);
        os_fill(&mut salt);
        os_fill(&mut base_iv);
        Self::with_iterations(password, salt, base_iv, 10, iterations)
    }

    /// Seal one reply a recipient sends back under the sender's stream key (task 160: the
    /// refusal of a name). Returns the nonce index it used and the ciphertext.
    ///
    /// Every reply gets its own index: [`REPLY_FLAG`] with 63 random bits from the OS
    /// generator. A sender's chunk index never reaches 2^63 (that is 2^77 bytes), so the
    /// nonce is never a chunk's, and two replies under one key (two refusals under one
    /// announced metadata) share a nonce only with probability 2^-63. It goes through
    /// [`StreamCipher::encrypt_chunk`], the only producer of a [`Ciphertext`].
    pub fn seal_reply(&mut self, plaintext: &[u8]) -> Result<(u64, Ciphertext), CryptoError> {
        let index = reply_index(os_u64);
        self.skip_to(index);
        self.encrypt_chunk(plaintext).map(|ciphertext| (index, ciphertext))
    }

    /// [`StreamCipher::seal_reply`] at a nonce index the test picks (the vectors of task 166 fix
    /// the index the production code draws at random).
    #[cfg(test)]
    pub(crate) fn seal_reply_at(&mut self, index: u64, plaintext: &[u8]) -> Result<Ciphertext, CryptoError> {
        self.skip_to(index);
        self.encrypt_chunk(plaintext)
    }

    /// Returns the metadata to send to the recipient before streaming.
    pub fn metadata(&self) -> StreamEncryptionMetadata {
        StreamEncryptionMetadata {
            algorithm: STREAM_ALGORITHM.into(),
            kdf: KDF_PBKDF2.into(),
            iterations: self.iterations,
            salt: B64.encode(self.salt),
            base_iv: B64.encode(self.base_iv),
            chunk_size: STREAM_CHUNK_SIZE,
            total_chunks: self.total_chunks,
            total_plaintext_size: self.total_plaintext_size,
        }
    }

    /// Encrypt a single chunk. Returns ciphertext + GCM tag (plaintext.len() + 16 bytes).
    /// Advances the internal chunk counter.
    ///
    /// This is the **only** constructor of [`Ciphertext`], which in turn is the
    /// only route to a [`Sealed`] transport message — that chain is what makes
    /// plaintext-on-the-wire a compile error rather than a review miss.
    pub fn encrypt_chunk(&mut self, plaintext: &[u8]) -> Result<Ciphertext, CryptoError> {
        let nonce = self.derive_nonce(self.chunk_index);
        let ciphertext = self
            .cipher
            .encrypt(&aes_nonce(&nonce), plaintext)
            .map_err(|_| CryptoError::DecryptFailed)?;
        self.chunk_index += 1;
        Ok(Ciphertext(ciphertext))
    }

    /// Current chunk index (number of chunks encrypted so far).
    pub fn chunk_index(&self) -> u64 {
        self.chunk_index
    }

    /// Skip to a specific chunk index (for resume support).
    /// The next `encrypt_chunk` call will use this index for nonce derivation.
    pub fn skip_to(&mut self, index: u64) {
        self.chunk_index = index;
    }

    /// Derive nonce for a given chunk index: base_iv XOR index (big-endian in last 8 bytes).
    fn derive_nonce(&self, index: u64) -> [u8; IV_LEN] {
        let mut nonce = self.base_iv;
        let index_bytes = index.to_be_bytes(); // 8 bytes
        // XOR into the last 8 bytes of the 12-byte nonce
        for i in 0..8 {
            nonce[IV_LEN - 8 + i] ^= index_bytes[i];
        }
        nonce
    }
}

/// The recipient's handle on the sender's key for replies (task 160): it can seal a reply
/// ([`StreamCipher::seal_reply`]) and nothing else, so it cannot announce metadata or encrypt a
/// chunk.
pub struct ReplySealer {
    cipher: StreamCipher,
}

impl ReplySealer {
    pub fn seal_reply(&mut self, plaintext: &[u8]) -> Result<(u64, Ciphertext), CryptoError> {
        self.cipher.seal_reply(plaintext)
    }

    /// [`ReplySealer::seal_reply`] at the nonce index the test picks (task 166's vectors).
    #[cfg(test)]
    pub(crate) fn seal_reply_at(&mut self, index: u64, plaintext: &[u8]) -> Result<Ciphertext, CryptoError> {
        self.cipher.seal_reply_at(index, plaintext)
    }

    /// The PBKDF2 count the key was derived with (tests).
    #[cfg(test)]
    pub(crate) fn iterations(&self) -> u32 {
        self.cipher.iterations
    }
}

/// Per-chunk streaming decryptor.
/// Reconstructs the same key from password + metadata, then decrypts each chunk.
pub struct StreamDecryptor {
    cipher: Aes256Gcm,
    base_iv: [u8; IV_LEN],
    iterations: u32,
    chunk_index: u64,
    #[allow(dead_code)]
    pub total_chunks: usize,
    #[allow(dead_code)]
    pub total_plaintext_size: u64,
}

impl StreamDecryptor {
    /// Create a decryptor from the metadata received from the sender.
    pub fn from_metadata(
        metadata: &StreamEncryptionMetadata,
        password: &str,
    ) -> Result<Self, CryptoError> {
        // Decrypt site 2/6 (task 082). This is the single entry point for every
        // streaming receive — single-file P2P, `--zip`, and `--sync` (both the
        // TCP wire and `sync_flow::Unsealer`) — so the fence covers all of them.
        validate_kdf_params(&metadata.kdf, metadata.iterations)?;

        let salt = B64.decode(&metadata.salt).map_err(|_| CryptoError::DecryptFailed)?;
        let base_iv_vec = B64.decode(&metadata.base_iv).map_err(|_| CryptoError::DecryptFailed)?;

        if salt.len() != SALT_LEN || base_iv_vec.len() != IV_LEN {
            return Err(CryptoError::DecryptFailed);
        }

        let key = derive_key(password, &salt, metadata.iterations);
        let cipher = aes_cipher(&key);

        let mut base_iv = [0u8; IV_LEN];
        base_iv.copy_from_slice(&base_iv_vec);

        Ok(Self {
            cipher,
            base_iv,
            iterations: metadata.iterations,
            chunk_index: 0,
            total_chunks: metadata.total_chunks,
            total_plaintext_size: metadata.total_plaintext_size,
        })
    }

    /// Decrypt a single chunk. Returns plaintext.
    /// Advances the internal chunk counter.
    #[allow(dead_code)]
    pub fn decrypt_chunk(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = self.derive_nonce(self.chunk_index);
        let plaintext = self
            .cipher
            .decrypt(&aes_nonce(&nonce), ciphertext)
            .map_err(|_| CryptoError::DecryptFailed)?;
        self.chunk_index += 1;
        Ok(plaintext)
    }

    /// Decrypt a chunk at a specific index (for resume support).
    /// Sets internal counter to index + 1 after decryption.
    pub fn decrypt_chunk_at(&mut self, ciphertext: &[u8], index: u64) -> Result<Vec<u8>, CryptoError> {
        let nonce = self.derive_nonce(index);
        let plaintext = self
            .cipher
            .decrypt(&aes_nonce(&nonce), ciphertext)
            .map_err(|_| CryptoError::DecryptFailed)?;
        self.chunk_index = index + 1;
        Ok(plaintext)
    }

    /// Open the recipient's reply ([`StreamCipher::seal_reply`]) sealed at `index`. Fails on
    /// anything that was not sealed under this stream's key, and on an index without
    /// [`REPLY_FLAG`] (a chunk's nonce is not a reply's).
    pub fn open_reply(&mut self, index: u64, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if index & REPLY_FLAG == 0 {
            return Err(CryptoError::DecryptFailed);
        }
        // A reply is not a chunk: it moves no counter. (The all-ones index is a valid reply index
        // for a recipient other than this CLI, and `decrypt_chunk_at` would overflow stepping past it.)
        let nonce = self.derive_nonce(index);
        self.cipher.decrypt(&aes_nonce(&nonce), ciphertext).map_err(|_| CryptoError::DecryptFailed)
    }

    /// The recipient's side of this key for its replies, without a second key derivation:
    /// the same key, base IV and iteration count this decryptor was built from, able to do one
    /// thing: seal a reply.
    pub fn reply_cipher(&self) -> ReplySealer {
        ReplySealer {
            cipher: StreamCipher {
                cipher: self.cipher.clone(),
                base_iv: self.base_iv,
                salt: [0; SALT_LEN],
                chunk_index: 0,
                total_chunks: self.total_chunks,
                total_plaintext_size: self.total_plaintext_size,
                iterations: self.iterations,
            },
        }
    }

    /// Current chunk index (number of chunks decrypted so far).
    #[allow(dead_code)]
    pub fn chunk_index(&self) -> u64 {
        self.chunk_index
    }

    /// Skip to a specific chunk index. Only tests use it: the recipient decrypts each
    /// chunk at the index its frame carries (`decrypt_chunk_at`), so it keeps no position.
    #[cfg(test)]
    pub fn skip_to(&mut self, index: u64) {
        self.chunk_index = index;
    }

    /// Derive nonce for a given chunk index: base_iv XOR index (big-endian in last 8 bytes).
    fn derive_nonce(&self, index: u64) -> [u8; IV_LEN] {
        let mut nonce = self.base_iv;
        let index_bytes = index.to_be_bytes();
        for i in 0..8 {
            nonce[IV_LEN - 8 + i] ^= index_bytes[i];
        }
        nonce
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// `SyncKeyAgreement` refuses a field beyond its four (task 187): the attribute is a second guard
    /// behind `read_sync_key_agreement`'s own check.
    #[test]
    fn a_sync_key_agreement_with_an_extra_field_does_not_deserialise() {
        let four = serde_json::json!({"kdf": "PBKDF2", "iterations": 250_000, "salt": "AAAAAAAAAAAAAAAAAAAAAA==", "baseIv": "AAAAAAAAAAAAAAAA"});
        assert!(serde_json::from_value::<SyncKeyAgreement>(four.clone()).is_ok());
        for extra in ["algorithm", "chunkSize", "totalChunks", "totalPlaintextSize", "anything"] {
            let mut with = four.clone();
            with[extra] = serde_json::json!(1);
            let err = serde_json::from_value::<SyncKeyAgreement>(with).unwrap_err().to_string();
            assert!(err.contains("unknown field"), "{extra}: {err}");
        }
    }


    #[test]
    fn round_trip_text() {
        let plain = b"hello world";
        let result = encrypt_bytes(plain, "strongpassword");
        let decrypted =
            decrypt_bytes(&result.encrypted_payload, &result.encryption_metadata, "strongpassword")
                .unwrap();
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn round_trip_binary() {
        let plain: Vec<u8> = (0u8..=255).collect();
        let result = encrypt_bytes(&plain, "anotherpassword");
        let decrypted = decrypt_bytes(
            &result.encrypted_payload,
            &result.encryption_metadata,
            "anotherpassword",
        )
        .unwrap();
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn wrong_password_fails() {
        let result = encrypt_bytes(b"secret", "correct");
        let err =
            decrypt_bytes(&result.encrypted_payload, &result.encryption_metadata, "wrong");
        assert!(err.is_err());
    }

    #[test]
    fn sha256_hex_known_value() {
        // echo -n "password" | sha256sum
        assert_eq!(
            sha256_hex("password"),
            "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
        );
    }

    #[test]
    fn metadata_fields_are_correct() {
        let result = encrypt_bytes(b"test", "pass");
        let m = &result.encryption_metadata;
        assert_eq!(m.algorithm, "AES-GCM");
        assert_eq!(m.kdf, "PBKDF2");
        assert_eq!(m.iterations, 250_000);
        assert_eq!(B64.decode(&m.salt).unwrap().len(), SALT_LEN);
        assert_eq!(B64.decode(&m.iv).unwrap().len(), IV_LEN);
    }

    // Cross-compatibility test: uses deterministic salt+iv to produce a ciphertext,
    // then verifies Rust can both encrypt and decrypt using the same key material as
    // the Web Crypto API would use with those parameters.
    #[test]
    fn ts_cross_compat_deterministic() {
        let salt: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let iv: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let password = "testpassword";
        let plaintext = b"cross compat";

        let result = encrypt_bytes_with(&salt, &iv, plaintext, password);
        let decrypted =
            decrypt_bytes(&result.encrypted_payload, &result.encryption_metadata, password)
                .unwrap();
        assert_eq!(decrypted, plaintext);
        // metadata encodes to standard base64 (not URL-safe), matching Node.js Buffer.from().toString('base64')
        assert_eq!(result.encryption_metadata.salt, "AAECAwQFBgcICQoLDA0ODw==");
        assert_eq!(result.encryption_metadata.iv, "AAECAwQFBgcICQoL");
    }

    // ── StreamCipher tests ────────────────────────────────────────────────────

    #[test]
    fn stream_cipher_round_trip_single_chunk() {
        let plaintext = b"hello stream encryption";
        let mut enc = StreamCipher::new("password123", plaintext.len() as u64);
        let meta = enc.metadata();
        let ciphertext = enc.encrypt_chunk(plaintext).unwrap();

        let mut dec = StreamDecryptor::from_metadata(&meta, "password123").unwrap();
        let decrypted = dec.decrypt_chunk(ciphertext.as_bytes()).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn stream_cipher_round_trip_multi_chunk() {
        // 40 KB plaintext → 3 chunks (16KB + 16KB + 8KB)
        let plaintext: Vec<u8> = (0..40_000).map(|i| (i % 256) as u8).collect();
        let mut enc = StreamCipher::new("multipass", plaintext.len() as u64);
        let meta = enc.metadata();
        assert_eq!(meta.total_chunks, 3);

        let mut chunks = Vec::new();
        for chunk_data in plaintext.chunks(STREAM_CHUNK_SIZE) {
            chunks.push(enc.encrypt_chunk(chunk_data).unwrap());
        }

        let mut dec = StreamDecryptor::from_metadata(&meta, "multipass").unwrap();
        let mut result = Vec::new();
        for ct in &chunks {
            result.extend(dec.decrypt_chunk(ct.as_bytes()).unwrap());
        }
        assert_eq!(result, plaintext);
    }

    #[test]
    fn stream_cipher_wrong_password_fails() {
        let plaintext = b"secret data";
        let mut enc = StreamCipher::new("correct", plaintext.len() as u64);
        let meta = enc.metadata();
        let ciphertext = enc.encrypt_chunk(plaintext).unwrap();

        let mut dec = StreamDecryptor::from_metadata(&meta, "wrong").unwrap();
        assert!(dec.decrypt_chunk(ciphertext.as_bytes()).is_err());
    }

    #[test]
    fn stream_cipher_chunk_index_advances() {
        let mut enc = StreamCipher::new("pass", 32768);
        assert_eq!(enc.chunk_index(), 0);
        enc.encrypt_chunk(&[0u8; 16384]).unwrap();
        assert_eq!(enc.chunk_index(), 1);
        enc.encrypt_chunk(&[0u8; 16384]).unwrap();
        assert_eq!(enc.chunk_index(), 2);
    }

    #[test]
    fn stream_cipher_different_nonces_per_chunk() {
        // Same plaintext, different chunk indices → different ciphertexts
        let plaintext = [42u8; 100];
        let salt = [0u8; SALT_LEN];
        let base_iv = [0u8; IV_LEN];
        let mut enc = StreamCipher::with_params("pass", salt, base_iv, 200);
        let ct1 = enc.encrypt_chunk(&plaintext).unwrap();
        let ct2 = enc.encrypt_chunk(&plaintext).unwrap();
        assert_ne!(ct1.as_bytes(), ct2.as_bytes()); // different nonces → different ciphertext
    }

    #[test]
    fn stream_cipher_resume_decrypt_at() {
        let plaintext: Vec<u8> = (0..48_000).map(|i| (i % 256) as u8).collect();
        let chunks: Vec<&[u8]> = plaintext.chunks(STREAM_CHUNK_SIZE).collect();
        let mut enc = StreamCipher::new("resume", plaintext.len() as u64);
        let meta = enc.metadata();

        let mut encrypted: Vec<Vec<u8>> = Vec::new();
        for c in &chunks {
            encrypted.push(enc.encrypt_chunk(c).unwrap().as_bytes().to_vec());
        }

        // Simulate resume: skip first chunk, decrypt from index 1
        let mut dec = StreamDecryptor::from_metadata(&meta, "resume").unwrap();
        dec.skip_to(1);
        let d1 = dec.decrypt_chunk(&encrypted[1]).unwrap();
        assert_eq!(d1, chunks[1]);
        let d2 = dec.decrypt_chunk(&encrypted[2]).unwrap();
        assert_eq!(d2, chunks[2]);
    }

    #[test]
    fn stream_cipher_deterministic_cross_compat() {
        // Deterministic params for cross-platform testing with TypeScript
        let salt: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let base_iv: [u8; 12] = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120];
        let password = "streamtest";
        let plaintext = b"streaming cross compat test data";

        let mut enc = StreamCipher::with_params(password, salt, base_iv, plaintext.len() as u64);
        let meta = enc.metadata();
        let ciphertext = enc.encrypt_chunk(plaintext).unwrap();

        // Verify metadata encodes correctly
        assert_eq!(meta.salt, "AAECAwQFBgcICQoLDA0ODw==");
        assert_eq!(meta.base_iv, "ChQeKDI8RlBaZG54");
        assert_eq!(meta.chunk_size, STREAM_CHUNK_SIZE);
        assert_eq!(meta.total_chunks, 1);
        assert_eq!(meta.total_plaintext_size, 32);

        // Round-trip
        let mut dec = StreamDecryptor::from_metadata(&meta, password).unwrap();
        let decrypted = dec.decrypt_chunk(ciphertext.as_bytes()).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn stream_cipher_metadata_serialization() {
        let enc = StreamCipher::new("pass", 100_000);
        let meta = enc.metadata();
        let json = serde_json::to_string(&meta).unwrap();
        let deserialized: StreamEncryptionMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.algorithm, "AES-GCM");
        assert_eq!(deserialized.iterations, ITERATIONS);
        assert_eq!(deserialized.chunk_size, STREAM_CHUNK_SIZE);
        assert_eq!(deserialized.total_chunks, 7); // ceil(100000/16384)
    }

    // ── Task 082: the KDF-parameter fence ─────────────────────────────────────
    //
    // Hardening, not a fix for a live hole: the encrypt path uses the
    // compile-time `ITERATIONS`, and a server that lies about the count today
    // only yields a wrong key and a clean AES-GCM auth failure. These tests
    // pin the fence so that stays true if a crypto parameter ever moves
    // server-side.
    //
    // Every case below covers one of the CLI's decrypt sites:
    //   1. `decrypt_bytes`                  — server-share payload
    //   2. `StreamDecryptor::from_metadata` — P2P / `--zip` / `--sync`

    const HIGHER: u32 = 300_000; // a hypothetical future ITERATIONS

    /// Build an `EncryptionMetadata` + payload at an arbitrary iteration count,
    /// bypassing the compile-time `ITERATIONS` the encrypt path uses.
    fn payload_at(iterations: u32, kdf: &str, password: &str, plaintext: &[u8]) -> (String, EncryptionMetadata) {
        let salt = [7u8; SALT_LEN];
        let iv = [9u8; IV_LEN];
        let key = derive_key(password, &salt, iterations);
        let cipher = aes_cipher(&key);
        let ct = cipher.encrypt(&aes_nonce(&iv), plaintext).unwrap();
        (
            B64.encode(&ct),
            EncryptionMetadata {
                algorithm: "AES-GCM".into(),
                kdf: kdf.into(),
                iterations,
                salt: B64.encode(salt),
                iv: B64.encode(iv),
            },
        )
    }

    /// Single-chunk stream metadata + chunk 0 at an arbitrary iteration count.
    /// Chunk 0's nonce is `base_iv XOR 0`, i.e. `base_iv` itself.
    fn stream_chunk_at(
        iterations: u32,
        kdf: &str,
        password: &str,
        plaintext: &[u8],
    ) -> (Vec<u8>, StreamEncryptionMetadata) {
        let salt = [3u8; SALT_LEN];
        let base_iv = [5u8; IV_LEN];
        let key = derive_key(password, &salt, iterations);
        let cipher = aes_cipher(&key);
        let ct = cipher.encrypt(&aes_nonce(&base_iv), plaintext).unwrap();
        (
            ct,
            StreamEncryptionMetadata {
                algorithm: "AES-GCM".into(),
                kdf: kdf.into(),
                iterations,
                salt: B64.encode(salt),
                base_iv: B64.encode(base_iv),
                chunk_size: STREAM_CHUNK_SIZE,
                total_chunks: 1,
                total_plaintext_size: plaintext.len() as u64,
            },
        )
    }

    #[test]
    fn the_floor_matches_the_shipped_iteration_count() {
        // Not cosmetic: MIN_KDF_ITERATIONS may only equal ITERATIONS because no
        // share has ever been produced with a lower count. If ITERATIONS is ever
        // raised, this assertion is the prompt to think — the floor must stay at
        // the LOWEST count still in the wild, not track the new value blindly.
        assert_eq!(MIN_KDF_ITERATIONS, ITERATIONS);
        assert_eq!(KDF_PBKDF2, "PBKDF2");
    }

    #[test]
    fn validate_kdf_params_is_an_inclusive_floor_and_no_ceiling() {
        assert!(validate_kdf_params(KDF_PBKDF2, MIN_KDF_ITERATIONS).is_ok());
        assert!(validate_kdf_params(KDF_PBKDF2, MIN_KDF_ITERATIONS - 1).is_err());
        assert!(validate_kdf_params(KDF_PBKDF2, u32::MAX).is_ok());
    }

    #[test]
    fn a_refused_iteration_count_names_the_numbers_and_the_tampering() {
        let err = validate_kdf_params(KDF_PBKDF2, 1_000).unwrap_err().to_string();
        assert!(err.contains("1000"), "{err}");
        assert!(err.contains("250000"), "{err}");
        assert!(err.contains("tampered"), "{err}");
    }

    #[test]
    fn a_refused_kdf_names_the_unsupported_value() {
        let err = validate_kdf_params("Argon2id", ITERATIONS).unwrap_err().to_string();
        assert!(err.contains("Argon2id"), "{err}");
        assert!(err.contains("PBKDF2"), "{err}");
        assert!(err.contains("tampered"), "{err}");
    }

    #[test]
    fn decrypt_bytes_refuses_a_sub_floor_iteration_count() {
        let (payload, meta) = payload_at(1_000, KDF_PBKDF2, "pw", b"secret");
        let err = decrypt_bytes(&payload, &meta, "pw").unwrap_err();
        assert_eq!(format!("{err:?}"), "WeakKdfParameters { declared: 1000, minimum: 250000 }");
    }

    #[test]
    fn decrypt_bytes_refuses_an_unknown_kdf() {
        let (payload, meta) = payload_at(ITERATIONS, "Argon2id", "pw", b"secret");
        let err = decrypt_bytes(&payload, &meta, "pw").unwrap_err();
        assert_eq!(format!("{err:?}"), r#"UnsupportedKdf { declared: "Argon2id", supported: "PBKDF2" }"#);
    }

    #[test]
    fn decrypt_bytes_accepts_the_floor_exactly_and_anything_above_it() {
        let (payload, meta) = payload_at(MIN_KDF_ITERATIONS, KDF_PBKDF2, "pw", b"at the floor");
        assert_eq!(decrypt_bytes(&payload, &meta, "pw").unwrap(), b"at the floor");

        let (payload, meta) = payload_at(HIGHER, KDF_PBKDF2, "pw", b"above the floor");
        assert_eq!(decrypt_bytes(&payload, &meta, "pw").unwrap(), b"above the floor");
    }

    #[test]
    fn stream_decryptor_refuses_a_sub_floor_iteration_count() {
        let (_, meta) = stream_chunk_at(1_000, KDF_PBKDF2, "pw", b"chunk");
        // `StreamDecryptor` deliberately has no `Debug` (it holds key material),
        // so take the error with `err()` instead of `unwrap_err`.
        let err = StreamDecryptor::from_metadata(&meta, "pw").err().unwrap();
        assert_eq!(format!("{err:?}"), "WeakKdfParameters { declared: 1000, minimum: 250000 }");
    }

    #[test]
    fn stream_decryptor_refuses_an_unknown_kdf() {
        let (_, meta) = stream_chunk_at(ITERATIONS, "scrypt", "pw", b"chunk");
        let err = StreamDecryptor::from_metadata(&meta, "pw").err().unwrap();
        assert_eq!(format!("{err:?}"), r#"UnsupportedKdf { declared: "scrypt", supported: "PBKDF2" }"#);
    }

    #[test]
    fn stream_decryptor_accepts_the_floor_exactly_and_anything_above_it() {
        let (ct, meta) = stream_chunk_at(MIN_KDF_ITERATIONS, KDF_PBKDF2, "pw", b"at the floor");
        let mut dec = StreamDecryptor::from_metadata(&meta, "pw").unwrap();
        assert_eq!(dec.decrypt_chunk(&ct).unwrap(), b"at the floor");

        let (ct, meta) = stream_chunk_at(HIGHER, KDF_PBKDF2, "pw", b"above the floor");
        let mut dec = StreamDecryptor::from_metadata(&meta, "pw").unwrap();
        assert_eq!(dec.decrypt_chunk(&ct).unwrap(), b"above the floor");
    }

    #[test]
    fn ordinary_shares_are_untouched_by_the_fence() {
        // The regression that matters: everything the CLI actually produces
        // still round-trips, and a wrong password still reads as a wrong
        // password rather than as a parameter refusal.
        let result = encrypt_bytes(b"business as usual", "pw");
        assert_eq!(result.encryption_metadata.kdf, KDF_PBKDF2);
        assert_eq!(result.encryption_metadata.iterations, MIN_KDF_ITERATIONS);
        assert_eq!(
            decrypt_bytes(&result.encrypted_payload, &result.encryption_metadata, "pw").unwrap(),
            b"business as usual"
        );
        let err = decrypt_bytes(&result.encrypted_payload, &result.encryption_metadata, "nope")
            .unwrap_err();
        assert_eq!(format!("{err:?}"), "DecryptFailed");
        assert_eq!(err.to_string(), "Wrong password or corrupted data");
    }

    // ── Task 140: independent vectors, every refusal, the nonce at every boundary ──
    //
    // Every expected byte below comes from somewhere other than `crypto.rs`:
    //   - RFC 7914 section 11: PBKDF2-HMAC-SHA256("passwd", "salt", c = 1), first 32 bytes.
    //   - Node.js `crypto` (OpenSSL): `pbkdf2Sync(..., 250000, 32, 'sha256')` and
    //     `aes-256-gcm`, over the CLI's own fixed inputs (salt 0..15, IV 0..11, base IV
    //     10,20,..,120, "testpassword", "streamtest") — the same inputs the web test uses.
    //     The script is the one the task-133 web vectors were built with.
    //   - FIPS 180-2 / Node `createHash('sha256')` for the digests.
    // Where a vector is also composed here, it is composed from the `pbkdf2`, `aes-gcm`
    // and `sha2` crates directly, never through `derive_key`/`StreamCipher`.

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const SALT_0_15: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const IV_0_11: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const BASE_IV: [u8; 12] = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120];
    const STREAM_PT: &[u8] = b"streaming cross compat test data";

    const KEY_TESTPASSWORD_HEX: &str = "c2874700ac5904678823ae952a5f0f35a0649f12f14c5bc387ed6f9497fb3289";
    const KEY_STREAMTEST_HEX: &str = "3df52a4069f4da41d44f2e12d8ecdacb442d63e915285e780c11aac9e2ef8024";
    /// AES-256-GCM(key = KEY_TESTPASSWORD, iv = 0..11, "cross compat"), base64 of ciphertext || tag.
    const SEAL_CROSS_COMPAT_B64: &str = "2v5UuebbKhn4nA3eRAQm0ICuXdW2CYg5sIVIjg==";
    /// The same key and IV over the empty plaintext: the 16-byte tag alone.
    const SEAL_EMPTY_HEX: &str = "893c20dfd9b4eacc4d298e342b11cd63";

    /// `(chunk index, nonce = BASE_IV with the index XORed into its last 8 bytes, ciphertext || tag
    /// of STREAM_PT under KEY_STREAMTEST)`, from Node. The indexes sit on the 8-bit, 32-bit and
    /// 53-bit boundaries and at u64::MAX.
    const STREAM_VECTORS: [(u64, &str, &str); 9] = [
        (0, "0a141e28323c46505a646e78", "bfb9587d80f7f38d4cba38973efbbf4c62509210d87f8de9516a00f5eb281f7313e468f1ab5c8e753204cc6412ac2265"),
        (1, "0a141e28323c46505a646e79", "ae5e7edc7a3bb435820d8a5cb0fcd7abeb69b7b0c8db51f8e1c4d8377d39daa4cebff90fa3ae1bcff4df5f540a99a371"),
        (255, "0a141e28323c46505a646e87", "6644d2fd20610672c092ac72b4e28462901294071aef221254b320b61a27023566528cce0049eb14f80a98206f02271e"),
        (256, "0a141e28323c46505a646f78", "c9ab6d97484080debcf0ef3be87c05c40662b437fa22bca120de281aa7510c6e5daac19f1cad29e5abd2b3f80968cb24"),
        (4_294_967_295, "0a141e28323c4650a59b9187", "1d7e3b59cea618d31a716a57b920f772b9e825788b40ce7fb4837174989465599eda093d28da60cbc738f7791bc18d4d"),
        (4_294_967_296, "0a141e28323c46515a646e78", "683741345ed2ed3bc80f358bbd887fe531a6946c57f827634196ddf7ac1ebb90925f4d542c09d833220ebc1cbc1aaf09"),
        (9_007_199_254_740_991, "0a141e283223b9afa59b9187", "1e56a969c01678dc03859844e45a0a3bcef35ff11fc976434cd94df0175f16c745f6de5a350365f5a42245ecab51d274"),
        (9_007_199_254_740_992, "0a141e28321c46505a646e78", "2b8e271793fd1c86905ea2203b97ae54fdf4417fe37577bde0d125924355b7e5668d19d847efe975524a07d8a0cc1669"),
        (u64::MAX, "0a141e28cdc3b9afa59b9187", "141e40185e0d48f9174c5af64179d8581f4f5e725fb772421d9de884dccf1595cadf1398e86ca7fc90d0cd92e4104835"),
    ];

    /// PBKDF2-HMAC-SHA256 straight from the `pbkdf2` crate, 32 bytes.
    fn independent_key(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut key);
        key
    }

    /// AES-256-GCM seal straight from the `aes-gcm` crate.
    fn independent_seal(key: &[u8; 32], nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
        aes_cipher(key).encrypt(&aes_nonce(nonce), plaintext).unwrap()
    }

    fn stream_metadata() -> StreamEncryptionMetadata {
        StreamCipher::with_params("streamtest", SALT_0_15, BASE_IV, STREAM_PT.len() as u64).metadata()
    }

    fn failure(result: Result<Vec<u8>, CryptoError>) -> String {
        format!("{:?}", result.unwrap_err())
    }

    fn cross_compat_envelope() -> (String, EncryptionMetadata) {
        (
            SEAL_CROSS_COMPAT_B64.to_string(),
            EncryptionMetadata {
                algorithm: "AES-GCM".into(),
                kdf: "PBKDF2".into(),
                iterations: 250_000,
                salt: B64.encode(SALT_0_15),
                iv: B64.encode(IV_0_11),
            },
        )
    }

    #[test]
    fn the_parameters_are_the_ones_the_web_client_writes() {
        assert_eq!(ITERATIONS, 250_000);
        assert_eq!(SALT_LEN, 16);
        assert_eq!(IV_LEN, 12);
        assert_eq!(KEY_LEN, 32);
        assert_eq!(STREAM_CHUNK_SIZE, 16_384);
        assert_eq!(MAX_FRAME_HEADER_BYTES, 16);
        assert_eq!(KDF_PBKDF2, "PBKDF2");
    }

    #[test]
    fn the_key_derivation_is_pbkdf2_hmac_sha256_by_the_published_rfc_7914_vector() {
        let expected = unhex("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
        assert_eq!(derive_key("passwd", b"salt", 1).to_vec(), expected);
    }

    #[test]
    fn the_shipped_keys_match_node_and_every_input_matters() {
        let key = derive_key("testpassword", &SALT_0_15, ITERATIONS);
        assert_eq!(to_hex(&key), KEY_TESTPASSWORD_HEX);
        assert_eq!(to_hex(&derive_key("streamtest", &SALT_0_15, ITERATIONS)), KEY_STREAMTEST_HEX);
        assert_eq!(key, independent_key(b"testpassword", &SALT_0_15, 250_000));
        // Off by one iteration, one byte of salt, one character of password: all different keys.
        assert_ne!(derive_key("testpassword", &SALT_0_15, ITERATIONS - 1), key);
        assert_ne!(derive_key("testpassword", &SALT_0_15, ITERATIONS + 1), key);
        let mut other_salt = SALT_0_15;
        other_salt[15] ^= 1;
        assert_ne!(derive_key("testpassword", &other_salt, ITERATIONS), key);
        assert_ne!(derive_key("testpassworD", &SALT_0_15, ITERATIONS), key);
    }

    #[test]
    fn the_one_shot_envelope_matches_the_node_vector_byte_for_byte() {
        let result = encrypt_bytes_with(&SALT_0_15, &IV_0_11, b"cross compat", "testpassword");
        assert_eq!(result.encrypted_payload, SEAL_CROSS_COMPAT_B64);
        let m = result.encryption_metadata;
        assert_eq!(
            (m.algorithm.as_str(), m.kdf.as_str(), m.iterations, m.salt.as_str(), m.iv.as_str()),
            ("AES-GCM", "PBKDF2", 250_000, "AAECAwQFBgcICQoLDA0ODw==", "AAECAwQFBgcICQoL")
        );
        // …and the same bytes composed from the primitive crates.
        let key = independent_key(b"testpassword", &SALT_0_15, 250_000);
        assert_eq!(B64.encode(independent_seal(&key, &IV_0_11, b"cross compat")), SEAL_CROSS_COMPAT_B64);
    }

    #[test]
    fn an_empty_plaintext_seals_to_the_tag_alone() {
        let result = encrypt_bytes_with(&SALT_0_15, &IV_0_11, b"", "testpassword");
        assert_eq!(to_hex(&B64.decode(&result.encrypted_payload).unwrap()), SEAL_EMPTY_HEX);
        let (_, meta) = cross_compat_envelope();
        assert_eq!(decrypt_bytes(&result.encrypted_payload, &meta, "testpassword").unwrap(), b"");
    }

    #[test]
    fn every_one_shot_encryption_draws_a_fresh_salt_and_iv_and_opens_with_the_primitive_crates() {
        let a = encrypt_bytes(b"same plaintext", "pw");
        let b = encrypt_bytes(b"same plaintext", "pw");
        assert_ne!(a.encryption_metadata.salt, b.encryption_metadata.salt, "the salt must be random");
        assert_ne!(a.encryption_metadata.iv, b.encryption_metadata.iv, "the IV must be random");
        assert_ne!(a.encrypted_payload, b.encrypted_payload);
        let salt = B64.decode(&a.encryption_metadata.salt).unwrap();
        let iv = B64.decode(&a.encryption_metadata.iv).unwrap();
        assert_eq!((salt.len(), iv.len()), (16, 12));
        let key = independent_key(b"pw", &salt, 250_000);
        let sealed = B64.decode(&a.encrypted_payload).unwrap();
        assert_eq!(sealed.len(), b"same plaintext".len() + 16);
        let opened = aes_cipher(&key)
            .decrypt(&aes_nonce(&iv), sealed.as_ref())
            .unwrap();
        assert_eq!(opened, b"same plaintext");
    }

    #[test]
    fn decrypt_bytes_opens_the_node_envelope_and_refuses_every_alteration_of_it() {
        let (payload, meta) = cross_compat_envelope();
        assert_eq!(decrypt_bytes(&payload, &meta, "testpassword").unwrap(), b"cross compat");

        let sealed = B64.decode(&payload).unwrap();
        let flip = |at: usize| {
            let mut tampered = sealed.clone();
            tampered[at] ^= 1;
            B64.encode(tampered)
        };
        assert_eq!(failure(decrypt_bytes(&payload, &meta, "testpasswor")), "DecryptFailed", "wrong password");
        assert_eq!(failure(decrypt_bytes(&flip(0), &meta, "testpassword")), "DecryptFailed", "first ciphertext byte");
        assert_eq!(failure(decrypt_bytes(&flip(sealed.len() - 1), &meta, "testpassword")), "DecryptFailed", "last tag byte");
        assert_eq!(failure(decrypt_bytes(&flip(sealed.len() - 16), &meta, "testpassword")), "DecryptFailed", "first tag byte");
        assert_eq!(failure(decrypt_bytes(&B64.encode(&sealed[..sealed.len() - 1]), &meta, "testpassword")), "DecryptFailed", "truncated");
        assert_eq!(failure(decrypt_bytes(&B64.encode(&sealed[..15]), &meta, "testpassword")), "DecryptFailed", "shorter than a tag");
        assert_eq!(failure(decrypt_bytes("", &meta, "testpassword")), "DecryptFailed", "empty payload");
        let mut longer = sealed.clone();
        longer.push(0);
        assert_eq!(failure(decrypt_bytes(&B64.encode(longer), &meta, "testpassword")), "DecryptFailed", "an extra byte");

        let other_salt = EncryptionMetadata { salt: B64.encode([9u8; 16]), ..meta.clone() };
        assert_eq!(failure(decrypt_bytes(&payload, &other_salt, "testpassword")), "DecryptFailed", "the salt is taken from the metadata");
        let other_iv = EncryptionMetadata { iv: B64.encode([9u8; 12]), ..meta.clone() };
        assert_eq!(failure(decrypt_bytes(&payload, &other_iv, "testpassword")), "DecryptFailed", "the IV is taken from the metadata");
    }

    #[test]
    fn decrypt_bytes_refuses_text_that_is_not_base64_in_each_of_its_three_fields() {
        let (payload, meta) = cross_compat_envelope();
        let bad_salt = EncryptionMetadata { salt: "not base64!".into(), ..meta.clone() };
        let bad_iv = EncryptionMetadata { iv: "not base64!".into(), ..meta.clone() };
        assert_eq!(failure(decrypt_bytes(&payload, &bad_salt, "testpassword")), "DecryptFailed");
        assert_eq!(failure(decrypt_bytes(&payload, &bad_iv, "testpassword")), "DecryptFailed");
        assert_eq!(failure(decrypt_bytes("not base64!", &meta, "testpassword")), "DecryptFailed");
    }

    #[test]
    fn the_refusal_messages_are_exact() {
        assert_eq!(CryptoError::DecryptFailed.to_string(), "Wrong password or corrupted data");
        assert_eq!(
            validate_kdf_params("PBKDF2", 249_999).unwrap_err().to_string(),
            "Refusing to decrypt: the metadata declares 249999 PBKDF2 iterations, below the minimum of 250000. The metadata may have been tampered with."
        );
        assert_eq!(
            validate_kdf_params("pbkdf2", 250_000).unwrap_err().to_string(),
            "Refusing to decrypt: unsupported key derivation function \"pbkdf2\" (this build only supports \"PBKDF2\"). The metadata may have been tampered with."
        );
    }

    #[test]
    fn the_kdf_fence_refuses_the_name_before_the_count_and_accepts_only_the_floor_and_above() {
        assert_eq!(format!("{:?}", validate_kdf_params("scrypt", 1).unwrap_err()), "UnsupportedKdf { declared: \"scrypt\", supported: \"PBKDF2\" }");
        assert_eq!(format!("{:?}", validate_kdf_params("", ITERATIONS).unwrap_err()), "UnsupportedKdf { declared: \"\", supported: \"PBKDF2\" }");
        assert_eq!(format!("{:?}", validate_kdf_params("PBKDF2 ", ITERATIONS).unwrap_err()), "UnsupportedKdf { declared: \"PBKDF2 \", supported: \"PBKDF2\" }");
        assert_eq!(format!("{:?}", validate_kdf_params("PBKDF2", 0).unwrap_err()), "WeakKdfParameters { declared: 0, minimum: 250000 }");
        assert_eq!(format!("{:?}", validate_kdf_params("PBKDF2", 249_999).unwrap_err()), "WeakKdfParameters { declared: 249999, minimum: 250000 }");
        assert!(validate_kdf_params("PBKDF2", 250_000).is_ok());
        assert!(validate_kdf_params("PBKDF2", 250_001).is_ok());
    }

    #[test]
    fn a_weak_or_foreign_envelope_is_refused_on_its_declared_values_even_when_the_data_would_open() {
        // A valid ciphertext under the declared (weak) parameters still refuses: the fence
        // runs on the declared values, not on whether the data would open.
        let (payload, meta) = payload_at(1_000, KDF_PBKDF2, "pw", b"secret");
        assert_eq!(
            format!("{:?}", decrypt_bytes(&payload, &meta, "pw").unwrap_err()),
            "WeakKdfParameters { declared: 1000, minimum: 250000 }"
        );
        let (_, stream_meta) = stream_chunk_at(ITERATIONS, "argon2id", "pw", b"chunk");
        assert_eq!(
            format!("{:?}", StreamDecryptor::from_metadata(&stream_meta, "pw").err().unwrap()),
            "UnsupportedKdf { declared: \"argon2id\", supported: \"PBKDF2\" }"
        );
    }

    /// Runs `work` on its own thread and waits a bounded time for its answer: a refusal that
    /// really comes before the key derivation returns at once, while one that derives first
    /// would grind through the 4.29 billion rounds asked for and miss the wait.
    fn answer_within_ten_seconds<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("refused within ten seconds: the refusal must come before any key is derived")
    }

    #[test]
    fn a_foreign_kdf_with_an_enormous_iteration_count_is_refused_before_any_key_is_derived() {
        // One-shot envelope: valid salt, IV and payload, so a derive-first order would reach
        // `derive_key` with u32::MAX rounds.
        let (payload, mut meta) = cross_compat_envelope();
        meta.kdf = "argon2id".into();
        meta.iterations = u32::MAX;
        let refusal = answer_within_ten_seconds(move || format!("{:?}", decrypt_bytes(&payload, &meta, "pw").unwrap_err()));
        assert_eq!(refusal, "UnsupportedKdf { declared: \"argon2id\", supported: \"PBKDF2\" }");

        // Stream decryptor: valid salt and base IV.
        let mut stream = stream_metadata();
        stream.kdf = "argon2id".into();
        stream.iterations = u32::MAX;
        let refusal = answer_within_ten_seconds(move || format!("{:?}", StreamDecryptor::from_metadata(&stream, "pw").err().unwrap()));
        assert_eq!(refusal, "UnsupportedKdf { declared: \"argon2id\", supported: \"PBKDF2\" }");
    }

    // ── the streaming cipher: the nonce of every chunk ───────────────────────

    #[test]
    fn the_stream_nonce_is_the_base_iv_xor_the_index_in_its_last_eight_bytes_at_every_boundary() {
        let cipher = StreamCipher::with_params("streamtest", SALT_0_15, BASE_IV, 32);
        let metadata = stream_metadata();
        let decryptor = StreamDecryptor::from_metadata(&metadata, "streamtest").unwrap();
        for (index, nonce_hex, _) in STREAM_VECTORS {
            assert_eq!(to_hex(&cipher.derive_nonce(index)), nonce_hex, "encryptor nonce at {index}");
            assert_eq!(to_hex(&decryptor.derive_nonce(index)), nonce_hex, "decryptor nonce at {index}");
        }
        // The first four bytes of the IV are never touched, whatever the index.
        assert_eq!(&cipher.derive_nonce(u64::MAX)[..4], &BASE_IV[..4]);
    }

    #[test]
    fn every_chunk_index_seals_to_the_node_ciphertext_and_to_the_primitive_crates_composition() {
        let key = independent_key(b"streamtest", &SALT_0_15, 250_000);
        assert_eq!(to_hex(&key), KEY_STREAMTEST_HEX);
        // One cipher (one key derivation) for every index: `skip_to` moves its counter.
        let mut cipher = StreamCipher::with_params("streamtest", SALT_0_15, BASE_IV, 32);
        for (index, nonce_hex, ct_hex) in STREAM_VECTORS {
            let composed = independent_seal(&key, &unhex(nonce_hex), STREAM_PT);
            assert_eq!(to_hex(&composed), ct_hex, "the Node vector and the crates agree at {index}");
            if index != u64::MAX {
                cipher.skip_to(index);
                assert_eq!(to_hex(cipher.encrypt_chunk(STREAM_PT).unwrap().as_bytes()), ct_hex, "encrypt at {index}");
                assert_eq!(cipher.chunk_index(), index + 1, "the counter moves one past {index}");
            }
        }
    }

    #[test]
    fn every_chunk_index_opens_under_its_own_nonce_and_only_that_one() {
        let mut decryptor = StreamDecryptor::from_metadata(&stream_metadata(), "streamtest").unwrap();
        for (index, _, ct_hex) in STREAM_VECTORS {
            let ct = unhex(ct_hex);
            if index != u64::MAX {
                assert_eq!(decryptor.decrypt_chunk_at(&ct, index).unwrap(), STREAM_PT, "decrypt at {index}");
                assert_eq!(decryptor.chunk_index(), index + 1);
            }
            // Any other index in the table derives a different nonce: authentication fails.
            for (other, _, _) in STREAM_VECTORS {
                if other != index && other != u64::MAX {
                    assert_eq!(failure(decryptor.decrypt_chunk_at(&ct, other)), "DecryptFailed", "{index} under {other}");
                }
            }
        }
    }

    #[test]
    fn the_stream_nonce_is_unique_across_every_boundary_index() {
        let cipher = StreamCipher::with_params("streamtest", SALT_0_15, BASE_IV, 32);
        let mut nonces: Vec<[u8; 12]> = STREAM_VECTORS.iter().map(|v| cipher.derive_nonce(v.0)).collect();
        nonces.sort();
        nonces.dedup();
        assert_eq!(nonces.len(), STREAM_VECTORS.len(), "no two chunk indexes may share a nonce");
    }

    #[test]
    fn the_sequential_decryptor_advances_one_index_per_chunk_and_the_order_matters() {
        let mut decryptor = StreamDecryptor::from_metadata(&stream_metadata(), "streamtest").unwrap();
        assert_eq!(decryptor.chunk_index(), 0);
        assert_eq!(decryptor.decrypt_chunk(&unhex(STREAM_VECTORS[0].2)).unwrap(), STREAM_PT);
        assert_eq!(decryptor.chunk_index(), 1);
        assert_eq!(decryptor.decrypt_chunk(&unhex(STREAM_VECTORS[1].2)).unwrap(), STREAM_PT);
        assert_eq!(decryptor.chunk_index(), 2);

        // Chunk 1's ciphertext fed first (as chunk 0) does not authenticate, and the
        // failed attempt does not move the counter.
        let mut fresh = StreamDecryptor::from_metadata(&stream_metadata(), "streamtest").unwrap();
        assert_eq!(failure(fresh.decrypt_chunk(&unhex(STREAM_VECTORS[1].2))), "DecryptFailed");
        assert_eq!(fresh.chunk_index(), 0);
        assert_eq!(failure(fresh.decrypt_chunk_at(&unhex(STREAM_VECTORS[1].2), 0)), "DecryptFailed");
        assert_eq!(fresh.chunk_index(), 0, "a failed decrypt_chunk_at leaves the counter alone");
        fresh.skip_to(5);
        assert_eq!(fresh.chunk_index(), 5);
    }

    #[test]
    fn a_tampered_stream_chunk_is_refused_wherever_it_is_altered() {
        let ct = unhex(STREAM_VECTORS[0].2);
        let mut decryptor = StreamDecryptor::from_metadata(&stream_metadata(), "streamtest").unwrap();
        for at in [0, 10, ct.len() - 17, ct.len() - 16, ct.len() - 1] {
            let mut tampered = ct.clone();
            tampered[at] ^= 0x80;
            assert_eq!(failure(decryptor.decrypt_chunk_at(&tampered, 0)), "DecryptFailed", "byte {at}");
        }
        assert_eq!(failure(decryptor.decrypt_chunk_at(&ct[..ct.len() - 1], 0)), "DecryptFailed", "truncated");
        assert_eq!(failure(decryptor.decrypt_chunk_at(&ct[..10], 0)), "DecryptFailed", "shorter than a tag");
        assert_eq!(failure(decryptor.decrypt_chunk_at(&[], 0)), "DecryptFailed", "empty");
        let mut longer = ct.clone();
        longer.push(0);
        assert_eq!(failure(decryptor.decrypt_chunk_at(&longer, 0)), "DecryptFailed", "an extra byte");
        let mut wrong_password = StreamDecryptor::from_metadata(&stream_metadata(), "streamtesT").unwrap();
        assert_eq!(failure(wrong_password.decrypt_chunk_at(&ct, 0)), "DecryptFailed");
    }

    #[test]
    fn the_stream_decryptor_refuses_metadata_whose_salt_or_iv_is_the_wrong_shape() {
        let good = stream_metadata();
        let refusal = |meta: StreamEncryptionMetadata| format!("{:?}", StreamDecryptor::from_metadata(&meta, "streamtest").err().unwrap());
        for salt in [vec![], vec![1u8; 15], vec![1u8; 17], vec![1u8; 32]] {
            let n = salt.len();
            assert_eq!(refusal(StreamEncryptionMetadata { salt: B64.encode(salt), ..good.clone() }), "DecryptFailed", "salt of {n} bytes");
        }
        for iv in [vec![], vec![1u8; 11], vec![1u8; 13], vec![1u8; 16]] {
            let n = iv.len();
            assert_eq!(refusal(StreamEncryptionMetadata { base_iv: B64.encode(iv), ..good.clone() }), "DecryptFailed", "base IV of {n} bytes");
        }
        assert_eq!(refusal(StreamEncryptionMetadata { salt: "not base64!".into(), ..good.clone() }), "DecryptFailed");
        assert_eq!(refusal(StreamEncryptionMetadata { base_iv: "not base64!".into(), ..good.clone() }), "DecryptFailed");
    }

    #[test]
    fn the_stream_decryptor_keeps_the_totals_the_sender_declared() {
        let decryptor = StreamDecryptor::from_metadata(&stream_metadata(), "streamtest").unwrap();
        assert_eq!((decryptor.total_chunks, decryptor.total_plaintext_size), (1, 32));
    }

    #[test]
    fn stream_metadata_travels_under_the_camel_case_wire_names() {
        let json = serde_json::to_string(&stream_metadata()).unwrap();
        assert_eq!(
            json,
            r#"{"algorithm":"AES-GCM","kdf":"PBKDF2","iterations":250000,"salt":"AAECAwQFBgcICQoLDA0ODw==","baseIv":"ChQeKDI8RlBaZG54","chunkSize":16384,"totalChunks":1,"totalPlaintextSize":32}"#
        );
        let back: StreamEncryptionMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!((back.chunk_size, back.total_chunks, back.total_plaintext_size), (16_384, 1, 32));
        assert!(serde_json::from_str::<StreamEncryptionMetadata>(r#"{"algorithm":"AES-GCM"}"#).is_err());
    }

    #[test]
    fn the_chunk_count_rounds_up_at_every_chunk_boundary_for_both_constructors() {
        // Each construction derives a 250,000-round key, so the boundaries are spread over the
        // two constructors instead of run through both: `with_params` takes the edges of the
        // first three chunks, `new` the empty payload and one that spills into a second chunk.
        for (size, chunks) in [(0u64, 0usize), (1, 1), (16_384, 1), (16_385, 2), (32_769, 3)] {
            let with = StreamCipher::with_params("pw", [0u8; 16], [0u8; 12], size).metadata();
            assert_eq!((with.total_chunks, with.total_plaintext_size), (chunks, size), "with_params {size}");
        }
        for (size, chunks) in [(0u64, 0usize), (16_385, 2)] {
            let fresh = StreamCipher::new("pw", size).metadata();
            assert_eq!((fresh.total_chunks, fresh.total_plaintext_size), (chunks, size), "new {size}");
        }
    }

    #[test]
    fn a_new_stream_cipher_draws_a_fresh_salt_and_base_iv_and_derives_its_key_from_them() {
        let a = StreamCipher::new("pw", 10);
        let b = StreamCipher::new("pw", 10);
        let (ma, mb) = (a.metadata(), b.metadata());
        assert_ne!(ma.salt, mb.salt, "the salt must be random");
        assert_ne!(ma.base_iv, mb.base_iv, "the base IV must be random");
        assert_eq!((B64.decode(&ma.salt).unwrap().len(), B64.decode(&ma.base_iv).unwrap().len()), (16, 12));
        // Chunk 0 opens with the key the primitive crates derive from that very salt.
        let mut a = a;
        let ct = a.encrypt_chunk(b"0123456789").unwrap();
        let key = independent_key(b"pw", &B64.decode(&ma.salt).unwrap(), 250_000);
        let nonce = B64.decode(&ma.base_iv).unwrap();
        assert_eq!(ct.as_bytes(), independent_seal(&key, &nonce, b"0123456789").as_slice());
    }

    #[test]
    fn skip_to_moves_the_counter_both_ways_and_the_next_chunk_uses_it() {
        let mut cipher = StreamCipher::with_params("streamtest", SALT_0_15, BASE_IV, 32);
        cipher.skip_to(1);
        assert_eq!(cipher.chunk_index(), 1);
        assert_eq!(to_hex(cipher.encrypt_chunk(STREAM_PT).unwrap().as_bytes()), STREAM_VECTORS[1].2);
        cipher.skip_to(0);
        assert_eq!(cipher.chunk_index(), 0, "a rewind (a resend request) is allowed");
        assert_eq!(to_hex(cipher.encrypt_chunk(STREAM_PT).unwrap().as_bytes()), STREAM_VECTORS[0].2);
        assert_eq!(cipher.chunk_index(), 1);
    }

    // Recorded for the leader: nothing guards the counter at the top of its range. Debug
    // builds panic on `chunk_index += 1`; release builds (overflow checks off) wrap to 0, so
    // the next chunk would be sealed under the nonce chunk 0 used. The engines never ask for
    // an index at or past the chunk count, so no adapter reaches this; `skip_to` is unchecked.
    #[test]
    fn pins_todays_behaviour_the_stream_counter_overflows_after_chunk_u64_max() {
        let mut cipher = StreamCipher::with_params("streamtest", SALT_0_15, BASE_IV, 32);
        cipher.skip_to(u64::MAX);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cipher.encrypt_chunk(STREAM_PT).is_ok()));
        #[cfg(debug_assertions)]
        assert!(outcome.is_err());
        #[cfg(not(debug_assertions))]
        {
            assert!(outcome.unwrap());
            assert_eq!(cipher.chunk_index(), 0, "release: the counter wrapped, so nonce 0 repeats next");
        }
    }

    #[test]
    fn pins_todays_behaviour_the_decryptor_counter_overflows_after_chunk_u64_max() {
        let mut decryptor = StreamDecryptor::from_metadata(&stream_metadata(), "streamtest").unwrap();
        let ct = unhex(STREAM_VECTORS[8].2);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decryptor.decrypt_chunk_at(&ct, u64::MAX).is_ok()));
        #[cfg(debug_assertions)]
        assert!(outcome.is_err());
        #[cfg(not(debug_assertions))]
        {
            assert!(outcome.unwrap(), "the chunk at u64::MAX does open");
            assert_eq!(decryptor.chunk_index(), 0);
        }
    }

    // Task 253 (row 16): the IV comes from the server's metadata; any length but 12 is a clean failure.
    #[test]
    fn an_iv_of_any_length_but_12_is_decrypt_failed_not_a_panic() {
        for len in [0usize, 11, 13, 16] {
            let (payload, mut meta) = cross_compat_envelope();
            meta.iv = B64.encode(vec![2u8; len]);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decrypt_bytes(&payload, &meta, "pw")));
            match outcome {
                Ok(r) => assert!(matches!(r, Err(CryptoError::DecryptFailed)), "len {len}"),
                Err(_) => panic!("an IV of {len} bytes panicked"),
            }
        }
    }

    // ── digests ──────────────────────────────────────────────────────────────

    #[test]
    fn the_digests_match_published_and_node_values_and_pad_every_byte_to_two_digits() {
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        for (text, expected) in [
            ("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            ("password", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"),
            ("h\u{e9}llo \u{2713} \u{65e5}\u{672c}", "ebdf4e8b1a7a835d097aee43016f1e04d10a6261fceb372cab99c720a21bfe18"),
            // A digest whose first byte is 0x00 keeps its leading zeros: 64 characters.
            ("286", "00328ce57bbc14b33bd6695bc8eb32cdf2fb5f3a7d89ec14a42825e15d39df60"),
        ] {
            assert_eq!(sha256_hex(text), expected, "{text:?}");
            assert_eq!(sha256_bytes(text.as_bytes()), expected, "{text:?}");
            assert_eq!(expected.len(), 64);
        }
        assert_eq!(sha256_bytes(&all_bytes), "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880");
    }

    // ── the type guard: Ciphertext and Sealed ────────────────────────────────

    #[test]
    fn a_ciphertext_is_framed_as_the_header_followed_by_exactly_its_bytes() {
        let ct = || Ciphertext::test_only_from_bytes(vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(ct().as_bytes(), &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(ct().into_sealed_frame(&[0x01, 0x02]).as_bytes(), &[0x01, 0x02, 0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(ct().into_sealed_frame(&[]).as_bytes(), &[0xde, 0xad, 0xbe, 0xef], "no header is allowed");
        assert_eq!(ct().into_sealed_frame(&[7u8; MAX_FRAME_HEADER_BYTES]).as_bytes().len(), MAX_FRAME_HEADER_BYTES + 4);
        assert_eq!(ct().into_sealed_frame(&[0x09]).into_bytes(), vec![0x09, 0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    #[should_panic(expected = "a 17-byte frame header is not protocol framing")]
    fn a_header_longer_than_the_framing_cap_cannot_carry_user_data_and_panics() {
        Ciphertext::test_only_from_bytes(vec![1]).into_sealed_frame(&[0u8; MAX_FRAME_HEADER_BYTES + 1]);
    }

    #[test]
    fn the_control_frame_is_a_tag_and_a_big_endian_count_and_nothing_else() {
        assert_eq!(Sealed::protocol_control(0x02, 0).as_bytes(), &[2, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Sealed::protocol_control(0xff, u64::MAX).as_bytes(), &[0xff; 9]);
        assert_eq!(Sealed::protocol_control(0x02, 0x0102030405060708).into_bytes(), vec![2, 1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn debug_output_names_the_size_and_never_the_bytes() {
        let sealed = Sealed::protocol_control(0x02, 0xAABBCCDD);
        assert_eq!(format!("{sealed:?}"), "Sealed(9 bytes)");
        let ct = Ciphertext::test_only_from_bytes(b"secret-looking bytes".to_vec());
        assert_eq!(format!("{ct:?}"), "Ciphertext(20 bytes)");
        assert_eq!(format!("{ct:#?}"), "Ciphertext(20 bytes)");
    }

    #[test]
    fn contains_bytes_finds_a_needle_anywhere_and_never_an_empty_or_oversized_one() {
        let hay = b"abcdef";
        assert!(contains_bytes(hay, b"abc"), "at the start");
        assert!(contains_bytes(hay, b"def"), "at the end");
        assert!(contains_bytes(hay, b"cd"), "in the middle");
        assert!(contains_bytes(hay, b"abcdef"), "the whole haystack");
        assert!(!contains_bytes(hay, b"abd"));
        assert!(!contains_bytes(hay, b""), "an empty needle matches nothing");
        assert!(!contains_bytes(hay, b"abcdefg"), "longer than the haystack");
        assert!(!contains_bytes(b"", b"a"));
    }

    /// `source` with every comment and the inside of every string and char literal blanked
    /// to spaces (newlines kept), so a scan sees code only and braces can be matched.
    fn blank_comments_and_literals(source: &str) -> String {
        let b = source.as_bytes();
        let mut out = b.to_vec();
        let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
            for byte in &mut out[from..to] {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
        };
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    let end = b[i..].iter().position(|&c| c == b'\n').map_or(b.len(), |p| i + p);
                    blank(&mut out, i, end);
                    i = end;
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    let (mut depth, mut j) = (1, i + 2);
                    while j < b.len() && depth > 0 {
                        if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                            depth += 1;
                            j += 2;
                        } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                            depth -= 1;
                            j += 2;
                        } else {
                            j += 1;
                        }
                    }
                    blank(&mut out, i, j);
                    i = j;
                }
                b'r' if matches!(b.get(i + 1), Some(b'"') | Some(b'#'))
                    && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) =>
                {
                    let hashes = b[i + 1..].iter().take_while(|&&c| c == b'#').count();
                    if b.get(i + 1 + hashes) != Some(&b'"') {
                        i += 1;
                        continue;
                    }
                    let mut closing = vec![b'"'];
                    closing.extend(std::iter::repeat(b'#').take(hashes));
                    let body = i + 2 + hashes;
                    let end = b[body..].windows(closing.len()).position(|w| w == closing.as_slice()).map_or(b.len(), |p| body + p + closing.len());
                    blank(&mut out, body, end - closing.len());
                    i = end;
                }
                b'"' => {
                    let mut j = i + 1;
                    while j < b.len() && b[j] != b'"' {
                        j += if b[j] == b'\\' { 2 } else { 1 };
                    }
                    blank(&mut out, i + 1, j.min(b.len()));
                    i = j + 1;
                }
                b'\'' => {
                    // A char literal ('x', '\n', '\u{..}') or a lifetime ('a).
                    let close = if b.get(i + 1) == Some(&b'\\') {
                        b[i + 2..].iter().position(|&c| c == b'\'').map(|p| i + 2 + p)
                    } else if b.get(i + 2) == Some(&b'\'') {
                        Some(i + 2)
                    } else {
                        // a multi-byte char such as '\u{e9}' written literally
                        std::str::from_utf8(&b[i + 1..]).ok().and_then(|s| s.chars().next()).filter(|c| b.get(i + 1 + c.len_utf8()) == Some(&b'\'')).map(|c| i + 1 + c.len_utf8())
                    };
                    match close {
                        Some(end) => {
                            blank(&mut out, i + 1, end);
                            i = end + 1;
                        }
                        None => i += 1,
                    }
                }
                _ => i += 1,
            }
        }
        String::from_utf8(out).unwrap()
    }

    /// The code of this file outside its test module, found by brace matching (so code
    /// placed after the test module counts as production), with comments and literals blanked.
    fn production_code(source: &str) -> String {
        let code = blank_comments_and_literals(source);
        let marker = "#[cfg(test)]\nmod tests {";
        assert_eq!(code.matches(marker).count(), 1, "exactly one test module");
        let start = code.find(marker).unwrap();
        let open = start + marker.len() - 1;
        let mut depth = 0usize;
        let mut end = None;
        for (at, byte) in code.bytes().enumerate().skip(open) {
            match byte {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(at + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        format!("{}{}", &code[..start], &code[end.expect("the test module's braces must balance")..])
    }

    /// Occurrences of `needle` not preceded by an identifier character.
    fn count_constructions(code: &str, needle: &str) -> usize {
        code.match_indices(needle)
            .filter(|(at, _)| *at == 0 || !(code.as_bytes()[at - 1].is_ascii_alphanumeric() || code.as_bytes()[at - 1] == b'_'))
            .count()
    }

    /// Whether `code` has an impl header that starts with `tr` and names `for {ty}` before its `{`.
    fn has_conversion_impl(code: &str, tr: &str, ty: &str) -> bool {
        code.match_indices(tr).any(|(at, _)| {
            let header_end = code[at..].find('{').map_or(code.len(), |p| at + p);
            code[at..header_end].contains(&format!("for {ty}"))
        })
    }

    #[test]
    fn the_scan_helpers_see_a_conversion_impl_and_blank_every_kind_of_comment_and_literal() {
        let code = "impl From<Vec<u8>> for Sealed { }";
        assert!(has_conversion_impl(code, "From<", "Sealed"));
        assert!(!has_conversion_impl(code, "From<", "Ciphertext"));
        assert!(!has_conversion_impl(code, "TryFrom<", "Sealed"));
        assert!(has_conversion_impl("impl From<u8> for Sealed", "From<", "Sealed"), "a header with no brace ends at the end of the code");

        // Each construct once: a line comment at the end of the text, a nested multi-line block
        // comment (unterminated at the end too), plain, escaped and raw strings, an identifier
        // that merely contains an r, a raw identifier, a lifetime, and the three char literal shapes.
        let source = "x // tail\n/* a /* b\n */ c */ y\n\"s\\\"}\" r#\"}\"# ab\"c\" r#type 'a '\\n' 'x' 'é' 'unterminated\nz // last";
        let blanked = blank_comments_and_literals(source);
        assert_eq!(blanked.len(), source.len(), "blanking keeps every byte position");
        assert_eq!(blanked.matches('\n').count(), source.matches('\n').count(), "and every newline");
        assert!(!blanked.contains("tail") && !blanked.contains("last") && !blanked.contains('}') && !blanked.contains("b\n"));
        assert!(blanked.contains('x') && blanked.contains('y') && blanked.contains("r#type") && blanked.contains("ab") && blanked.contains("'a "));
        let unterminated_block = blank_comments_and_literals("a /* never closed");
        assert_eq!(unterminated_block, "a                ");
        let unterminated_raw = blank_comments_and_literals("a r#\"never closed");
        assert!(unterminated_raw.starts_with("a r#\"") && !unterminated_raw.contains("never"), "{unterminated_raw:?}");
    }

    #[test]
    fn the_guard_scan_cuts_the_test_module_by_braces_and_ignores_comments_and_literals() {
        let source = "// Sealed(x)\nfn a() -> &'static str { \"Sealed(} {\" }\n#[cfg(test)]\nmod tests {\n    fn t() { let c = '}'; let s = r#\"}\"#; Sealed(1); }\n}\nimpl X { fn after() { Sealed(2) } }\n";
        let production = production_code(source);
        assert_eq!(count_constructions(&production, "Sealed("), 1, "only the construction after the module");
        assert!(production.contains("fn a()") && production.contains("fn after()") && !production.contains("fn t()"));
        assert_eq!(count_constructions("xSealed( Sealed(", "Sealed("), 1, "a longer name is not a construction");
    }

    /// The type guard is enforced by privacy, which a test cannot try to break (it would
    /// not compile), so this reads this file and fails if anyone adds a way in: a public
    /// constructor, a `From` or `Clone`, a public field, a second route to a `Sealed`, in
    /// the production half wherever it sits (the test module is cut out by brace matching,
    /// so code placed after it is still scanned), and any use of the unchecked bit-reinterpreting cast anywhere under `src/`
    /// (its name is assembled in that test, so no file here contains it).
    #[test]
    fn ciphertext_and_sealed_keep_private_fields_and_no_public_way_in() {
        let production = production_code(include_str!("crypto.rs"));

        assert_eq!(production.matches("pub struct Ciphertext(Vec<u8>);").count(), 1, "the field must stay private");
        assert_eq!(production.matches("pub struct Sealed(Vec<u8>);").count(), 1, "the field must stay private");
        for forbidden in [
            "pub fn from_bytes",
            "fn from_bytes",
            "pub fn from_vec",
            "pub fn new(bytes",
            "pub struct Ciphertext(pub",
            "pub struct Sealed(pub",
            "From<Vec<u8>> for",
            "From<&[u8]> for",
            "impl Deref",
            "impl AsRef",
            "impl Clone for Sealed",
            "impl Clone for Ciphertext",
            "impl Default for Sealed",
            "impl Default for Ciphertext",
        ] {
            assert_eq!(production.matches(forbidden).count(), 0, "`{forbidden}` would open a hole in the encryption invariant");
        }
        // No `From`, `TryFrom`, `FromStr` or `FromIterator` for either type, whatever the argument.
        for ty in ["Sealed", "Ciphertext"] {
            for tr in ["From<", "TryFrom<", "FromStr", "FromIterator<"] {
                assert!(!has_conversion_impl(&production, tr, ty), "`impl {tr}… for {ty}` is a way in");
            }
        }
        // Neither type has any attribute: the text before each struct (comments blanked, so a
        // blank line or a doc comment in between does not hide it) ends the previous item.
        for ty in ["pub struct Ciphertext(Vec<u8>);", "pub struct Sealed(Vec<u8>);"] {
            let before = production[..production.find(ty).unwrap()].trim_end();
            let tail = &before[before.len().saturating_sub(40)..];
            assert!(!before.ends_with(']'), "{ty} must not carry an attribute (a derive would widen it): …{tail}");
        }
        // Every construction of either type in the production half, against an exact allow-list.
        assert_eq!(count_constructions(&production, "Self("), 0, "no tuple-struct `Self(…)` construction in this file");
        assert_eq!(
            count_constructions(&production, "Sealed("),
            3,
            "the struct declaration, into_sealed_frame and protocol_control only"
        );
        assert_eq!(
            count_constructions(&production, "Ciphertext("),
            3,
            "the struct declaration, encrypt_chunk and the #[cfg(test)] identity constructor only"
        );
        // The only ways to make a Sealed, and the only way to make a Ciphertext outside tests.
        assert_eq!(production.matches("-> Sealed {").count(), 2, "into_sealed_frame and protocol_control only");
        assert_eq!(production.matches("Ok(Ciphertext(ciphertext))").count(), 1, "encrypt_chunk is the only producer");
        let test_only = production.find("pub fn test_only_from_bytes").unwrap();
        assert!(production[..test_only].trim_end().ends_with("#[cfg(test)]"), "the identity constructor must stay test-only");
    }

    #[test]
    fn nothing_under_src_reinterprets_a_value_as_another_type_unchecked() {
        // The needle is assembled so that this file does not contain it.
        let needle = format!("{}{}", "trans", "mute");
        let mut pending = vec![std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut files = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        let mut scanned = 0;
        for path in files.iter().filter(|p| p.extension().is_some_and(|e| e == "rs")) {
            scanned += 1;
            let text = std::fs::read_to_string(path).unwrap();
            let shown = path.display().to_string();
            assert!(!text.contains(&needle), "{shown} uses {needle}, which could turn plaintext into a Sealed");
        }
        assert!(scanned > 20, "the scan must actually walk src/ ({scanned} files)");
    }

    // ── the recipient's replies under the sender's key (task 160) ──

    fn announced(password: &str) -> StreamEncryptionMetadata {
        StreamCipher::new(password, 100).metadata()
    }

    #[test]
    fn a_reply_sealed_under_the_senders_key_opens_under_it_only() {
        let meta = announced("reply-pass");
        let mut reply = StreamDecryptor::from_metadata(&meta, "reply-pass").unwrap().reply_cipher();
        assert_eq!(reply.iterations(), ITERATIONS, "the reply key is the sender's, with its count");
        let (index, sealed) = reply.seal_reply(b"the reason").unwrap();
        let mut right = StreamDecryptor::from_metadata(&meta, "reply-pass").unwrap();
        assert_eq!(right.open_reply(index, sealed.as_bytes()).unwrap(), b"the reason");
        let mut wrong = StreamDecryptor::from_metadata(&meta, "other-pass").unwrap();
        assert!(wrong.open_reply(index, sealed.as_bytes()).is_err());
        // It is not a chunk: refused at a chunk's index (no top bit), and at chunk 0's nonce it fails.
        let mut as_chunk = StreamDecryptor::from_metadata(&meta, "reply-pass").unwrap();
        assert!(as_chunk.open_reply(index & !REPLY_FLAG, sealed.as_bytes()).is_err());
        assert!(as_chunk.decrypt_chunk_at(sealed.as_bytes(), 0).is_err());
        // At another reply index it does not open either: the index is the nonce.
        assert!(right.open_reply(index ^ 1, sealed.as_bytes()).is_err());
    }

    /// A real chunk of the sender's, replayed as a reply, must not open as one: the index check is
    /// what stops a chunk's ciphertext (at the chunk's own nonce) passing for a refusal.
    #[test]
    fn a_chunk_of_the_senders_is_not_a_reply() {
        let mut sender = StreamCipher::new("reply-pass", 256);
        let meta = sender.metadata();
        let chunk = sender.encrypt_chunk(&[b'x'; 256]).unwrap();
        let mut receiver = StreamDecryptor::from_metadata(&meta, "reply-pass").unwrap();
        assert!(receiver.decrypt_chunk_at(chunk.as_bytes(), 0).is_ok(), "it is a real chunk");
        assert!(receiver.open_reply(0, chunk.as_bytes()).is_err(), "but not a reply, at its own index");
    }

    /// Fix pass 2: the index is never all ones, whatever is drawn.
    #[test]
    fn the_reply_index_is_never_all_ones() {
        let mut draws = vec![u64::MAX, u64::MAX >> 1, 5].into_iter();
        assert_eq!(reply_index(|| draws.next().unwrap()), REPLY_FLAG | 5, "all-ones draws are redrawn");
        assert_eq!(reply_index(|| 0), REPLY_FLAG);
        assert_eq!(reply_index(|| u64::MAX - 1), u64::MAX - 1);
    }

    /// Review MAJOR-1: every reply has its own nonce, always above any chunk's.
    #[test]
    fn every_reply_has_its_own_index_with_the_top_bit_set() {
        let mut reply = StreamDecryptor::from_metadata(&announced("reply-pass"), "reply-pass").unwrap().reply_cipher();
        let indexes: std::collections::BTreeSet<u64> = (0..64).map(|_| reply.seal_reply(b"same reason").unwrap().0).collect();
        assert_eq!(indexes.len(), 64, "no index repeated");
        assert!(indexes.iter().all(|i| i & REPLY_FLAG != 0), "all replies sit above every chunk index");
    }

    /// Review MAJOR-2: the reply key is derived with the announced count.
    #[test]
    fn the_reply_key_uses_the_iteration_count_the_sender_announced() {
        let mut sender = StreamCipher::with_iterations_for_test("reply-pass", 300_000);
        let meta = sender.metadata();
        assert_eq!(meta.iterations, 300_000);
        // The recipient's key is the sender's own: a chunk the sender sealed opens at the recipient.
        let chunk = sender.encrypt_chunk(b"data").unwrap();
        assert_eq!(StreamDecryptor::from_metadata(&meta, "reply-pass").unwrap().decrypt_chunk_at(chunk.as_bytes(), 0).unwrap(), b"data");
        let mut reply = StreamDecryptor::from_metadata(&meta, "reply-pass").unwrap().reply_cipher();
        assert_eq!(reply.iterations(), 300_000);
        let (index, sealed) = reply.seal_reply(b"x").unwrap();
        assert_eq!(StreamDecryptor::from_metadata(&meta, "reply-pass").unwrap().open_reply(index, sealed.as_bytes()).unwrap(), b"x");
        // A key derived with the compile-time count does not open it.
        let mut at_250k = meta.clone();
        at_250k.iterations = ITERATIONS;
        assert!(StreamDecryptor::from_metadata(&at_250k, "reply-pass").unwrap().open_reply(index, sealed.as_bytes()).is_err());
        // And a count below the floor is refused before any key is made.
        let mut weak = meta;
        weak.iterations = MIN_KDF_ITERATIONS - 1;
        assert!(StreamDecryptor::from_metadata(&weak, "reply-pass").is_err());
    }
}

/// Task 241: bytes produced by the RustCrypto generation before the upgrade (aes-gcm 0.10, pbkdf2 0.12,
/// sha2 0.10, captured at base commit 4b6b673) are reproduced byte for byte by the generation in this
/// build, and decrypt under it. AES-GCM is deterministic for a fixed key and nonce, so reproducing the
/// old ciphertext is the same claim as "old decrypts new" and "new decrypts old".
#[cfg(test)]
mod generation_crosscheck {
    use super::*;

    const VECTORS: &str = include_str!("../tests/fixtures/crypto-crosscheck-vectors.json");

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    fn plaintext(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 31 + 7) % 256) as u8).collect()
    }

    #[test]
    fn the_stream_and_one_shot_ciphers_match_the_vectors_captured_before_the_upgrade() {
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let password = v["password"].as_str().unwrap();
        let salt: [u8; SALT_LEN] = unhex(v["salt_hex"].as_str().unwrap()).try_into().unwrap();
        let iv: [u8; IV_LEN] = unhex(v["iv_hex"].as_str().unwrap()).try_into().unwrap();
        assert_eq!(v["iterations"].as_u64().unwrap(), ITERATIONS as u64);
        let cases = v["cases"].as_array().unwrap();
        let names: Vec<&str> = cases.iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["empty", "small", "multi_chunk"]);

        for case in cases {
            let n = case["length"].as_u64().unwrap() as usize;
            let name = case["name"].as_str().unwrap();
            let plain = plaintext(n);

            // One-shot: new encrypts == old ciphertext; new decrypts old.
            let sealed = encrypt_bytes_with(&salt, &iv, &plain, password);
            assert_eq!(sealed.encrypted_payload, case["single_shot_b64"].as_str().unwrap(), "{name}: one-shot bytes");
            assert_eq!(decrypt_bytes(case["single_shot_b64"].as_str().unwrap(), &sealed.encryption_metadata, password).unwrap(), plain, "{name}: one-shot decrypt");

            // Stream: new encrypts chunk by chunk == old; new decrypts old chunk by chunk.
            let expected: Vec<Vec<u8>> = case["stream_chunks_hex"].as_array().unwrap().iter().map(|c| unhex(c.as_str().unwrap())).collect();
            assert_eq!(expected.len(), n.div_ceil(STREAM_CHUNK_SIZE), "{name}: chunk count");
            let mut encryptor = StreamCipher::with_params(password, salt, iv, n as u64);
            let mut decryptor = StreamDecryptor::from_metadata(&encryptor.metadata(), password).unwrap();
            let mut joined = Vec::new();
            for (index, (chunk, old)) in plain.chunks(STREAM_CHUNK_SIZE).zip(&expected).enumerate() {
                assert_eq!(encryptor.encrypt_chunk(chunk).unwrap().as_bytes(), old.as_slice(), "{name}: chunk {index} bytes");
                joined.extend(decryptor.decrypt_chunk_at(old, index as u64).unwrap());
            }
            assert_eq!(joined, plain, "{name}: stream decrypt");

            // A reply sealed at a fixed nonce index.
            let mut replier = StreamCipher::with_params(password, salt, iv, n as u64);
            let index = case["reply_index"].as_u64().unwrap();
            let reply = unhex(case["reply_hex"].as_str().unwrap());
            assert_eq!(replier.seal_reply_at(index, b"reply").unwrap().as_bytes(), reply.as_slice(), "{name}: reply bytes");
            assert_eq!(decryptor.open_reply(index, &reply).unwrap(), b"reply", "{name}: reply opens");
        }
    }
}
