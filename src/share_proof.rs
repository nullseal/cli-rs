//! The password proof of an upload share (task 119; design §4).
//!
//! ```text
//! derived = PBKDF2-HMAC-SHA256(password, salt, iterations, 32 bytes)
//! proof   = lower-case hex of SHA-256("nullseal-share-proof-v1" ‖ derived)
//! ```
//!
//! `derived` alone is the content key's own formula ([`crypto::derive_key`]); at
//! open the salt and the iteration count come from the server, so a dishonest
//! server could hand out the content's salt and be sent the AES key. The
//! labelled hash makes what leaves the process one-way. `derived` never leaves
//! [`proof_from`]: it is not returned, logged or put in an error.
//!
//! The password is used exactly as the content encryption uses it: its UTF-8
//! bytes, no trimming, no case change, no hashing first.
//!
//! The commands (`share`, `get`, `manage`, task 120) call it.
//! The proof is a secret like the password: [`ShareProof`] hides it from `Debug`
//! and no error here carries it.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::crypto::{self, CryptoError};

/// The 23 ASCII bytes hashed in front of the derived value.
const PROOF_LABEL: &[u8] = b"nullseal-share-proof-v1";
/// The proof salt is exactly this many bytes, like the content salt.
const SALT_LEN: usize = 16;

/// The parameters a proof is derived with, as core stores and serves them.
///
/// `iterations` is a JSON number, not a `u32`: core sets no ceiling and serves
/// whatever a sender stored, so a value no `u32` can hold must reach
/// [`derive_share_proof`] and be refused there, not fail inside the decoder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofMetadata {
    /// Standard base64 with padding; 16 bytes.
    pub salt: String,
    pub iterations: serde_json::Number,
    pub kdf: String,
}

/// A fresh proof and the parameters it was made with (the create and replace
/// bodies carry both). `Debug` hides the proof.
pub struct ShareProof {
    pub password_proof: String,
    pub proof_metadata: ProofMetadata,
}

impl std::fmt::Debug for ShareProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareProof")
            .field("password_proof", &"<hidden>")
            .field("proof_metadata", &self.proof_metadata)
            .finish()
    }
}

/// Why parameters from core were refused. Every variant is a refusal made
/// before any key derivation, and none is a wrong password.
#[derive(Debug, Error)]
pub enum ProofError {
    /// The count is below the floor (the existing fence); the message carries
    /// only numbers.
    #[error(transparent)]
    Kdf(CryptoError),
    /// `kdf` is not PBKDF2. Fixed words: the name the server sent is never echoed
    /// (it is text from a server and could carry terminal escape sequences).
    #[error("Refusing to open: the share's proof parameters name a key derivation function this build does not support (it only supports \"PBKDF2\"). The metadata may have been tampered with.")]
    UnsupportedKdf,
    /// The iteration count is not a whole number this build can run.
    #[error("Refusing to open: the share's proof parameters declare an iteration count this build cannot use. The metadata may have been tampered with.")]
    Iterations,
    /// The proof salt is not 16 bytes of base64.
    #[error("Refusing to open: the share's proof salt is not 16 bytes of base64. The metadata may have been tampered with.")]
    Salt,
}

/// Make the proof for a new or replaced share: a fresh random salt, this
/// build's iteration count, `kdf = "PBKDF2"`.
pub fn create_share_proof(password: &str) -> ShareProof {
    let mut salt = [0u8; SALT_LEN];
    crate::crypto::os_fill(&mut salt);
    let iterations = crypto::ITERATIONS;
    ShareProof {
        password_proof: proof_from(password, &salt, iterations),
        proof_metadata: ProofMetadata {
            salt: B64.encode(salt),
            iterations: iterations.into(),
            kdf: crypto::KDF_PBKDF2.to_owned(),
        },
    }
}

/// The proof for parameters that arrived from core. The parameters pass the
/// fence first; a refusal derives nothing.
pub fn derive_share_proof(password: &str, metadata: &ProofMetadata) -> Result<String, ProofError> {
    let (salt, iterations) = checked(metadata)?;
    Ok(proof_from(password, &salt, iterations))
}

/// The refusal step. Owns no key material: it only reads the parameters, so a
/// refusal returned from here has by construction derived nothing.
fn checked(metadata: &ProofMetadata) -> Result<([u8; SALT_LEN], u32), ProofError> {
    let iterations = metadata
        .iterations
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(ProofError::Iterations)?;
    crypto::validate_kdf_params(&metadata.kdf, iterations).map_err(|refusal| match refusal {
        CryptoError::UnsupportedKdf { .. } => ProofError::UnsupportedKdf,
        other => ProofError::Kdf(other),
    })?;
    let salt: [u8; SALT_LEN] = B64
        .decode(&metadata.salt)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ProofError::Salt)?;
    Ok((salt, iterations))
}

/// The one place `derived` exists.
fn proof_from(password: &str, salt: &[u8], iterations: u32) -> String {
    let derived = crypto::derive_key(password, salt, iterations);
    let mut hash = Sha256::new();
    hash.update(PROOF_LABEL);
    hash.update(derived);
    hex(&hash.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// PBKDF2 and SHA-256 straight from the crates, not through the code under
/// test: what the command tests compare a proof on the wire with.
#[cfg(test)]
pub(crate) mod independent {
    use super::*;
    use pbkdf2::pbkdf2_hmac;

    /// The proof of `password` for a salt (base64) and an iteration count, as
    /// the design's section 4 spells it.
    pub fn proof(password: &str, salt_b64: &str, iterations: u32) -> String {
        let salt = B64.decode(salt_b64).unwrap();
        let mut derived = [0u8; 32];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iterations, &mut derived);
        let mut hash = Sha256::new();
        hash.update(b"nullseal-share-proof-v1");
        hash.update(derived);
        hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The proof a create body carries and the metadata it states, recomputed.
    pub fn proof_of_body(password: &str, body: &serde_json::Value) -> String {
        let meta = &body["proofMetadata"];
        proof(password, meta["salt"].as_str().unwrap(), meta["iterations"].as_u64().unwrap() as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pbkdf2::pbkdf2_hmac;
    use std::time::{Duration, Instant};

    // The design's §4 vector, computed by the leader with Node and Python.
    const PASSWORD: &str = "  Pässw0rd Ünïcode  ";
    const SALT_B64: &str = "AAECAwQFBgcICQoLDA0ODw==";
    const DERIVED_HEX: &str = "14fb3c3f613c0a1c9685ac8f6561f4f92b1c88120ddc6b0c58a9f272d7cd557e";
    const PROOF_HEX: &str = "d27f76f3610217cb33f2ecbf19f3ec6ed345a3ccfbbd5cb23a1e5c9a5be9f8a2";
    // The same password and salt at 300,000 iterations (H2), computed by the leader.
    const DERIVED_300K_HEX: &str = "c46fc0c35a1a11c5940b03d6089967cfe301548665d7f77c049aee8980a440e5";
    const PROOF_300K_HEX: &str = "7d86124f040030a0281025a4e7946328652ad24b9c1a8c4d5c1fb13882264342";

    fn meta(salt: &str, iterations: u64, kdf: &str) -> ProofMetadata {
        ProofMetadata { salt: salt.into(), iterations: iterations.into(), kdf: kdf.into() }
    }

    fn vector_meta() -> ProofMetadata {
        meta(SALT_B64, 250_000, "PBKDF2")
    }

    /// PBKDF2 straight from the crates, not through the code under test.
    fn pbkdf2_bytes(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
        let mut out = [0u8; 32];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut out);
        out
    }

    fn sha_hex(parts: &[&[u8]]) -> String {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        hex(&h.finalize())
    }

    fn salt_0_to_15() -> Vec<u8> {
        (0u8..16).collect()
    }

    // ── the vector ───────────────────────────────────────────────────────

    #[test]
    fn the_design_vector_comes_out_of_derive_share_proof() {
        assert_eq!(derive_share_proof(PASSWORD, &vector_meta()).unwrap(), PROOF_HEX);
    }

    #[test]
    fn the_design_vector_comes_out_of_an_independent_computation() {
        assert_eq!(PASSWORD.len(), 23, "23 UTF-8 bytes, used exactly as typed");
        let derived = pbkdf2_bytes(PASSWORD, &salt_0_to_15(), 250_000);
        assert_eq!(hex(&derived), DERIVED_HEX);
        assert_eq!(sha_hex(&[b"nullseal-share-proof-v1", &derived]), PROOF_HEX);
        assert_eq!(PROOF_LABEL.len(), 23);
    }

    #[test]
    fn the_proof_uses_the_iteration_count_core_declared_not_this_builds() {
        // A share made by a client with a higher count: the right password must
        // give that share's proof, not the build's own 250,000-iteration one.
        let at_300k = meta(SALT_B64, 300_000, "PBKDF2");
        let got = derive_share_proof(PASSWORD, &at_300k).unwrap();
        assert_eq!(got, PROOF_300K_HEX);
        assert_ne!(got, PROOF_HEX);
    }

    #[test]
    fn the_second_vector_comes_out_of_an_independent_computation() {
        let derived = pbkdf2_bytes(PASSWORD, &salt_0_to_15(), 300_000);
        assert_eq!(hex(&derived), DERIVED_300K_HEX);
        assert_eq!(sha_hex(&[b"nullseal-share-proof-v1", &derived]), PROOF_300K_HEX);
    }

    // ── the proof is not the content key, even when the server lies ──────

    #[test]
    fn the_proof_is_not_the_content_key_even_for_the_contents_own_salt() {
        let sealed = crypto::encrypt_bytes(b"secret", PASSWORD);
        let m = &sealed.encryption_metadata;
        // The server answers `access` with the content's own salt and count.
        let lying = ProofMetadata {
            salt: m.salt.clone(),
            iterations: m.iterations.into(),
            kdf: m.kdf.clone(),
        };
        let proof = derive_share_proof(PASSWORD, &lying).unwrap();

        let content_key = pbkdf2_bytes(PASSWORD, &B64.decode(&m.salt).unwrap(), m.iterations);
        let key_hex = hex(&content_key);
        assert_eq!(proof.len(), 64);
        assert_ne!(proof, key_hex);
        assert!(!proof.contains(&key_hex));
        // What leaves is the labelled hash of that key, nothing more readable.
        assert_eq!(proof, sha_hex(&[b"nullseal-share-proof-v1", &content_key]));
    }

    #[test]
    fn another_label_no_label_or_the_label_after_the_bytes_gives_another_proof() {
        let own = derive_share_proof(PASSWORD, &vector_meta()).unwrap();
        let derived = pbkdf2_bytes(PASSWORD, &salt_0_to_15(), 250_000);
        let others = [
            sha_hex(&[b"nullseal-share-proof-v2", &derived]),
            sha_hex(&[b"nullseal-share-proof-v", &derived]),
            sha_hex(&[&derived]),
            sha_hex(&[&derived, b"nullseal-share-proof-v1"]),
            sha_hex(&[b"nullseal-share-proof-v1:", &derived]),
        ];
        for other in others {
            assert_ne!(other, own);
        }
        assert_ne!(own, DERIVED_HEX);
    }

    // ── making a proof ───────────────────────────────────────────────────

    #[test]
    fn a_made_proof_derives_again_from_its_own_metadata() {
        let made = create_share_proof(PASSWORD);
        assert_eq!(derive_share_proof(PASSWORD, &made.proof_metadata).unwrap(), made.password_proof);
        assert_eq!(made.proof_metadata.kdf, "PBKDF2");
        assert_eq!(made.proof_metadata.iterations.as_u64(), Some(u64::from(crypto::ITERATIONS)));
        assert_eq!(made.password_proof.len(), 64);
        assert!(made.password_proof.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    }

    #[test]
    fn two_made_proofs_have_different_salts_and_proofs() {
        let a = create_share_proof(PASSWORD);
        let b = create_share_proof(PASSWORD);
        assert_ne!(a.proof_metadata.salt, b.proof_metadata.salt);
        assert_ne!(a.password_proof, b.password_proof);
    }

    #[test]
    fn the_made_salt_is_sixteen_bytes_of_canonical_base64() {
        let salt = create_share_proof("pw").proof_metadata.salt;
        let bytes = B64.decode(&salt).unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(B64.encode(&bytes), salt);
    }

    #[test]
    fn the_metadata_goes_on_the_wire_with_an_integer_count() {
        let json = serde_json::to_value(vector_meta()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"salt": SALT_B64, "iterations": 250000, "kdf": "PBKDF2"})
        );
        assert_eq!(serde_json::to_string(&vector_meta()).unwrap().matches("250000").count(), 1);
        let back: ProofMetadata = serde_json::from_value(json).unwrap();
        assert_eq!(back, vector_meta());
    }

    // ── the password is used exactly as typed ────────────────────────────

    #[test]
    fn passwords_that_differ_by_a_space_by_case_or_by_normalisation_differ() {
        let m = vector_meta();
        let base = derive_share_proof("Caf\u{e9}", &m).unwrap();
        for other in ["Caf\u{e9} ", "caf\u{e9}", "Cafe\u{301}", " Caf\u{e9}"] {
            assert_ne!(derive_share_proof(other, &m).unwrap(), base, "{other:?}");
        }
    }

    // ── refusals: before any derivation ──────────────────────────────────

    #[test]
    fn parameters_below_the_floor_are_refused() {
        let err = derive_share_proof(PASSWORD, &meta(SALT_B64, 249_999, "PBKDF2")).unwrap_err();
        assert_eq!(
            format!("{err:?}"),
            "Kdf(WeakKdfParameters { declared: 249999, minimum: 250000 })"
        );
        // The floor itself is accepted (the vector).
        assert!(checked(&vector_meta()).is_ok());
    }

    #[test]
    fn an_iteration_count_the_platform_cannot_hold_is_refused_not_a_crash() {
        for raw in ["4294967296", "1e300", "250000.5", "-1", "250000.0", "18446744073709551616"] {
            let json = format!(r#"{{"salt":"{SALT_B64}","iterations":{raw},"kdf":"PBKDF2"}}"#);
            let m: ProofMetadata = serde_json::from_str(&json).expect(raw);
            let started = Instant::now();
            let err = derive_share_proof(PASSWORD, &m).unwrap_err();
            assert_eq!((raw, format!("{err:?}")), (raw, "Iterations".to_owned()));
            assert!(started.elapsed() < Duration::from_secs(3), "{raw} must not derive");
        }
    }

    #[test]
    fn a_proof_metadata_without_a_kdf_or_with_a_null_one_does_not_even_decode() {
        // C3: `kdf` is a required `String`, so serde refuses it before any
        // derivation; there is no "absent means this shape has no kdf".
        for json in [
            format!(r#"{{"salt":"{SALT_B64}","iterations":250000}}"#),
            format!(r#"{{"salt":"{SALT_B64}","iterations":250000,"kdf":null}}"#),
            format!(r#"{{"salt":"{SALT_B64}","iterations":250000,"kdf":5}}"#),
        ] {
            let err = serde_json::from_str::<ProofMetadata>(&json).unwrap_err();
            assert_eq!(err.is_data(), true, "{json}");
        }
    }

    #[test]
    fn another_kdf_is_refused() {
        for kdf in ["scrypt", "pbkdf2", ""] {
            let err = derive_share_proof(PASSWORD, &meta(SALT_B64, 250_000, kdf)).unwrap_err();
            assert_eq!(format!("{err:?}"), "UnsupportedKdf");
        }
    }

    #[test]
    fn a_refused_kdf_is_never_echoed_in_display_or_debug() {
        // H4: the `kdf` string is server text; an escape sequence must not reach
        // a terminal through an error.
        let hostile = "\u{1b}[2J\nPassword accepted";
        let err = derive_share_proof(PASSWORD, &meta(SALT_B64, 250_000, hostile)).unwrap_err();
        let shown = format!("{err} {err:?} {err:#?}");
        assert!(!shown.contains('\u{1b}') && !shown.contains("Password accepted"), "{shown:?}");
        assert!(err.to_string().contains("Refusing to open"), "{err}");
        assert!(err.to_string().contains("PBKDF2"), "{err}");
    }

    #[test]
    fn a_salt_that_is_not_sixteen_bytes_of_base64_is_refused() {
        for salt in [B64.encode([7u8; 15]), B64.encode([7u8; 17]), B64.encode([0u8; 0]), "not base64 !!".to_owned(), "AAECAwQFBgcICQoLDA0ODx==".to_owned()] {
            let err = derive_share_proof(PASSWORD, &meta(&salt, 250_000, "PBKDF2")).unwrap_err();
            assert_eq!((salt.as_str(), format!("{err:?}")), (salt.as_str(), "Salt".to_owned()));
        }
    }

    #[test]
    fn a_refusal_derives_nothing_it_returns_at_once() {
        // A count this large would run for minutes if the key were derived
        // first, so a quick refusal shows the fence runs before the derivation.
        // (It cannot show it for a count below the floor, which costs about as
        // much as the floor: `checked` is the structural proof there, since it
        // takes no password and holds no key material.)
        let huge = 5_000_000;
        let started = Instant::now();
        let bad_kdf = derive_share_proof(PASSWORD, &meta(SALT_B64, huge, "scrypt"));
        let short_salt = derive_share_proof(PASSWORD, &meta(&B64.encode([1u8; 15]), huge, "PBKDF2"));
        assert!(bad_kdf.is_err() && short_salt.is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn a_refusal_is_not_a_wrong_password_and_says_what_was_refused() {
        let err = derive_share_proof(PASSWORD, &meta("x", 250_000, "PBKDF2")).unwrap_err();
        assert!(err.to_string().contains("Refusing"), "{err}");
        let err = derive_share_proof(PASSWORD, &meta(SALT_B64, 4_294_967_296, "PBKDF2")).unwrap_err();
        assert!(err.to_string().contains("iteration count"), "{err}");
        let err = derive_share_proof(PASSWORD, &meta(SALT_B64, 1, "PBKDF2")).unwrap_err();
        assert!(err.to_string().contains("below the minimum"), "{err}");
    }

    // ── Debug hides the secret ───────────────────────────────────────────

    #[test]
    fn debug_of_a_made_proof_shows_neither_the_proof_nor_the_password() {
        let made = create_share_proof("hunter2-canary");
        let shown = format!("{made:?} {made:#?}");
        assert!(!shown.contains(&made.password_proof), "{shown}");
        assert!(!shown.contains("hunter2-canary"), "{shown}");
        assert!(shown.contains("<hidden>"));
        assert!(shown.contains(&made.proof_metadata.salt), "the salt is not secret");
    }
}
