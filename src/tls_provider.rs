//! The TLS crypto provider for every reqwest client (task 242).
//!
//! reqwest 0.13 built with `rustls-no-provider` refuses to build a client until a process default
//! provider is installed. The CLI has always used `ring` (never aws-lc, which would add a C
//! toolchain and a second crypto library to the three release targets), so it installs `ring`
//! here, once. The OS trust store is still the only root of trust; nothing is bundled or added.

use std::sync::Once;

static INSTALL: Once = Once::new();

/// Install `ring` as the process default provider. Safe to call from every place that builds a
/// client; a provider installed first by anything else is left alone.
pub fn install() {
    INSTALL.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Build the one kind of client the CLI uses. reqwest 0.13 panics in `Client::new()` when the
/// operating system yields no trusted roots at all (a bad `SSL_CERT_FILE`, a bare container); 0.12
/// built the client and failed only when a TLS handshake was tried, so plain-HTTP calls (a local
/// core) kept working. This restores that: on a build error, retry with an empty root set, which
/// trusts nothing and so cannot weaken TLS (task 242).
pub fn new_client() -> reqwest::Client {
    client_with(|b| b)
}

/// [`new_client`] with extra settings (timeouts) applied to the builder, the no-roots fallback included.
pub fn client_with(configure: impl Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder) -> reqwest::Client {
    install();
    configure(reqwest::Client::builder()).build().unwrap_or_else(|_| no_roots_with(&configure))
}

/// The fallback of [`client_with`]: the same settings on an empty root set, which trusts nothing.
fn no_roots_with(configure: &impl Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder) -> reqwest::Client {
    configure(reqwest::Client::builder().tls_certs_only(Vec::<reqwest::Certificate>::new()))
        .build()
        .expect("a client with no TLS roots always builds")
}

#[cfg(test)]
fn empty_roots_client() -> reqwest::Client {
    no_roots_with(&|b| b)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_no_roots_fallback_builds_and_trusts_nothing() {
        super::install();
        let client = super::empty_roots_client();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(client.get("https://localhost:9/").send())
            .unwrap_err();
        assert!(err.is_connect() || err.is_request(), "{err:?}");
    }

    #[test]
    fn install_is_idempotent_and_leaves_ring_as_the_default() {
        super::install();
        super::install();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }

    /// Guard for the only new trust code (task 242 review, finding 2): a certificate no root
    /// vouches for must be refused by the real client and by the empty-roots fallback. The
    /// certificate is a throwaway self-signed *leaf* for `localhost` with a unique subject (a CA
    /// certificate is refused as `CaUsedAsEndEntity`, which would be a false green).
    #[test]
    fn every_client_refuses_a_certificate_no_root_vouches_for() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use std::sync::Arc;
        const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIB0TCCAXegAwIBAgIUE8PAcVz30NM9CkMCxRkterozCWIwCgYIKoZIzj0EAwIw\nKTEnMCUGA1UEAwwebnVsbHNlYWwgdGFzayAyNDIgcmV2aWV3IGd1YXJkMCAXDTI2\nMTIxMjA5MjgzMloYDzIxMjYxMTE4MDkyODMyWjApMScwJQYDVQQDDB5udWxsc2Vh\nbCB0YXNrIDI0MiByZXZpZXcgZ3VhcmQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC\nAAThspa9DmLKCLzo+hSgVAkcGappYuYS+yA1NFl4bcNJo6mmVeORt9F2iK5a2+b7\n4L1YrxgZ1Cs8ImhZxuLkMsrHo3sweTAdBgNVHQ4EFgQUm1r4DdPJaDuduDdbcgnk\nbl7W/jowHwYDVR0jBBgwFoAUm1r4DdPJaDuduDdbcgnkbl7W/jowFAYDVR0RBA0w\nC4IJbG9jYWxob3N0MAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwEw\nCgYIKoZIzj0EAwIDSAAwRQIhAKwcgl25IBaxxkL9ItuaP683gvg3PoEuxxCPqC7S\nTW4GAiBwP4e1xyByHEtS4vsYkwVYbxqveazvlKuexbh9ibr21Q==\n-----END CERTIFICATE-----\n";
        const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgsVygn6otnkZayta7\nt91T6vjPfvahsI1EUyrFEpRNpyChRANCAAThspa9DmLKCLzo+hSgVAkcGappYuYS\n+yA1NFl4bcNJo6mmVeORt9F2iK5a2+b74L1YrxgZ1Cs8ImhZxuLkMsrH\n-----END PRIVATE KEY-----\n";
        super::install();
        let cert = CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap();
        let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(12) {
                let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
                let _ = conn.complete_io(&mut stream.unwrap());
            }
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // ApiClient's clients carry timers, which need a runtime when they are used and dropped.
        let _enter = rt.enter();
        let refusal = |client: &reqwest::Client| {
            let err = rt
                .block_on(client.get(format!("https://localhost:{port}/")).send())
                .unwrap_err();
            let mut chain = format!("{err}");
            let mut source = std::error::Error::source(&err);
            while let Some(s) = source {
                chain.push_str(&format!(" / {s}"));
                source = s.source();
            }
            chain
        };
        // Phase 1: nothing vouches for the certificate, so both clients refuse it.
        let api = crate::api::ApiClient::new("http://127.0.0.1:1");
        let limits = crate::api::LIMITS;
        let fallback_read = || super::no_roots_with(&|b: reqwest::ClientBuilder| b.connect_timeout(limits.connect).read_timeout(limits.read));
        let fallback_upload = || super::no_roots_with(&|b: reqwest::ClientBuilder| b.connect_timeout(limits.connect));
        for client in [super::new_client(), super::empty_roots_client(), api.client.clone(), api.upload.clone(), fallback_read(), fallback_upload()] {
            let chain = refusal(&client);
            assert!(
                chain.contains("invalid peer certificate"),
                "expected an untrusted-certificate refusal, got: {chain}"
            );
        }
        // Phase 2 (Linux, where the OS store follows `SSL_CERT_FILE`): now the default roots DO
        // vouch for the certificate. The real client must get past TLS (the control that proves
        // the roots are live), while the fallback must still trust nothing. This is what catches a
        // fallback that quietly uses the default roots.
        #[cfg(target_os = "linux")]
        {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("trusted.pem");
            std::fs::write(&file, CERT).unwrap();
            let before = std::env::var_os("SSL_CERT_FILE");
            std::env::set_var("SSL_CERT_FILE", &file);
            let api = crate::api::ApiClient::new("http://127.0.0.1:1");
            let trusting = [super::new_client(), api.client.clone(), api.upload.clone()];
            let fallbacks = [super::empty_roots_client(), fallback_read(), fallback_upload()];
            match before {
                Some(v) => std::env::set_var("SSL_CERT_FILE", v),
                None => std::env::remove_var("SSL_CERT_FILE"),
            }
            for client in &trusting {
                let chain = refusal(client);
                assert!(
                    !chain.contains("invalid peer certificate"),
                    "the client built with the certificate as a root must trust it, got: {chain}"
                );
            }
            for client in &fallbacks {
                let chain = refusal(client);
                assert!(
                    chain.contains("invalid peer certificate"),
                    "the empty-roots fallback must refuse it even when the OS roots trust it, got: {chain}"
                );
            }
        }
    }
}
