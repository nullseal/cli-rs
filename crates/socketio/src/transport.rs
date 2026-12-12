//! Real WebSocket transports for use with `SocketIoClient`.

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    connect_async,
    tungstenite::Message,
    MaybeTlsStream, WebSocketStream,
};
use std::time::Duration;
use tokio::net::TcpStream;
use futures_util::stream::{SplitSink, SplitStream};

use crate::client::WsTransport;

// ── TungsteniteWs ─────────────────────────────────────────────────────────────

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// How long a WebSocket connect may take, the TCP connect, TLS and the HTTP upgrade together (row 71).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A real WebSocket transport backed by `tokio-tungstenite`.
pub struct TungsteniteWs {
    sink: SplitSink<WsStream, Message>,
    stream: SplitStream<WsStream>,
}

impl TungsteniteWs {
    /// Connect to a WebSocket URL (ws:// or wss://), within [`CONNECT_TIMEOUT`].
    pub async fn connect(url: &str) -> Result<Self> {
        Self::connect_within(url, CONNECT_TIMEOUT).await
    }

    /// [`Self::connect`] with its limit given: the TCP connect, the TLS handshake and the HTTP
    /// upgrade together must finish inside `limit` (row 71: a server that accepts and never
    /// answers held the command for good).
    pub async fn connect_within(url: &str, limit: Duration) -> Result<Self> {
        let (ws, _) = tokio::time::timeout(limit, connect_async(url))
            .await
            .map_err(|_| anyhow::anyhow!("WebSocket connect timed out after {} s", limit.as_secs_f32()))??;
        let (sink, stream) = ws.split();
        Ok(Self { sink, stream })
    }

    /// Build an Engine.IO v4 WebSocket URL from an HTTP server URL.
    ///
    /// Converts `http://` → `ws://`, `https://` → `wss://`, and appends
    /// `<base-path>/socket.io/?EIO=4&transport=websocket`. Any base path on the
    /// server URL is preserved so the engine.io endpoint sits under the same
    /// reverse-proxy prefix as the REST API — e.g. `https://nullseal.com/core`
    /// → `wss://nullseal.com/core/socket.io/…`. A bare origin yields `/socket.io/`.
    pub fn build_url(server_url: &str) -> Result<String> {
        let mut url = url::Url::parse(server_url)?;
        match url.scheme() {
            "http" => url.set_scheme("ws").unwrap(),
            "https" => url.set_scheme("wss").unwrap(),
            _ => {}
        }
        let base = url.path().trim_end_matches('/').to_owned(); // "" or "/core"
        url.set_path(&format!("{base}/socket.io/"));
        url.query_pairs_mut()
            .append_pair("EIO", "4")
            .append_pair("transport", "websocket");
        Ok(url.to_string())
    }
}

impl WsTransport for TungsteniteWs {
    async fn send(&mut self, text: String) -> Result<()> {
        self.sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| anyhow::anyhow!("ws send error: {e}"))
    }

    async fn recv(&mut self) -> Option<String> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(t))) => return Some(t.to_string()),
                Some(Ok(Message::Close(_))) | None => return None,
                Some(Ok(_)) => continue, // skip binary/ping/pong at WS level
                Some(Err(_)) => return None,
            }
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_url_http_to_ws() {
        let url = TungsteniteWs::build_url("http://localhost:3001").unwrap();
        assert!(url.starts_with("ws://localhost:3001/socket.io/"));
        assert!(url.contains("EIO=4"));
        assert!(url.contains("transport=websocket"));
    }

    #[test]
    fn build_url_https_to_wss() {
        let url = TungsteniteWs::build_url("https://api.example.com").unwrap();
        assert!(url.starts_with("wss://api.example.com/socket.io/"));
        assert!(url.contains("EIO=4"));
    }

    #[test]
    fn build_url_preserves_base_path() {
        // Core reverse-proxied under /core: the engine.io endpoint must stay under
        // the same prefix so it routes through the proxy, not the web app at root.
        let url = TungsteniteWs::build_url("https://nullseal.com/core").unwrap();
        assert!(url.starts_with("wss://nullseal.com/core/socket.io/"), "got {url}");
        assert!(url.contains("EIO=4"));
        assert!(url.contains("transport=websocket"));
        // Trailing slash on the base must not double up.
        let url2 = TungsteniteWs::build_url("https://nullseal.com/core/").unwrap();
        assert!(url2.starts_with("wss://nullseal.com/core/socket.io/"), "got {url2}");
    }

    /// Row 71: a server that accepts the TCP connection and never answers the upgrade ends the
    /// connect at its limit, not never.
    #[tokio::test]
    async fn a_connect_to_a_server_that_never_answers_the_upgrade_ends_at_its_limit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (_held, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let url = format!("ws://{addr}/socket.io/?EIO=4&transport=websocket");
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(5), TungsteniteWs::connect_within(&url, Duration::from_millis(300))).await;
        let err = r.expect("still waiting after 5 s").err().expect("a silent server cannot be connected");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    }

    /// The default wiring: `connect` gives a server that never answers the upgrade `CONNECT_TIMEOUT`,
    /// not more. Paused clock, so the 10 s pass at once; the loopback listener only accepts and holds.
    #[tokio::test(start_paused = true)]
    async fn connect_ends_a_silent_upgrade_at_the_default_limit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (_held, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let url = format!("ws://{addr}/socket.io/?EIO=4&transport=websocket");
        let started = tokio::time::Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(3600 * 24), TungsteniteWs::connect(&url))
            .await
            .expect("no connect limit applied");
        let err = r.err().expect("a silent server cannot be connected");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert_eq!(started.elapsed(), CONNECT_TIMEOUT);
    }

    /// The default limit is above the probe timeout `check` wraps it in (5 s) and not unbounded.
    #[test]
    fn the_connect_limit_is_ten_seconds() {
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(10));
    }
}
