//! The listener: WebSockets, the NIP-11 document and the landing page.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, Sleep};
use tower::ServiceExt;
use tracing::{debug, warn};

use crate::conn::{self, MAX_MESSAGE};
use crate::limit::{client_ip, ip_key};
use crate::policy::{GIFT_WRAP, GROUP};
use crate::{Config, Relay, lock, stopped};

const NIPS: [u16; 7] = [1, 11, 40, 42, 59, 70, 77];
/// For a request's headers; also closes idle connections.
const HEADER_WAIT: Duration = Duration::from_secs(10);
/// How long a client may take none of what is written to it. Any progress
/// starts it over, so a slow link is fine and a dead one is not. The system
/// reports progress only once about a third of [`SEND_BUFFER`] is free.
const WRITE_STALL: Duration = Duration::from_secs(30);
/// The system would grow it to megabytes, which hides a slow client's
/// progress for longer than [`WRITE_STALL`].
const SEND_BUFFER: usize = 128 << 10;
/// For open connections to finish at shutdown.
const DRAIN: Duration = Duration::from_secs(10);

/// Every connection holds a buffer this big for each direction; a larger
/// message still fits, for as long as it is there.
const BUFFER: usize = 16 << 10;
/// Open WebSockets per client address (IPv6 by its /64), far more than a
/// household's devices need.
const MAX_PER_ADDRESS: usize = 256;

/// Open WebSockets in all: each takes some 40 KB.
const MAX_OPEN: usize = 4096;

/// The same for a relay inside a device: a member has one connection, and a
/// new one while the old is not known to be dead.
const EMBEDDED_PER_ADDRESS: usize = 8;
const EMBEDDED_OPEN: usize = 512;

#[derive(Default)]
struct Count {
    limits: Option<(usize, usize)>,
    by_address: HashMap<String, usize>,
    all: usize,
}

type Open = Arc<Mutex<Count>>;

/// One of an address's connections, until dropped.
struct Slot {
    open: Open,
    key: String,
}

impl Slot {
    fn take(open: &Open, key: String) -> Option<Self> {
        let mut m = lock(open);
        let held = m.by_address.get(&key).copied().unwrap_or_default();
        let (each, all) = m.limits.unwrap_or((MAX_PER_ADDRESS, MAX_OPEN));
        if held >= each || m.all >= all {
            return None;
        }
        m.all += 1;
        m.by_address.insert(key.clone(), held + 1);
        Some(Self { open: open.clone(), key })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = lock(&self.open);
        m.all -= 1;
        if let Some(n) = m.by_address.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.by_address.remove(&self.key);
            }
        }
    }
}

#[derive(Clone)]
struct App {
    relay: Arc<Relay>,
    stopping: watch::Receiver<bool>,
    /// Held by every connection; shutdown waits for the last.
    alive: mpsc::Sender<()>,
    open: Open,
}

pub async fn serve(listener: TcpListener, relay: Arc<Relay>, mut stopping: watch::Receiver<bool>) {
    let (alive, mut drained) = mpsc::channel(1);
    let app = App { relay, stopping: stopping.clone(), alive, open: Open::default() };
    let router = Router::new().fallback(handle).with_state(app.clone());
    let mut server = hyper::server::conn::http1::Builder::new();
    server.timer(TokioTimer::new()).header_read_timeout(HEADER_WAIT);
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            () = stopped(&mut stopping) => break,
        };
        let (tcp, peer) = match accepted {
            Ok(x) => x,
            Err(e) => {
                // Out of file descriptors, most likely: let some close.
                warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (router, mut stopping, alive) = (router.clone(), stopping.clone(), app.alive.clone());
        let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            let router = router.clone();
            async move { router.oneshot(req.map(axum::body::Body::new)).await.map_err(|e: Infallible| e) }
        });
        let io = TokioIo::new(StallGuard::tcp(tcp));
        let http = server.serve_connection(io, service).with_upgrades();
        tokio::spawn(async move {
            tokio::pin!(http);
            let r = tokio::select! {
                r = &mut http => r,
                () = stopped(&mut stopping) => {
                    http.as_mut().graceful_shutdown();
                    http.await
                }
            };
            if let Err(e) = r {
                debug!("{peer}: {e}");
            }
            drop(alive);
        });
    }
    drop((listener, router, app));
    let _ = tokio::time::timeout(DRAIN, drained.recv()).await;
}

/// Serves connections that are not TCP: streams from mesh members.
#[derive(Clone)]
pub struct Embedded {
    router: Router,
    stopping: watch::Receiver<bool>,
    _stop: Arc<watch::Sender<bool>>,
}

impl Embedded {
    pub fn new(relay: Arc<Relay>) -> Self {
        let (stop, stopping) = watch::channel(false);
        let (alive, _) = mpsc::channel(1);
        let limits = Some((EMBEDDED_PER_ADDRESS, EMBEDDED_OPEN));
        let open = Arc::new(Mutex::new(Count { limits, ..Count::default() }));
        let app = App { relay, stopping: stopping.clone(), alive, open };
        Self { router: Router::new().fallback(handle).with_state(app), stopping, _stop: Arc::new(stop) }
    }

    pub async fn serve<S>(&self, io: S, peer: SocketAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let router = self.router.clone();
        let mut stopping = self.stopping.clone();
        let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            let router = router.clone();
            async move { router.oneshot(req.map(axum::body::Body::new)).await.map_err(|e: Infallible| e) }
        });
        let mut server = hyper::server::conn::http1::Builder::new();
        server.timer(TokioTimer::new()).header_read_timeout(HEADER_WAIT);
        let http = server.serve_connection(TokioIo::new(StallGuard::new(io)), service).with_upgrades();
        tokio::select! {
            r = http => if let Err(e) = r { debug!("{peer}: {e}"); },
            () = stopped(&mut stopping) => {}
        }
    }
}

async fn handle(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let App { relay, stopping, alive, open } = app;
    if let Ok(ws) = ws {
        let ip = client_ip(peer.ip(), &headers, &relay.config.trusted_proxies);
        let Some(slot) = Slot::take(&open, ip_key(ip)) else {
            return (StatusCode::TOO_MANY_REQUESTS, "too many connections").into_response();
        };
        let ws = ws.max_message_size(MAX_MESSAGE).max_frame_size(MAX_MESSAGE);
        return ws.read_buffer_size(BUFFER).write_buffer_size(BUFFER).on_upgrade(move |ws| async move {
            conn::serve(ws, relay, ip, stopping).await;
            drop((slot, alive));
        });
    }
    let nip11 =
        headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("application/nostr+json"));
    let mut r = if method == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else if method != Method::GET && method != Method::HEAD {
        StatusCode::METHOD_NOT_ALLOWED.into_response()
    } else if nip11 {
        ([(header::CONTENT_TYPE, "application/nostr+json")], info(&relay.config).to_string()).into_response()
    } else if uri.path() == "/" {
        Html(page(&relay.config)).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    };
    // NIP-11 asks for these.
    let h = r.headers_mut();
    for (k, v) in [
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, HEAD, OPTIONS"),
        (header::ACCESS_CONTROL_ALLOW_HEADERS, "*"),
    ] {
        h.insert(k, axum::http::HeaderValue::from_static(v));
    }
    r
}

/// An icon or banner given as a path is under the relay's own address.
fn image(c: &Config, url: Option<&String>) -> Option<String> {
    let url = url?;
    if url.starts_with("http://") || url.starts_with("https://") {
        return Some(url.clone());
    }
    let base = c.url.replacen("ws", "http", 1);
    Some(format!("{}/{}", base.trim_end_matches('/'), url.trim_start_matches('/')))
}

fn info(c: &Config) -> Value {
    let mut m = Map::new();
    m.insert("name".into(), json!(c.name));
    m.insert("description".into(), json!(c.description));
    for (k, v) in [
        ("pubkey", c.pubkey.clone()),
        ("contact", c.contact.clone()),
        ("icon", image(c, c.icon.as_ref())),
        ("banner", image(c, c.banner.as_ref())),
    ] {
        if let Some(v) = v {
            m.insert(k.into(), json!(v));
        }
    }
    m.insert("supported_nips".into(), json!(NIPS));
    m.insert("software".into(), json!("https://github.com/Letdown2491/noscat-relay"));
    m.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
    m.insert(
        "limitation".into(),
        json!({
            "max_message_length": MAX_MESSAGE,
            "max_content_length": c.max_content,
            "max_limit": conn::MAX_LIMIT,
            "max_subscriptions": conn::MAX_SUBS,
            "max_subid_length": conn::MAX_SUB_ID,
            "auth_required": true,
            "restricted_writes": true,
        }),
    );
    m.insert(
        "retention".into(),
        json!([{"kinds": [[GIFT_WRAP, GIFT_WRAP], [GROUP, GROUP]], "time": c.retention_days * 86400}]),
    );
    Value::Object(m)
}

fn escape(s: &str) -> String {
    s.chars().fold(String::with_capacity(s.len()), |mut out, c| {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
        out
    })
}

fn page(c: &Config) -> String {
    let icon = image(c, c.icon.as_ref()).map(|i| escape(&i));
    let mut rows = format!("<tr><td>WebSocket:</td><td><code>{}</code></td></tr>", escape(&c.url));
    if let Some(p) = &c.pubkey {
        rows += &format!("<tr><td>Operator:</td><td><a href=\"nostr:{}\">View on Nostr</a></td></tr>", escape(p));
    }
    if let Some(p) = &c.contact {
        rows += &format!("<tr><td>Contact:</td><td>{}</td></tr>", escape(p));
    }
    let parts = [
        ("icon_link", icon.as_ref().map_or(String::new(), |i| format!("<link rel=\"icon\" href=\"{i}\" />"))),
        ("icon", icon.as_ref().map_or(String::new(), |i| format!("<img src=\"{i}\" alt=\"\" />"))),
        ("connection", rows),
        ("nips", NIPS.map(|n| n.to_string()).join(", ")),
        ("version", env!("CARGO_PKG_VERSION").to_string()),
        ("name", escape(&c.name)),
        ("description", escape(&c.description)),
    ];
    // One pass, so a name that looks like a placeholder stays a name.
    let mut out = String::new();
    let mut rest = include_str!("../static/index.html");
    while let Some((before, after)) = rest.split_once("{{") {
        let (key, after) = after.split_once("}}").expect("a closed placeholder");
        out += before;
        out += &parts.iter().find(|(k, _)| *k == key).expect("a known placeholder").1;
        rest = after;
    }
    out + rest
}

/// A connection that fails once its client has taken nothing for
/// [`WRITE_STALL`], rather than hold its memory for as long as it likes.
struct StallGuard<S> {
    tcp: S,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl StallGuard<TcpStream> {
    fn tcp(tcp: TcpStream) -> Self {
        let _ = tcp.set_nodelay(true);
        let _ = socket2::SockRef::from(&tcp).set_send_buffer_size(SEND_BUFFER);
        Self::new(tcp)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> StallGuard<S> {
    fn new(tcp: S) -> Self {
        Self { tcp, stalled: None }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> StallGuard<S> {
    fn write(
        &mut self,
        cx: &mut Context<'_>,
        f: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<std::io::Result<usize>>,
    ) -> Poll<std::io::Result<usize>> {
        if let Poll::Ready(r) = f(Pin::new(&mut self.tcp), cx) {
            self.stalled = None;
            return Poll::Ready(r);
        }
        let timer =
            self.stalled.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(Instant::now() + WRITE_STALL)));
        ready!(timer.as_mut().poll(cx));
        Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for StallGuard<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for StallGuard<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.write(cx, |tcp, cx| tcp.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.write(cx, |tcp, cx| tcp.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Reading the whole time, at a rate of 20 KB/s.
    #[tokio::test]
    async fn a_slow_client_is_not_taken_for_a_dead_one() {
        use tokio::io::AsyncReadExt;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let tcp = l.accept().await.unwrap().0;
        socket2::SockRef::from(&client).set_recv_buffer_size(64 << 10).unwrap();
        let mut g = StallGuard::tcp(tcp);
        let write = tokio::spawn(async move { g.write_all(&vec![0; 4 << 20]).await });
        let mut buf = [0; 2000];
        for _ in 0..400 {
            client.read_exact(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!write.is_finished(), "{:?}", write.await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_takes_nothing_is_dropped() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let mut g = StallGuard { tcp: l.accept().await.unwrap().0, stalled: None };
        let e = g.write_all(&vec![0; 64 << 20]).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    }
}
