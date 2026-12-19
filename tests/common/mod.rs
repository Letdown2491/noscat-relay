//! Runs a relay binary and talks to it only as a device would.
//!
//! `NOSCAT_RELAY_BIN` picks another binary (the Go relay this one replaced,
//! say); it is configured through the environment, as `.env.example` lists.

#![allow(dead_code)] // Each test file uses its own part.

use std::collections::VecDeque;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_with_config};

pub const GROUP: u16 = 445;
pub const WRAP: u16 = 1059;
pub const KEY_PACKAGE: u16 = 30443;
pub const INBOX: u16 = 10050;
pub const RELAY_LIST: u16 = 10002;
pub const DELETION: u16 = 5;
pub const H: &str = "abababababababababababababababababababababababababababababababab";

const WAIT: Duration = Duration::from_secs(10);
/// How long to look for something that must not come.
const NEVER: Duration = Duration::from_millis(700);

pub fn now() -> u64 {
    Timestamp::now().as_secs()
}

pub fn pk(k: &Keys) -> String {
    k.public_key().to_hex()
}

pub fn event_at(k: &Keys, kind: u16, content: &str, tags: &[&[&str]], at: u64) -> Event {
    let tags = tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap());
    EventBuilder::new(Kind::from(kind), content).tags(tags).custom_created_at(Timestamp::from(at)).finalize(k).unwrap()
}

pub fn event(k: &Keys, kind: u16, content: &str, tags: &[&[&str]]) -> Event {
    event_at(k, kind, content, tags, now())
}

/// A group message, signed by a fresh key as Noscat does.
pub fn group(content: &str) -> Event {
    event(&Keys::generate(), GROUP, content, &[&["h", H]])
}

pub fn wrap(to: &Keys, content: &str) -> Event {
    event(&Keys::generate(), WRAP, content, &[&["p", &pk(to)]])
}

pub struct Relay {
    pub dir: TempDir,
    pub port: u16,
    env: Vec<(String, String)>,
    child: Option<Child>,
    /// Another place to run the relay from.
    bin: Option<PathBuf>,
}

impl Relay {
    pub async fn start(members: &[&Keys]) -> Self {
        Self::with(members, &[]).await
    }

    pub async fn with(members: &[&Keys], env: &[(&str, &str)]) -> Self {
        let mut r = Self {
            dir: tempfile::tempdir().unwrap(),
            port: free_port(),
            env: env.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect(),
            child: None,
            bin: None,
        };
        r.set_members(members);
        r.up().await;
        r
    }

    /// A line for a key nobody holds keeps the list from being empty.
    pub fn set_members(&self, members: &[&Keys]) {
        let mut text = format!("{}\n", "a".repeat(64));
        for m in members {
            text += &format!("{}  a-device  online\n", m.public_key().to_bech32().unwrap());
        }
        std::fs::write(self.members_file(), text).unwrap();
    }

    pub fn members_file(&self) -> PathBuf {
        self.dir.path().join("members")
    }

    pub fn url(&self) -> String {
        format!("ws://127.0.0.1:{}", self.port)
    }

    pub fn command(&self) -> Command {
        let mut c = Command::new(self.bin.clone().unwrap_or_else(binary));
        c.current_dir(self.dir.path())
            .env("RELAY_URL", self.url())
            .env("RELAY_PORT", format!("127.0.0.1:{}", self.port))
            .env("WORKING_DIR", self.dir.path().join("data"))
            .env("MEMBERS_FILE", self.members_file())
            .env("MEMBERS_REFRESH_SECONDS", "1")
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .kill_on_drop(true);
        c
    }

    /// Leave what a Go relay would: an old database and, beside the relay,
    /// a shell script for the exporter that reads it.
    pub fn was_go(&mut self, exporter: &str) {
        let dir = self.dir.path();
        let _ = std::fs::remove_file(dir.join("data/events.db"));
        std::fs::create_dir_all(dir.join("data/database")).unwrap();
        std::fs::write(dir.join("data/database/MANIFEST"), "").unwrap();
        std::fs::write(dir.join("script"), format!("#!/bin/sh\n{exporter}\n")).unwrap();
        // By a child: a file this process has open for writing cannot run,
        // nor while a child forked meanwhile holds it.
        let cp = "mkdir -p bin && cp \"$0\" bin/noscat-relay && cp script bin/noscat-relay-export && chmod +x bin/*";
        let bin = binary();
        assert!(
            std::process::Command::new("sh").args(["-c", cp]).arg(bin).current_dir(dir).status().unwrap().success()
        );
        self.bin = Some(dir.join("bin/noscat-relay"));
    }

    pub async fn up(&mut self) {
        self.child = Some(self.command().spawn().unwrap());
        for _ in 0..200 {
            if let Some(s) = self.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("the relay exited: {s}");
            }
            if TcpStream::connect(("127.0.0.1", self.port)).await.is_ok() {
                // The first member list loads beside the listener.
                tokio::time::sleep(Duration::from_millis(150)).await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the relay never listened");
    }

    pub fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id().unwrap()
    }

    /// SIGTERM, and a clean exit.
    pub async fn down(&mut self) {
        let mut child = self.child.take().unwrap();
        let pid = child.id().unwrap().to_string();
        assert!(std::process::Command::new("kill").arg(pid).status().unwrap().success());
        let status = tokio::time::timeout(Duration::from_secs(15), child.wait()).await.expect("did not stop").unwrap();
        assert!(status.success(), "{status}");
    }

    pub async fn connect(&self) -> Client {
        self.connect_from(None).await
    }

    /// Connect as the local reverse proxy would for a client at `ip`.
    pub async fn connect_from(&self, ip: Option<&str>) -> Client {
        self.try_connect(ip).await.expect("not let in")
    }

    pub async fn try_connect(&self, ip: Option<&str>) -> Option<Client> {
        let mut req = self.url().into_client_request().unwrap();
        if let Some(ip) = ip {
            req.headers_mut().insert("X-Forwarded-For", format!("6.6.6.6, {ip}").parse().unwrap());
        }
        // Without TCP_NODELAY the kernel holds a small message back for 40 ms
        // when the last one got no answer (a CLOSE), and tests time that.
        let (ws, _) = connect_async_with_config(req, None, true).await.ok()?;
        Some(Client { ws, url: self.url(), challenge: None, backlog: VecDeque::new(), seq: 0 })
    }

    pub async fn login(&self, k: &Keys) -> Client {
        self.login_from(k, None).await
    }

    pub async fn login_from(&self, k: &Keys, ip: Option<&str>) -> Client {
        let mut c = self.connect_from(ip).await;
        let (ok, why) = c.auth(k).await;
        assert!(ok, "login refused: {why}");
        c
    }
}

/// Below the ports the system hands out, or another test's connection could
/// take it before the relay does.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let n = std::process::id() * 100 + NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 10_000 + u16::try_from(n % 20_000).unwrap();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn binary() -> PathBuf {
    std::env::var("NOSCAT_RELAY_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_noscat-relay").into()).into()
}

pub struct Client {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    url: String,
    challenge: Option<String>,
    backlog: VecDeque<Value>,
    seq: u32,
}

impl Client {
    pub async fn send(&mut self, v: Value) {
        self.send_text(v.to_string()).await;
    }

    pub async fn send_text(&mut self, s: String) {
        self.try_send(s).await.unwrap();
    }

    pub async fn try_send(&mut self, s: String) -> tokio_tungstenite::tungstenite::Result<()> {
        self.ws.send(Message::text(s)).await
    }

    /// The next message `pick` picks, or None when time runs out or the
    /// relay hangs up. Others wait in the backlog.
    pub async fn find(&mut self, wait: Duration, pick: impl Fn(&Value) -> bool) -> Option<Value> {
        if let Some(i) = self.backlog.iter().position(&pick) {
            return self.backlog.remove(i);
        }
        let end = tokio::time::Instant::now() + wait;
        loop {
            let m = tokio::time::timeout_at(end, self.ws.next()).await.ok()??.ok()?;
            let Message::Text(t) = m else { continue };
            let v: Value = serde_json::from_str(&t).unwrap();
            if v[0] == "AUTH" {
                self.challenge = v[1].as_str().map(Into::into);
            }
            if pick(&v) {
                return Some(v);
            }
            self.backlog.push_back(v);
        }
    }

    pub async fn get(&mut self, want: impl Fn(&Value) -> bool) -> Value {
        match self.find(WAIT, want).await {
            Some(v) => v,
            None => panic!("no answer; got {:?}", self.backlog),
        }
    }

    /// The relay hung up.
    pub async fn closed(&mut self, wait: Duration) -> bool {
        let end = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(end, self.ws.next()).await {
                Err(_) => return false,
                Ok(None | Some(Err(_) | Ok(Message::Close(_)))) => return true,
                Ok(_) => {}
            }
        }
    }

    pub async fn challenge(&mut self) -> String {
        if self.challenge.is_none() {
            self.send(json!(["REQ", "probe", {"kinds": [INBOX], "authors": ["a".repeat(64)]}])).await;
            self.get(|v| v[0] == "AUTH").await;
            self.get(|v| v[0] == "CLOSED" && v[1] == "probe").await;
        }
        self.challenge.clone().unwrap()
    }

    pub async fn auth(&mut self, k: &Keys) -> (bool, String) {
        let (url, challenge) = (self.url.clone(), self.challenge().await);
        self.auth_event(&event(k, 22242, "", &[&["relay", &url], &["challenge", &challenge]])).await
    }

    pub async fn auth_event(&mut self, e: &Event) -> (bool, String) {
        self.ok("AUTH", e).await
    }

    pub async fn publish(&mut self, e: &Event) -> (bool, String) {
        self.ok("EVENT", e).await
    }

    async fn ok(&mut self, verb: &str, e: &Event) -> (bool, String) {
        self.send(json!([verb, e])).await;
        let id = e.id.to_hex();
        let v = self.get(|v| v[0] == "OK" && v[1] == id.as_str()).await;
        (v[2].as_bool().unwrap(), v[3].as_str().unwrap_or_default().into())
    }

    pub async fn accepted(&mut self, e: &Event) {
        let (ok, why) = self.publish(e).await;
        assert!(ok, "kind {} refused: {why}", e.kind);
    }

    pub async fn refused(&mut self, e: &Event, prefix: &str) {
        let (ok, why) = self.publish(e).await;
        assert!(!ok, "kind {} accepted", e.kind);
        assert!(why.starts_with(prefix), "refused with {why:?}, want {prefix}");
    }

    /// A REQ left open: its id and stored events, or why it was refused.
    pub async fn subscribe(&mut self, filters: &[Value]) -> Result<(String, Vec<Value>), String> {
        self.seq += 1;
        let sub = format!("s{}", self.seq);
        let mut m = vec![json!("REQ"), json!(sub)];
        m.extend_from_slice(filters);
        self.send(Value::Array(m)).await;
        let mut out = Vec::new();
        loop {
            let v = self.get(|v| v[1] == sub.as_str() && v[0] != "OK").await;
            match v[0].as_str().unwrap() {
                "EVENT" => out.push(v[2].clone()),
                "EOSE" => return Ok((sub, out)),
                "CLOSED" => return Err(v[2].as_str().unwrap().into()),
                other => panic!("{other}"),
            }
        }
    }

    pub async fn query(&mut self, f: Value) -> Result<Vec<Value>, String> {
        let (sub, out) = self.subscribe(&[f]).await?;
        self.send(json!(["CLOSE", sub])).await;
        Ok(out)
    }

    /// Like `query`, counting the events without parsing them.
    pub async fn count(&mut self, f: Value) -> usize {
        self.send(json!(["REQ", "count", f])).await;
        let mut n = 0;
        loop {
            match self.ws.next().await.unwrap().unwrap() {
                Message::Text(t) if t.starts_with("[\"EVENT\"") => n += 1,
                Message::Text(t) if t.starts_with("[\"EOSE\"") => break,
                Message::Text(t) => panic!("{t}"),
                _ => {}
            }
        }
        self.send(json!(["CLOSE", "count"])).await;
        n
    }

    pub async fn contents(&mut self, f: Value) -> Vec<String> {
        self.query(f).await.unwrap().iter().map(|e| e["content"].as_str().unwrap().into()).collect()
    }

    pub async fn denied(&mut self, f: Value, prefix: &str) {
        match self.query(f.clone()).await {
            Ok(_) => panic!("{f} answered"),
            Err(why) => assert!(why.starts_with(prefix), "{f}: {why:?}, want {prefix}"),
        }
    }

    pub async fn live(&mut self, sub: &str) -> Option<Value> {
        self.find(WAIT, |v| v[0] == "EVENT" && v[1] == sub).await.map(|v| v[2].clone())
    }

    pub async fn silent(&mut self, sub: &str) -> bool {
        self.find(NEVER, |v| v[0] == "EVENT" && v[1] == sub).await.is_none()
    }

    /// Reconcile against an empty set: the ids the relay holds.
    pub async fn reconcile(&mut self, f: Value) -> Result<Vec<String>, String> {
        use negentropy::{Negentropy, NegentropyStorageVector};
        let mut st = NegentropyStorageVector::new();
        st.seal().unwrap();
        let mut neg = Negentropy::owned(st, 0).unwrap();
        let first = neg.initiate().unwrap();
        self.send(json!(["NEG-OPEN", "n", f, hex::encode(first)])).await;
        let (mut have, mut need) = (Vec::new(), Vec::new());
        loop {
            // The Go relay says NEG-ERROR where NIP-77 says NEG-ERR.
            let v = self.get(|v| v[0].as_str().unwrap().starts_with("NEG-") && v[1] == "n").await;
            let text = v[2].as_str().unwrap();
            if v[0] != "NEG-MSG" {
                return Err(text.into());
            }
            let next = neg.reconcile_with_ids(&hex::decode(text).unwrap(), &mut have, &mut need).unwrap();
            let Some(m) = next else {
                self.send(json!(["NEG-CLOSE", "n"])).await;
                return Ok(need.iter().map(|i| hex::encode(i.as_bytes())).collect());
            };
            self.send(json!(["NEG-MSG", "n", hex::encode(m)])).await;
        }
    }
}

pub fn udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
