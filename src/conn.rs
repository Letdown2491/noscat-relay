//! One WebSocket connection: login, events, subscriptions, reconciliation.

use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{Message, Utf8Bytes, WebSocket};
use futures_util::SinkExt;
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::prelude::*;
use serde_json::{Value, json};
use tokio::sync::{broadcast, watch};
use tracing::{debug, warn};

use crate::limit::net_key;
use crate::policy::{AUTH_REQUIRED, DELETION, deleted_slots, members_only, narrow, tag_value};
use crate::store::{Guest, Saved, Store, matches_nothing};
use crate::{Live, Relay, stopped};

/// The largest message a client may send.
pub const MAX_MESSAGE: usize = 512_000;
/// The most events one query returns. Noscat catches up with queries that
/// name no limit, so those get all of it.
pub const MAX_LIMIT: usize = 20_000;
pub const MAX_SUBS: usize = 128;
pub const MAX_SUB_ID: usize = 64;
const MAX_FILTERS: usize = 64;
/// Ids, authors, kinds and tag values in one filter, together.
const MAX_VALUES: usize = 5000;
/// What one connection's open subscriptions may take in memory.
const MAX_SUBS_SIZE: usize = 4 << 20;
/// About what a filter takes, and each value in it besides its text.
const FILTER_BYTES: usize = 300;
const VALUE_BYTES: usize = 100;

/// The same for a key that is not a member, which reads a few lists and its
/// own gift wraps (by id, 250 at a time, when it reconciles).
const JOINER_MAX_SUBS: usize = 16;
const JOINER_MAX_SUBS_SIZE: usize = 128 << 10;
const JOINER_MAX_VALUES: usize = 500;
/// And how long sending it one answer may take.
const JOINER_ANSWER: Duration = Duration::from_secs(60);

/// Before the login: the largest message, except an event (which is refused
/// by its id, and sent again after the login), and how long to wait for it.
const MAX_BEFORE_LOGIN: usize = 64 << 10;
const LOGIN_BY: Duration = Duration::from_secs(60);
/// Failed logins, and changes to another key. Each costs a signature check,
/// and anyone may try.
const MAX_LOGINS: u32 = 10;
/// For a client to take one message, however slowly.
const SEND_MAX: Duration = Duration::from_secs(60);

const PING_EVERY: Duration = Duration::from_secs(30);
const SILENCE: Duration = Duration::from_secs(60);
const LOGIN_WINDOW_SECS: u64 = 600;

/// Reconciliations open at once; each holds its set of events until closed,
/// or idle this long.
const MAX_NEG: usize = 8;
const NEG_IDLE: Duration = Duration::from_secs(60);
const NEG_FRAME: u64 = 60_000;

/// How long a NEG-OPEN sent before the login waits for it. Noscat takes 5
/// seconds of silence for a relay without NIP-77.
const LOGIN_WAIT: Duration = Duration::from_secs(4);

const TOO_MUCH: &str = "blocked: too many open subscriptions, or too many values in them";
const NO_LONGER: &str = "restricted: no longer a mesh member";

type Closed = axum::Error;

struct Reconciliation {
    neg: Negentropy<'static, NegentropyStorageVector>,
    members_only: bool,
    used: Instant,
}

/// A NEG-OPEN that came before the login. Clients reconcile as soon as they
/// connect, while the challenge is still on its way, and back off when
/// refused; answering after the login spares every reconnect that wait.
struct Early {
    sub: String,
    filter: Filter,
    message: String,
    until: Instant,
}

struct Sub {
    filters: Vec<Filter>,
    size: usize,
}

struct Conn {
    ws: WebSocket,
    relay: Arc<Relay>,
    ip: IpAddr,
    challenge: String,
    authed: Option<PublicKey>,
    logins: u32,
    /// Only once logged in: until then nothing is delivered, and a client
    /// that does not read would hold every event in memory.
    live: Option<broadcast::Receiver<Arc<Live>>>,
    subs: HashMap<String, Sub>,
    negs: HashMap<String, Reconciliation>,
    early: Vec<Early>,
}

pub async fn serve(ws: WebSocket, relay: Arc<Relay>, ip: IpAddr, mut stopping: watch::Receiver<bool>) {
    let login_by = tokio::time::Instant::now() + LOGIN_BY;
    let mut c = Conn {
        ws,
        relay,
        ip,
        challenge: hex::encode(rand::random::<[u8; 16]>()),
        authed: None,
        logins: 0,
        live: None,
        subs: HashMap::new(),
        negs: HashMap::new(),
        early: Vec::new(),
    };
    let mut ping = tokio::time::interval(PING_EVERY);
    let mut heard = Instant::now();
    loop {
        let give_up = c.early.first().map(|e| e.until);
        let r = tokio::select! {
            // Live events before the client's own messages: one that is busy
            // publishing would else fall behind on them and be dropped.
            biased;
            () = stopped(&mut stopping) => {
                let _ = c.ws.send(Message::Close(None)).await;
                return;
            }
            _ = ping.tick() => {
                // Its answer may be waiting behind live events.
                let behind = c.live.as_ref().is_some_and(|l| !l.is_empty());
                if heard.elapsed() >= SILENCE && !behind {
                    return;
                }
                c.negs.retain(|_, n| n.used.elapsed() < NEG_IDLE);
                c.ws.send(Message::Ping(Bytes::new())).await
            }
            () = tokio::time::sleep_until(give_up.unwrap_or_else(Instant::now).into()), if give_up.is_some() => {
                let e = c.early.remove(0);
                c.send(json!(["NEG-ERR", e.sub, AUTH_REQUIRED])).await
            }
            () = tokio::time::sleep_until(login_by), if c.authed.is_none() => return,
            e = next(&mut c.live) => match e {
                Ok(e) => c.deliver(&e).await,
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    // It reconnects and catches up, where dropping events
                    // would leave a gap it knows nothing of.
                    warn!("{ip}: {n} events behind, dropped");
                    return;
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
            m = c.ws.recv() => match m {
                Some(Ok(m)) => {
                    let r = match m {
                        Message::Text(t) if c.authed.is_some() => c.message(t).await,
                        Message::Text(t) => match tokio::time::timeout_at(login_by, c.message(t)).await {
                            Ok(r) => r,
                            Err(_) => return,
                        },
                        Message::Close(_) => return,
                        _ => Ok(()),
                    };
                    // After the answer: while it goes out nothing is read.
                    heard = Instant::now();
                    r
                }
                _ => return,
            },
        };
        if let Err(e) = r {
            debug!("{ip}: {e}");
            return;
        }
    }
}

async fn next(live: &mut Option<broadcast::Receiver<Arc<Live>>>) -> Result<Arc<Live>, broadcast::error::RecvError> {
    match live {
        Some(live) => live.recv().await,
        None => std::future::pending().await,
    }
}

async fn in_time(sent: impl Future<Output = Result<(), Closed>>) -> Result<(), Closed> {
    tokio::time::timeout(SEND_MAX, sent).await.unwrap_or_else(|e| Err(Closed::new(e)))
}

impl Conn {
    async fn send(&mut self, v: Value) -> Result<(), Closed> {
        in_time(self.ws.send(Message::text(v.to_string()))).await
    }

    fn member(&self) -> bool {
        self.authed.is_some_and(|pk| self.relay.policy.members.has(&pk))
    }

    /// Run a store operation. Those for keys that are not members run two at
    /// a time, so that however many ask, members find the store free.
    async fn db<T: Send + 'static>(
        &mut self,
        f: impl FnOnce(&Store) -> rusqlite::Result<T> + Send + 'static,
    ) -> anyhow::Result<T> {
        let turn = if self.member() { None } else { Some(self.relay.guests.clone().acquire_owned().await?) };
        let r = self.relay.db(move |s| {
            // Held until it ends, also when nobody waits for it any more.
            let _turn = turn;
            f(s)
        });
        r.await
    }

    /// Refuse something, with the login challenge first when that is what is
    /// missing.
    async fn refuse(&mut self, v: Value, why: &str) -> Result<(), Closed> {
        if why.starts_with("auth-required:") {
            self.send(json!(["AUTH", self.challenge])).await?;
        }
        self.send(v).await
    }

    async fn message(&mut self, text: Utf8Bytes) -> Result<(), Closed> {
        let size = text.len();
        if self.authed.is_none() && size > MAX_BEFORE_LOGIN && !text.starts_with("[\"EVENT\"") {
            drop(text);
            return self.send(json!(["NOTICE", "auth-required: log in before sending this much"])).await;
        }
        let m = ClientMessage::<'static>::from_json(text.as_str());
        // Nothing large is kept while an answer goes out: a client that does
        // not read could make the relay hold it.
        drop(text);
        let m = match m {
            Ok(m) => m,
            Err(e) => return self.send(json!(["NOTICE", format!("invalid: {e}")])).await,
        };
        if let ClientMessage::Req { subscription_id: id, .. }
        | ClientMessage::Count { subscription_id: id, .. }
        | ClientMessage::Close(id)
        | ClientMessage::NegOpen { subscription_id: id, .. }
        | ClientMessage::NegMsg { subscription_id: id, .. }
        | ClientMessage::NegClose { subscription_id: id } = &m
            && !(1..=MAX_SUB_ID).contains(&id.as_str().chars().count())
        {
            // Not repeated back, long as it may be.
            drop(m);
            let why = format!("invalid: a subscription id has 1 to {MAX_SUB_ID} characters");
            return self.send(json!(["NOTICE", why])).await;
        }
        match m {
            ClientMessage::Event(e) => {
                let id = e.id;
                match self.event(e.into_owned()).await {
                    Ok(note) => self.send(json!(["OK", id, true, note])).await,
                    Err(why) => self.refuse(json!(["OK", id, false, why]), &why).await,
                }
            }
            ClientMessage::Auth(e) => {
                let before = self.authed;
                let r = self.login(&e);
                self.send(json!(["OK", e.id, r.is_ok(), r.as_ref().err().map_or("", |e| e)])).await?;
                if r.is_err() || before.is_some_and(|pk| self.authed != Some(pk)) {
                    self.logins += 1;
                    if self.logins >= MAX_LOGINS {
                        return Err(Closed::new("too many logins"));
                    }
                }
                if self.authed.is_some() {
                    for e in std::mem::take(&mut self.early) {
                        self.answer_neg_open(e.sub, &e.filter, &e.message).await?;
                    }
                }
                Ok(())
            }
            ClientMessage::Req { subscription_id, filters } => {
                let sub = subscription_id.to_string();
                // A REQ takes the place of one with the same id.
                self.subs.remove(&sub);
                let filters = filters.into_iter().map(std::borrow::Cow::into_owned).collect();
                if self.member() {
                    self.req(sub, filters, size).await
                } else {
                    let r = tokio::time::timeout(JOINER_ANSWER, self.req(sub, filters, size)).await;
                    r.unwrap_or_else(|e| Err(Closed::new(e)))
                }
            }
            ClientMessage::Close(id) => {
                self.subs.remove(&id.to_string());
                Ok(())
            }
            ClientMessage::Count { subscription_id, .. } => {
                let sub = subscription_id.to_string();
                self.send(json!(["CLOSED", sub, "unsupported: this relay does not count events"])).await
            }
            ClientMessage::NegOpen { subscription_id, filter, initial_message } => {
                let (filter, message) = (filter.into_owned(), initial_message.into_owned());
                self.on_neg_open(subscription_id.to_string(), filter, message).await
            }
            ClientMessage::NegMsg { subscription_id, message } => {
                let sub = subscription_id.to_string();
                match self.neg_msg(&sub, &message) {
                    Ok(answer) => self.send(json!(["NEG-MSG", sub, answer])).await,
                    Err(why) => {
                        self.negs.remove(&sub);
                        self.send(json!(["NEG-ERR", sub, why])).await
                    }
                }
            }
            ClientMessage::NegClose { subscription_id } => {
                self.forget_neg(&subscription_id.to_string());
                Ok(())
            }
        }
    }

    /// NIP-42: a fresh event naming this relay and this connection's
    /// challenge.
    fn login(&mut self, e: &Event) -> Result<(), String> {
        if e.kind.as_u16() != 22242 {
            return Err("invalid: not a login event".into());
        }
        if !self.relay.config.any_clock
            && e.created_at.as_secs().abs_diff(Timestamp::now().as_secs()) > LOGIN_WINDOW_SECS
        {
            return Err("invalid: the login is too old, or this device's clock is off".into());
        }
        if tag_value(e, "challenge") != Some(&self.challenge) {
            return Err("invalid: not this connection's challenge".into());
        }
        if !same_url(tag_value(e, "relay").unwrap_or_default(), &self.relay.config.url) {
            return Err("invalid: the login is for another relay".into());
        }
        if self.authed == Some(e.pubkey) {
            // Nothing changes, so nothing needs proof.
            return Ok(());
        }
        e.verify().map_err(|e| format!("invalid: {e}"))?;
        if self.authed.is_some() {
            // What the other key was allowed to read ends with it.
            self.subs.clear();
            self.negs.clear();
        }
        self.authed = Some(e.pubkey);
        self.live.get_or_insert_with(|| self.relay.live.subscribe());
        Ok(())
    }

    async fn event(&mut self, e: Event) -> Result<&'static str, String> {
        // The signature last: it costs the most, and the rate limits are
        // what keeps someone from asking for many.
        let member = self.relay.policy.check_event(&e, self.authed.as_ref(), self.ip).await?;
        e.verify().map_err(|e| format!("invalid: {e}"))?;
        let stored = e.clone();
        let slots = if e.kind.as_u16() == DELETION { deleted_slots(&e)? } else { Vec::new() };
        let guest = (!member).then(|| Guest {
            members: self.relay.policy.members.all(),
            source: self.relay.sources.hash_one(net_key(self.ip)).cast_signed(),
        });
        let saved = self.db(move |s| s.save(&stored, &slots, guest.as_ref())).await;
        match saved {
            Ok(Saved::New) => {
                let json = e.as_json();
                let _ = self.relay.live.send(Arc::new(Live { event: e, json }));
                Ok("")
            }
            Ok(Saved::Duplicate) => Ok("duplicate: already have this event"),
            Ok(Saved::Superseded) => Ok("duplicate: have a newer version"),
            Err(err) => {
                warn!("storing {}: {err}", e.id);
                Err("error: could not store the event".into())
            }
        }
    }

    async fn req(&mut self, sub: String, mut filters: Vec<Filter>, size: usize) -> Result<(), Closed> {
        let size = size + filters.iter().map(|f| FILTER_BYTES + VALUE_BYTES * values(f)).sum::<usize>();
        if let Err(why) = self.check_req(&filters, size).await {
            drop(filters);
            return self.refuse(json!(["CLOSED", sub, why]), &why).await;
        }
        let prefix = format!("[\"EVENT\",{},", Value::from(sub.as_str()));
        filters = filters.into_iter().map(narrow).filter(|f| !matches_nothing(f)).collect();
        for f in &filters {
            let private = f.kinds.iter().flatten().any(|k| members_only(k.as_u16()));
            let (q, limit) = (f.clone(), f.limit.unwrap_or(MAX_LIMIT).min(MAX_LIMIT));
            if private && !self.member() {
                return self.ended(&sub).await;
            }
            let mut found = match self.db(move |s| s.find(&q, limit)).await {
                Ok(found) => found,
                Err(e) => return self.failed(&sub, &e).await,
            };
            while !found.is_empty() {
                // Removed while this goes out, which can take a while.
                if private && !self.member() {
                    return self.ended(&sub).await;
                }
                let before = prefix.clone();
                let page = self.db(move |s| {
                    let page = s.page(&found, &before, "]")?;
                    Ok((found.split_off(page.covers), page))
                });
                let page = match page.await {
                    Ok((rest, page)) => {
                        found = rest;
                        page
                    }
                    Err(e) => return self.failed(&sub, &e).await,
                };
                let (mut text, mut start) = (Bytes::from(page.text), 0);
                for end in page.ends {
                    let one = text.split_to(end - start);
                    start = end;
                    in_time(self.ws.feed(Message::Text(one.try_into().expect("cut between events")))).await?;
                }
            }
        }
        self.send(json!(["EOSE", sub])).await?;
        // Events stored since are still queued for `deliver`.
        self.subs.insert(sub, Sub { filters, size });
        Ok(())
    }

    async fn ended(&mut self, sub: &str) -> Result<(), Closed> {
        self.send(json!(["CLOSED", sub, NO_LONGER])).await
    }

    async fn failed(&mut self, sub: &str, e: &anyhow::Error) -> Result<(), Closed> {
        warn!("query: {e}");
        self.send(json!(["CLOSED", sub, "error: could not read the events"])).await
    }

    async fn check_req(&mut self, filters: &[Filter], size: usize) -> Result<(), String> {
        check_shape(filters)?;
        let Some(pk) = self.authed else { return Err(AUTH_REQUIRED.into()) };
        let held = self.subs.values().map(|s| s.size).sum::<usize>() + size;
        if self.subs.len() >= MAX_SUBS || held > MAX_SUBS_SIZE {
            return Err(TOO_MUCH.into());
        }
        let named = filters.iter().map(values).sum::<usize>();
        if (self.subs.len() >= JOINER_MAX_SUBS || held > JOINER_MAX_SUBS_SIZE || named > JOINER_MAX_VALUES)
            && !self.relay.policy.member_now(&pk).await
        {
            return Err(TOO_MUCH.into());
        }
        for f in filters {
            self.relay.policy.check_filter(f, self.authed.as_ref(), self.ip).await?;
        }
        Ok(())
    }

    async fn deliver(&mut self, live: &Live) -> Result<(), Closed> {
        let Some(to) = self.authed else { return Ok(()) };
        if !self.relay.policy.may_deliver(live.event.kind.as_u16(), &to) {
            return Ok(());
        }
        let wants = |f: &Filter| f.match_event(&live.event, MatchEventOptions::new());
        let subs: Vec<String> = self
            .subs
            .iter()
            .filter(|(_, s)| s.filters.iter().any(wants))
            .map(|(id, _)| Value::from(id.as_str()).to_string())
            .collect();
        for sub in subs {
            in_time(self.ws.send(Message::text(format!("[\"EVENT\",{sub},{}]", live.json)))).await?;
        }
        Ok(())
    }

    fn forget_neg(&mut self, sub: &str) {
        self.negs.remove(sub);
        self.early.retain(|e| e.sub != sub);
    }

    /// Before the login it waits for that, for a moment: clients send both at
    /// once.
    async fn on_neg_open(&mut self, sub: String, filter: Filter, message: String) -> Result<(), Closed> {
        self.forget_neg(&sub);
        if self.authed.is_none() && self.early.len() < MAX_NEG && check_shape(std::slice::from_ref(&filter)).is_ok() {
            let until = Instant::now() + LOGIN_WAIT;
            self.early.push(Early { sub, filter, message, until });
            return self.send(json!(["AUTH", self.challenge])).await;
        }
        self.answer_neg_open(sub, &filter, &message).await
    }

    async fn answer_neg_open(&mut self, sub: String, f: &Filter, message: &str) -> Result<(), Closed> {
        match self.neg_open(&sub, f, message).await {
            Ok(answer) => self.send(json!(["NEG-MSG", sub, answer])).await,
            Err(why) => self.refuse(json!(["NEG-ERR", sub, why]), &why).await,
        }
    }

    /// NIP-77, under the same checks as a query. A set past the cap is
    /// refused, not cut short: the client would take the rest as reconciled.
    async fn neg_open(&mut self, sub: &str, f: &Filter, message: &str) -> Result<String, String> {
        check_shape(std::slice::from_ref(f))?;
        self.negs.retain(|_, n| n.used.elapsed() < NEG_IDLE);
        if self.negs.len() >= MAX_NEG {
            return Err("blocked: too many open reconciliations".into());
        }
        self.relay.policy.check_filter(f, self.authed.as_ref(), self.ip).await?;
        if values(f) > JOINER_MAX_VALUES && !self.member() {
            return Err(TOO_MUCH.into());
        }
        let message = hex::decode(message).map_err(|_| "invalid: the message is not hex")?;
        let q = narrow(f.clone());
        let found = self.db(move |s| s.find(&q, q.limit.unwrap_or(usize::MAX).min(MAX_LIMIT + 1))).await;
        let found = found.map_err(|e| {
            warn!("query: {e}");
            "error: could not read the events"
        })?;
        if found.len() > MAX_LIMIT {
            return Err("blocked: too many results, use a narrower time window".into());
        }
        let bad = |e: negentropy::Error| format!("error: {e}");
        let mut set = NegentropyStorageVector::with_capacity(found.len());
        for e in found {
            set.insert(e.at, Id::from_byte_array(e.id)).map_err(bad)?;
        }
        set.seal().map_err(bad)?;
        let mut neg = Negentropy::owned(set, NEG_FRAME).map_err(bad)?;
        let answer = neg.reconcile(&message).map_err(bad)?;
        let members_only = f.kinds.iter().flatten().any(|k| members_only(k.as_u16()));
        self.negs.insert(sub.into(), Reconciliation { neg, members_only, used: Instant::now() });
        Ok(hex::encode(answer))
    }

    fn neg_msg(&mut self, sub: &str, message: &str) -> Result<String, String> {
        let n = self.negs.get_mut(sub).ok_or("closed: no such reconciliation")?;
        if n.members_only && !self.authed.is_some_and(|pk| self.relay.policy.members.has(&pk)) {
            return Err(NO_LONGER.into());
        }
        n.used = Instant::now();
        let message = hex::decode(message).map_err(|_| "invalid: the message is not hex")?;
        n.neg.reconcile(&message).map(hex::encode).map_err(|e| format!("error: {e}"))
    }
}

/// How many ids, authors, kinds and tag values a filter names.
fn values(f: &Filter) -> usize {
    f.ids.as_ref().map_or(0, BTreeSet::len)
        + f.authors.as_ref().map_or(0, BTreeSet::len)
        + f.kinds.as_ref().map_or(0, BTreeSet::len)
        + f.generic_tags.values().map(BTreeSet::len).sum::<usize>()
}

fn check_shape(filters: &[Filter]) -> Result<(), String> {
    if filters.len() > MAX_FILTERS {
        return Err(format!("invalid: at most {MAX_FILTERS} filters"));
    }
    if filters.iter().any(|f| values(f) > MAX_VALUES) {
        return Err(format!("invalid: at most {MAX_VALUES} values in a filter"));
    }
    Ok(())
}

/// The same relay, give or take case in the host, a default port and a
/// trailing slash.
fn same_url(a: &str, b: &str) -> bool {
    match (RelayUrl::parse(a), RelayUrl::parse(b)) {
        (Ok(a), Ok(b)) => a.as_str_without_trailing_slash() == b.as_str_without_trailing_slash(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_compare_as_addresses() {
        assert!(same_url("wss://Relay.Example.com/", "wss://relay.example.com"));
        assert!(same_url("wss://relay.example.com:443", "wss://relay.example.com"));
        assert!(same_url("wss://relay.example.com/x/", "wss://relay.example.com/x"));
        for other in ["ws://relay.example.com", "wss://relay.example.com/x", "wss://relay.example.com.evil", ""] {
            assert!(!same_url(other, "wss://relay.example.com"), "{other}");
        }
    }
}
