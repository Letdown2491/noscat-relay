//! What the relay accepts, and who may read it.
//!
//! Everything needs a login (NIP-42). Members use every kind Noscat does. A
//! device that is not a member yet may publish its own key package and relay
//! lists and send gift wraps, and read gift wraps addressed to it and relay
//! lists, so it can join through this relay alone.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use nostr::prelude::*;

use crate::config::Config;
use crate::limit::{RateLimiter, ip_key, net_key};
use crate::members::Members;

/// A device's MLS key package, signed by the device.
pub const KEY_PACKAGE: u16 = 30443;
/// Where a device receives gift wraps, signed by the device.
pub const INBOX: u16 = 10050;
/// A device's relay list, signed by the device.
pub const RELAY_LIST: u16 = 10002;
/// A gift wrap (NIP-59: Welcome, join request), signed by a random key.
pub const GIFT_WRAP: u16 = 1059;
/// A group message (commit, advert), signed by a random key.
pub const GROUP: u16 = 445;
/// A deletion request (NIP-09), only for the author's own key packages: a
/// device deletes its used one after it joins. Never served back.
pub const DELETION: u16 = 5;

/// How far NIP-59 lets a gift wrap be backdated.
const BACKDATE_SECS: u64 = 48 * 3600;
/// A key package, relay list or join request is a few KB; a member's Welcome
/// gets the full `max_content`. Counted as JSON, the form it is stored in.
const JOINER_MAX: usize = 48 << 10;
/// Tags in what a key that is not a member publishes.
const JOINER_MAX_TAGS: usize = 50;
/// What a whole IPv6 /48 may do, in times what one address may.
const NET_SHARE: u32 = 10;
/// Noscat's events have a few tags each. Every tag takes room in the index.
const MAX_TAGS: usize = 1000;
/// What an event may take besides the largest content.
pub const ROOM_FOR_TAGS: usize = 16 << 10;
/// A device deletes the one key package it joined with.
const MAX_DELETION_TAGS: usize = 8;

/// Queries (REQ filters and NEG-OPENs) per minute and key. A member back
/// after weeks reconciles in many windows and fetches in batches.
const MEMBER_READS: u32 = 1200;
const JOINER_READS: u32 = 60;
/// Reloads of the member list one unknown key can cause per minute.
const MISS_RELOADS: u32 = 2;
/// Keys tracked at most by each limit.
const MAX_KEYS: usize = 100_000;

pub const AUTH_REQUIRED: &str = "auth-required: log in with your device key";
/// What a device that is not a member is told about group messages.
pub const NOT_A_MEMBER: &str = "restricted: group messages are for mesh members only";
const OWN_PACKAGES: &str = "restricted: delete only your own key packages, by coordinate";

pub type Verdict = Result<(), String>;

/// The limits of keys that are not members, by key, address and network.
struct Joiners {
    each: RateLimiter,
    net: RateLimiter,
}

impl Joiners {
    fn per_minute(limit: u32) -> Self {
        Self {
            each: RateLimiter::per_minute(limit, MAX_KEYS),
            net: RateLimiter::per_minute(limit.saturating_mul(NET_SHARE), MAX_KEYS),
        }
    }

    /// The address first: fresh keys must not each get a fresh budget, nor
    /// fill the limiter, once their address is over its limit.
    fn allow(&self, pk: &PublicKey, ip: IpAddr) -> bool {
        self.net.allow(&net_key(ip)) && self.each.allow(&format!("ip:{}", ip_key(ip))) && self.each.allow(&pk.to_hex())
    }
}

pub struct Policy {
    pub members: Arc<Members>,
    groups: HashSet<String>,
    window_secs: u64,
    max_content: usize,
    member_writes: RateLimiter,
    member_kb: Option<RateLimiter>,
    joiner_writes: Joiners,
    member_reads: RateLimiter,
    joiner_reads: Joiners,
    misses: RateLimiter,
}

/// The filter without the kinds this relay does not carry. Asking for
/// thousands of them would have the database look for each.
pub fn narrow(mut f: Filter) -> Filter {
    if let Some(kinds) = &mut f.kinds {
        kinds.retain(|k| is_noscat(k.as_u16()));
    }
    f
}

/// Kinds that may be in the store.
pub fn is_stored(kind: u16) -> bool {
    is_noscat(kind) || kind == DELETION
}

fn is_noscat(kind: u16) -> bool {
    matches!(kind, KEY_PACKAGE | INBOX | RELAY_LIST | GIFT_WRAP | GROUP)
}

/// About what storing an event takes: its JSON, and its tags again in the
/// index.
pub fn stored_size(e: &Event) -> usize {
    const FIXED: usize = 512;
    let tags: usize = e.tags.iter().flat_map(|t| t.as_slice()).map(|v| v.len() + 16).sum();
    FIXED + e.content.len() + 2 * tags
}

/// The value of the first tag of this name.
pub fn tag_value<'a>(e: &'a Event, name: &'a str) -> Option<&'a str> {
    tag_values(e, name).next()
}

/// When it expires (NIP-40), if it does.
pub fn expires(e: &Event) -> Option<u64> {
    tag_value(e, "expiration")?.parse().ok()
}

fn tag_values<'a>(e: &'a Event, name: &'a str) -> impl Iterator<Item = &'a str> {
    e.tags.iter().map(Tag::as_slice).filter(move |t| t.len() >= 2 && t[0] == name).map(|t| t[1].as_str())
}

/// The slots (`d` tags) of the author's own key packages that a deletion
/// names, or why it is refused.
pub fn deleted_slots(e: &Event) -> Result<Vec<String>, String> {
    if e.tags.len() > MAX_DELETION_TAGS {
        return Err(format!("invalid: a deletion request may have at most {MAX_DELETION_TAGS} tags"));
    }
    let prefix = format!("{KEY_PACKAGE}:{}:", e.pubkey.to_hex());
    let mut slots = Vec::new();
    for t in e.tags.iter().map(Tag::as_slice).filter(|t| t.len() >= 2) {
        match (t[0].as_str(), t[1].as_str()) {
            ("a", v) => match v.strip_prefix(&prefix) {
                Some(slot) if !slot.is_empty() => slots.push(slot.to_string()),
                _ => return Err(OWN_PACKAGES.into()),
            },
            ("k", "30443") => {}
            _ => return Err(OWN_PACKAGES.into()),
        }
    }
    if slots.is_empty() {
        return Err("invalid: a deletion request must name a key package".into());
    }
    Ok(slots)
}

impl Policy {
    pub fn new(c: &Config, members: Arc<Members>) -> Self {
        Self {
            members,
            groups: c.groups.clone(),
            window_secs: c.window_secs,
            max_content: c.max_content,
            member_writes: RateLimiter::per_minute(c.member_rate, MAX_KEYS),
            member_kb: (c.member_kb_per_hour > 0)
                .then(|| RateLimiter::new(c.member_kb_per_hour, Duration::from_secs(3600), MAX_KEYS)),
            joiner_writes: Joiners::per_minute(c.join_rate),
            member_reads: RateLimiter::per_minute(MEMBER_READS, MAX_KEYS),
            joiner_reads: Joiners::per_minute(JOINER_READS),
            misses: RateLimiter::per_minute(MISS_RELOADS, MAX_KEYS),
        }
    }

    /// Is it a member, after a fresh look at the list if need be? It may
    /// have joined since the last refresh.
    pub async fn member_now(&self, pk: &PublicKey) -> bool {
        if self.members.has(pk) {
            return true;
        }
        if !self.misses.allow(&pk.to_hex()) {
            return false;
        }
        self.members.reload(pk).await;
        self.members.has(pk)
    }

    /// Whether to store an event, provided its id and signature are right:
    /// checking those costs more than all of this. Says whether it comes
    /// from a member.
    pub async fn check_event(&self, e: &Event, authed: Option<&PublicKey>, ip: IpAddr) -> Result<bool, String> {
        self.check_event_at(e, authed, ip, Timestamp::now().as_secs()).await
    }

    async fn check_event_at(
        &self,
        e: &Event,
        authed: Option<&PublicKey>,
        ip: IpAddr,
        now: u64,
    ) -> Result<bool, String> {
        let kind = e.kind.as_u16();
        if !is_stored(kind) {
            return Err("blocked: this relay only carries noscat events".into());
        }
        let authed = authed.ok_or(AUTH_REQUIRED)?;
        if kind == DELETION {
            deleted_slots(e)?;
        }
        if e.content.len() > self.max_content {
            return Err(format!("invalid: content larger than {} bytes", self.max_content));
        }
        if e.tags.len() > MAX_TAGS {
            return Err(format!("invalid: more than {MAX_TAGS} tags"));
        }
        let at = e.created_at.as_secs();
        let back = self.window_secs + if kind == GIFT_WRAP { BACKDATE_SECS } else { 0 };
        if at < now.saturating_sub(back) || at > now.saturating_add(self.window_secs) {
            return Err("invalid: created_at is outside the accepted time window".into());
        }
        if expires(e).is_some_and(|t| t <= now) {
            return Err("invalid: expired".into());
        }
        if !matches!(kind, GIFT_WRAP | GROUP) && e.pubkey != *authed {
            return Err("restricted: publish only your own key package and relay lists".into());
        }
        // NIP-70.
        if e.is_protected() && e.pubkey != *authed {
            return Err("blocked: a protected event is published by its author".into());
        }
        let mut member = match kind {
            // To nobody it would sit here unread; to many is not NIP-59.
            GIFT_WRAP if tag_values(e, "p").count() != 1 => {
                return Err("invalid: a gift wrap needs exactly one p tag".into());
            }
            GROUP => {
                if !self.member_now(authed).await {
                    return Err(NOT_A_MEMBER.into());
                }
                let h = tag_value(e, "h").ok_or("invalid: group message without an h tag")?;
                if !self.groups.is_empty() && !self.groups.contains(h) {
                    return Err("restricted: not a group this relay serves".into());
                }
                true
            }
            _ => self.members.has(authed),
        };
        if !member && (e.tags.len() > JOINER_MAX_TAGS || e.as_json().len() > JOINER_MAX) {
            // Or it joined since the last look, and this is its Welcome for
            // the next one.
            member = self.member_now(authed).await;
            if !member {
                return Err(format!(
                    "invalid: larger than {JOINER_MAX} bytes or {JOINER_MAX_TAGS} tags (until this device is a mesh member)"
                ));
            }
        }
        let allowed = if member {
            let key = authed.to_hex();
            let kb = || u32::try_from(stored_size(e).div_ceil(1024)).unwrap_or(u32::MAX);
            self.member_writes.allow(&key) && self.member_kb.as_ref().is_none_or(|l| l.allow_many(&key, kb()))
        } else {
            self.joiner_writes.allow(authed, ip)
        };
        if allowed { Ok(member) } else { Err("rate-limited: slow down".into()) }
    }

    /// Whether to answer one filter. It must name its kinds and be scoped:
    /// group messages by `#h`, gift wraps by `#p` (the reader's own key
    /// only), what devices sign by author.
    pub async fn check_filter(&self, f: &Filter, authed: Option<&PublicKey>, ip: IpAddr) -> Verdict {
        let authed = authed.ok_or(AUTH_REQUIRED)?;
        let kinds = f.kinds.as_ref().filter(|k| !k.is_empty()).ok_or("blocked: queries must name their kinds")?;
        if kinds.iter().any(|k| k.as_u16() == DELETION) {
            return Err("blocked: deletion requests are not served".into());
        }
        let allowed = if self.members.has(authed) {
            self.member_reads.allow(&authed.to_hex())
        } else {
            self.joiner_reads.allow(authed, ip)
        };
        if !allowed {
            return Err("rate-limited: too many queries".into());
        }
        let tag = |name: char| {
            let t = SingleLetterTag::from_char(name).expect("a letter");
            f.generic_tags.get(&t).filter(|v| !v.is_empty())
        };
        for kind in kinds {
            match kind.as_u16() {
                GROUP => {
                    if !self.member_now(authed).await {
                        return Err(NOT_A_MEMBER.into());
                    }
                    tag('h').ok_or("blocked: group message queries must be scoped by #h")?;
                }
                GIFT_WRAP => {
                    let own = authed.to_hex();
                    let p = tag('p').ok_or("blocked: gift wrap queries must be scoped by #p")?;
                    if p.iter().any(|v| *v != own) {
                        return Err("restricted: read only gift wraps addressed to you".into());
                    }
                }
                k @ (KEY_PACKAGE | INBOX | RELAY_LIST) => {
                    if k == KEY_PACKAGE && !self.member_now(authed).await {
                        return Err("restricted: key packages are for mesh members only".into());
                    }
                    if f.authors.as_ref().is_none_or(std::collections::BTreeSet::is_empty) {
                        return Err("blocked: queries must be scoped by authors".into());
                    }
                }
                // Matches nothing stored: an empty answer.
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether a subscription that matches may still have this event:
    /// membership can end while one is open.
    pub fn may_deliver(&self, kind: u16, to: &PublicKey) -> bool {
        !members_only(kind) || self.members.has(to)
    }
}

pub fn members_only(kind: u16) -> bool {
    matches!(kind, GROUP | KEY_PACKAGE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::MemberSource;

    const NOW: u64 = 1_800_000_000;
    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4));

    struct Test {
        p: Policy,
        member: Keys,
        joiner: Keys,
    }

    fn policy(env: &[(&str, &str)]) -> Test {
        let c = Config::from_lookup(|k| env.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).into())).unwrap();
        let members = Arc::new(Members::new(MemberSource::default()));
        let member = Keys::generate();
        members.set(HashSet::from([member.public_key()]));
        Test { p: Policy::new(&c, members), member, joiner: Keys::generate() }
    }

    fn ev(k: &Keys, kind: u16, age: i64, tags: &[[&str; 2]], content: &str) -> Event {
        EventBuilder::new(Kind::from(kind), content)
            .tags(tags.iter().map(|t| Tag::parse(*t).unwrap()))
            .custom_created_at(Timestamp::from(NOW.checked_add_signed(-age).unwrap()))
            .finalize(k)
            .unwrap()
    }

    #[tokio::test]
    async fn a_member_of_an_embedded_relay_has_a_budget_in_bytes_tags_included() {
        let mut c = Config::from_lookup(|_| None).unwrap();
        c.member_kb_per_hour = 100;
        let members = Arc::new(Members::new(MemberSource::default()));
        let (a, b) = (Keys::generate(), Keys::generate());
        members.set(HashSet::from([a.public_key(), b.public_key()]));
        let t = Test { p: Policy::new(&c, members), member: a, joiner: b };
        let long = "x".repeat(40 << 10);
        let heavy = ev(&Keys::generate(), GROUP, 0, &[["h", "aa"], ["x", &long]], "");
        assert!(t.event(&heavy, &t.member).await.is_ok());
        assert!(t.event(&heavy, &t.member).await.is_err());
        assert!(t.event(&heavy, &t.joiner).await.is_ok(), "each has its own");
    }

    impl Test {
        async fn event(&self, e: &Event, by: &Keys) -> Verdict {
            self.p.check_event_at(e, Some(&by.public_key()), IP, NOW).await.map(|_| ())
        }
    }

    /// A joiner's refused events must not let fresh keys grow the limiter.
    #[tokio::test]
    async fn the_address_counts_before_the_key() {
        let t = policy(&[("JOIN_RATE_PER_MINUTE", "2")]);
        let to = t.member.public_key().to_hex();
        let wrap = ev(&Keys::generate(), GIFT_WRAP, 0, &[["p", &to]], "");
        assert!(t.event(&wrap, &t.joiner).await.is_ok());
        assert!(t.event(&wrap, &t.joiner).await.is_ok());
        let fresh = Keys::generate();
        assert!(t.event(&wrap, &fresh).await.unwrap_err().starts_with("rate-limited:"));
        assert!(!t.p.joiner_writes.each.tracks(&fresh.public_key().to_hex()));
    }

    #[tokio::test]
    async fn times_and_sizes_at_their_edges() {
        let t = policy(&[]);
        let to = t.joiner.public_key().to_hex();
        let r = Keys::generate();
        for (kind, age, ok) in [
            (GROUP, 900, true),
            (GROUP, 901, false),
            (GROUP, -900, true),
            (GROUP, -901, false),
            (GIFT_WRAP, 48 * 3600 + 900, true),
            (GIFT_WRAP, 48 * 3600 + 901, false),
        ] {
            let e = ev(&r, kind, age, &[["h", "00"], ["p", &to]], "");
            assert_eq!(t.event(&e, &t.member).await.is_ok(), ok, "kind {kind}, age {age}");
        }
        let sized = |n: usize| ev(&r, GIFT_WRAP, 0, &[["p", &to]], &"x".repeat(n));
        let rest = sized(0).as_json().len();
        assert!(t.event(&sized(JOINER_MAX - rest), &t.joiner).await.is_ok());
        assert!(t.event(&sized(JOINER_MAX - rest + 1), &t.joiner).await.is_err());
        let tagged = |k: &Keys, n: usize| ev(k, RELAY_LIST, 0, &vec![["r", "wss://x"]; n], "");
        assert!(t.event(&tagged(&t.joiner, 50), &t.joiner).await.is_ok());
        assert!(t.event(&tagged(&t.joiner, 51), &t.joiner).await.is_err());
        assert!(t.event(&tagged(&t.member, 1000), &t.member).await.is_ok());
        assert!(t.event(&tagged(&t.member, 1001), &t.member).await.is_err());
        let expires = |at: u64| ev(&r, GROUP, 0, &[["h", "00"], ["expiration", &at.to_string()]], "");
        assert!(t.event(&expires(NOW), &t.member).await.is_err());
        assert!(t.event(&expires(NOW + 1), &t.member).await.is_ok());
        assert!(t.event(&sized(256 << 10), &t.member).await.is_ok());
        assert!(t.event(&sized((256 << 10) + 1), &t.member).await.is_err());
    }

    #[tokio::test]
    async fn a_protected_event_comes_from_its_author() {
        let t = policy(&[]);
        let tags = [vec!["h", "00"], vec!["-"]].map(|t| Tag::parse(t).unwrap());
        let e = EventBuilder::new(Kind::from(GROUP), "")
            .tags(tags)
            .custom_created_at(Timestamp::from(NOW))
            .finalize(&Keys::generate())
            .unwrap();
        assert!(t.event(&e, &t.member).await.unwrap_err().starts_with("blocked:"));
    }

    #[test]
    fn a_whole_ipv6_network_has_a_limit_too() {
        let j = Joiners::per_minute(2);
        let ok = (0..100u16).filter(|i| {
            let ip = std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, *i, 0, 0, 0, 1).into();
            j.allow(&Keys::generate().public_key(), ip)
        });
        assert_eq!(ok.count(), 20);
    }

    #[tokio::test]
    async fn one_key_causes_few_reloads() {
        let t = policy(&[]);
        let pk = t.joiner.public_key();
        for _ in 0..5 {
            assert!(!t.p.member_now(&pk).await);
        }
        assert!(!t.p.misses.allow(&pk.to_hex()));
    }
}
