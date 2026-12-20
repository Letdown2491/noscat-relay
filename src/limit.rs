//! Rate limits, and the client address they count against.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use ipnet::IpNet;

use crate::lock;

/// A token bucket per key: `limit` per `window`, all of it at once if saved
/// up.
///
/// Keys live in two generations. When the newer holds half of `max_keys`, or
/// has aged two windows (an idle key has all its tokens back by then), the
/// older is dropped. Keys can be made up (spoofed UDP sources, fresh Nostr
/// keys) and memory cannot, and refusing every new key at the bound would
/// let a flood of made up ones lock out real newcomers.
pub struct RateLimiter {
    burst: f64,
    per_sec: f64,
    window: Duration,
    half: usize,
    state: Mutex<State>,
}

struct State {
    new: HashMap<String, Bucket>,
    old: HashMap<String, Bucket>,
    since: Instant,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration, max_keys: usize) -> Self {
        Self {
            burst: f64::from(limit),
            per_sec: f64::from(limit) / window.as_secs_f64(),
            window,
            half: (max_keys / 2).max(1),
            state: Mutex::new(State { new: HashMap::new(), old: HashMap::new(), since: Instant::now() }),
        }
    }

    pub fn per_minute(limit: u32, max_keys: usize) -> Self {
        Self::new(limit, Duration::from_secs(60), max_keys)
    }

    pub fn allow(&self, key: &str) -> bool {
        self.allow_at(key, Instant::now())
    }

    /// Something that counts as `n`.
    pub fn allow_many(&self, key: &str, n: u32) -> bool {
        self.take(key, n, Instant::now())
    }

    fn allow_at(&self, key: &str, now: Instant) -> bool {
        self.take(key, 1, now)
    }

    fn take(&self, key: &str, n: u32, now: Instant) -> bool {
        let mut s = lock(&self.state);
        if !s.new.contains_key(key) {
            if s.new.len() >= self.half || now.duration_since(s.since) >= self.window * 2 {
                s.old = std::mem::take(&mut s.new);
                s.since = now;
            }
            let b = s.old.remove(key).unwrap_or(Bucket { tokens: self.burst, at: now });
            s.new.insert(key.to_string(), b);
        }
        let b = s.new.get_mut(key).expect("just inserted");
        let refill = now.duration_since(b.at).as_secs_f64() * self.per_sec;
        b.tokens = (b.tokens + refill).min(self.burst);
        b.at = now;
        if b.tokens < f64::from(n) {
            return false;
        }
        b.tokens -= f64::from(n);
        true
    }

    #[cfg(test)]
    pub(crate) fn tracks(&self, key: &str) -> bool {
        let s = self.state.lock().unwrap();
        s.new.contains_key(key) || s.old.contains_key(key)
    }
}

/// The limit key for an address: IPv6 by its /64, since one host commonly
/// holds a whole one and could rotate through it past any limit.
pub fn ip_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("{}/64", Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
    }
}

/// The network an address belongs to, as far as one party commonly holds it: a
/// free IPv6 /48 has 65536 of those /64s.
pub fn net_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("{}/48", Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 80))),
    }
}

/// The address a connection's limits count against. From a reverse proxy
/// (on loopback, or in `TRUSTED_PROXIES`) it is the last `X-Forwarded-For`
/// entry, the one the proxy added; earlier entries are whatever the client
/// sent. Any other connection is its own address, whatever its headers say.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let peer = peer.to_canonical();
    if !peer.is_loopback() && !trusted.iter().any(|n| n.contains(&peer)) {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok()?.rsplit(',').next()?.trim().parse::<IpAddr>().ok())
        .map_or(peer, |ip| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_empties_and_refills() {
        let l = RateLimiter::per_minute(2, 100);
        let t = Instant::now();
        assert!(l.allow_at("a", t) && l.allow_at("a", t));
        assert!(!l.allow_at("a", t));
        assert!(l.allow_at("b", t));
        assert!(!l.allow_at("a", t + Duration::from_secs(29)));
        assert!(l.allow_at("a", t + Duration::from_secs(31)));
        // A new generation does not hand a busy key a full bucket.
        let late = t + Duration::from_secs(125);
        assert!(l.allow_at("c", late) && l.allow_at("a", late) && l.allow_at("a", late));
        assert!(!l.allow_at("a", late));
    }

    #[test]
    fn keys_are_bounded_and_newcomers_get_in() {
        let l = RateLimiter::per_minute(1, 10);
        for i in 0..1000 {
            assert!(l.allow(&i.to_string()));
            let s = l.state.lock().unwrap();
            assert!(s.new.len() + s.old.len() <= 10);
        }
        assert!(!l.allow("999"), "the newcomer's limit does not hold");
    }

    #[test]
    fn ipv6_counts_by_its_64() {
        let key = |s: &str| ip_key(s.parse().unwrap());
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:3::1"), key("2001:db8:1:2::1"));
        assert_eq!(key("::ffff:1.2.3.4"), "1.2.3.4");
        let net = |s: &str| net_key(s.parse().unwrap());
        assert_eq!(net("2001:db8:1:2::1"), net("2001:db8:1:ffff::9"));
        assert_ne!(net("2001:db8:1::1"), net("2001:db8:2::1"));
    }

    #[test]
    fn only_a_trusted_proxy_names_the_client() {
        let trusted: Vec<IpNet> = vec!["172.16.0.0/12".parse().unwrap()];
        let ip = |peer: &str, xff: &[&str]| {
            let mut h = HeaderMap::new();
            for v in xff {
                h.append("x-forwarded-for", v.parse().unwrap());
            }
            client_ip(peer.parse().unwrap(), &h, &trusted).to_string()
        };
        assert_eq!(ip("127.0.0.1", &["6.6.6.6, 1.2.3.4"]), "1.2.3.4");
        assert_eq!(ip("127.0.0.1", &["6.6.6.6", "1.2.3.4"]), "1.2.3.4");
        assert_eq!(ip("::1", &["2001:db8::1"]), "2001:db8::1");
        assert_eq!(ip("127.0.0.1", &[]), "127.0.0.1");
        assert_eq!(ip("127.0.0.1", &["junk"]), "127.0.0.1");
        assert_eq!(ip("9.9.9.9", &["1.2.3.4"]), "9.9.9.9");
        assert_eq!(ip("::ffff:172.17.0.1", &["1.2.3.4"]), "1.2.3.4");
        assert_eq!(ip("10.0.0.8", &["1.2.3.4"]), "10.0.0.8");
    }
}
