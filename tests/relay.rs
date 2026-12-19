//! What the relay does, seen from outside. First written against the Go
//! relay (0.4.0), so it is also the record of what the port had to keep.

mod common;

use std::collections::HashSet;
use std::net::UdpSocket;
use std::time::Duration;

use common::*;
use nostr::prelude::*;
use serde_json::json;

fn by_h() -> serde_json::Value {
    json!({"kinds": [GROUP], "#h": [H]})
}

#[tokio::test]
async fn a_member_a_joiner_and_the_rules_between_them() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let mut relay = Relay::start(&[&m]).await;
    let mut member = relay.login(&m).await;
    let mut joiner = relay.login(&j).await;

    member.accepted(&group("advert")).await;
    joiner.refused(&group("intrusion"), "restricted:").await;
    joiner.accepted(&event(&j, KEY_PACKAGE, "kp", &[&["d", "0"]])).await;
    joiner.accepted(&wrap(&m, "join request")).await;
    member.accepted(&wrap(&j, "welcome")).await;
    member.refused(&event(&m, 1, "a note", &[]), "blocked:").await;

    assert_eq!(member.contents(by_h()).await, ["advert"]);
    joiner.denied(by_h(), "restricted:").await;
    assert_eq!(member.contents(json!({"kinds": [KEY_PACKAGE], "authors": [pk(&j)]})).await, ["kp"]);
    joiner.denied(json!({"kinds": [KEY_PACKAGE], "authors": [pk(&m)]}), "restricted:").await;
    assert_eq!(member.contents(json!({"kinds": [WRAP], "#p": [pk(&m)]})).await, ["join request"]);
    assert_eq!(joiner.contents(json!({"kinds": [WRAP], "#p": [pk(&j)]})).await, ["welcome"]);
    joiner.denied(json!({"kinds": [WRAP], "#p": [pk(&m)]}), "restricted:").await;
    joiner.denied(json!({"kinds": [WRAP], "#p": [pk(&j), pk(&m)]}), "restricted:").await;

    // Invited: it reads the group at once. Removed: an open subscription
    // goes quiet.
    relay.set_members(&[&m, &j]);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (sub, got) = joiner.subscribe(&[by_h()]).await.unwrap();
    assert_eq!(got.len(), 1);
    member.accepted(&group("live")).await;
    assert_eq!(joiner.live(&sub).await.unwrap()["content"], "live");
    relay.set_members(&[&m]);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    member.accepted(&group("after removal")).await;
    assert!(joiner.silent(&sub).await, "a removed member still receives");
    relay.down().await;
}

#[tokio::test]
async fn nothing_without_a_login() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.connect().await;
    c.refused(&event(&m, INBOX, "", &[]), "auth-required:").await;
    c.refused(&group("x"), "auth-required:").await;
    c.denied(by_h(), "auth-required:").await;
    c.denied(json!({"kinds": [WRAP], "#p": [pk(&m)]}), "auth-required:").await;
    assert!(c.reconcile(by_h()).await.unwrap_err().starts_with("auth-required:"));
}

#[tokio::test]
async fn a_login_names_this_relay_this_challenge_and_this_moment() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.connect().await;
    let ch = c.challenge().await;
    let url = relay.url();
    let bad = [
        event(&m, 22242, "", &[&["relay", "wss://other.example"], &["challenge", &ch]]),
        event(&m, 22242, "", &[&["relay", &url], &["challenge", "nope"]]),
        event(&m, 22243, "", &[&["relay", &url], &["challenge", &ch]]),
        event(&m, 22242, "", &[&["challenge", &ch]]),
        event_at(&m, 22242, "", &[&["relay", &url], &["challenge", &ch]], now() - 3600),
    ];
    for e in &bad {
        assert!(!c.auth_event(e).await.0, "accepted {}", e.as_json());
    }
    // Someone else's signature.
    let mut forged = serde_json::to_value(event(&m, 22242, "", &[&["relay", &url], &["challenge", &ch]])).unwrap();
    forged["pubkey"] = json!(pk(&Keys::generate()));
    c.send(json!(["AUTH", forged])).await;
    c.denied(by_h(), "auth-required:").await;
    // A trailing slash is the same relay.
    let slash = format!("{url}/");
    assert!(c.auth_event(&event(&m, 22242, "", &[&["relay", &slash], &["challenge", &ch]])).await.0);
    assert!(c.query(by_h()).await.is_ok());
}

/// `limit: 0` asks for live events only: the same checks apply.
#[tokio::test]
async fn limit_zero_is_no_way_around_the_rules() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let relay = Relay::start(&[&m]).await;
    let mut member = relay.login(&m).await;
    let mut spy = relay.connect().await;
    for f in
        [json!({"kinds": [WRAP], "limit": 0}), json!({"kinds": [INBOX, RELAY_LIST], "limit": 0}), json!({"limit": 0})]
    {
        let sub = spy.subscribe(std::slice::from_ref(&f)).await;
        member.accepted(&wrap(&j, "welcome")).await;
        member.accepted(&event(&m, INBOX, "", &[&["relay", "wss://x"]])).await;
        if let Ok((sub, _)) = sub {
            assert!(spy.silent(&sub).await, "{f}: delivered without a login");
        }
    }
    // For those allowed it works: nothing stored, then live.
    member.accepted(&group("stored")).await;
    let (sub, got) = member.subscribe(&[json!({"kinds": [GROUP], "#h": [H], "limit": 0})]).await.unwrap();
    assert!(got.is_empty());
    member.accepted(&group("live")).await;
    assert_eq!(member.live(&sub).await.unwrap()["content"], "live");
}

#[tokio::test]
async fn what_an_event_must_look_like() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let relay = Relay::with(&[&m], &[("MAX_CONTENT_KB", "64"), ("JOIN_RATE_PER_MINUTE", "100")]).await;
    let mut c = relay.login(&m).await;
    let r = Keys::generate();
    let day = 86400;
    c.refused(&event(&r, GROUP, "", &[]), "invalid:").await;
    c.refused(&event_at(&r, GROUP, "", &[&["h", H]], now() - 3600), "invalid:").await;
    c.refused(&event_at(&r, GROUP, "", &[&["h", H]], now() + 3600), "invalid:").await;
    c.accepted(&event_at(&r, WRAP, "", &[&["p", &pk(&j)]], now() - 2 * day + 60)).await;
    c.refused(&event_at(&r, WRAP, "", &[&["p", &pk(&j)]], now() - 3 * day), "invalid:").await;
    c.refused(&event(&r, WRAP, "", &[]), "invalid:").await;
    c.refused(&event(&r, WRAP, "", &[&["p", &pk(&j)], &["p", &pk(&m)]]), "invalid:").await;
    c.refused(&event(&r, RELAY_LIST, "", &[]), "restricted:").await;
    c.refused(&wrap(&j, &"x".repeat(65 << 10)), "invalid:").await;
    c.accepted(&wrap(&j, &"x".repeat(40 << 10))).await;
    let mut joiner = relay.login(&j).await;
    joiner.refused(&wrap(&m, &"x".repeat(48 << 10)), "invalid:").await;
    joiner.accepted(&wrap(&m, &"x".repeat(47 << 10))).await;
    // A changed event.
    let mut e = serde_json::to_value(group("real")).unwrap();
    e["content"] = json!("changed");
    let id = e["id"].as_str().unwrap().to_string();
    c.send(json!(["EVENT", e])).await;
    let ok = c.get(|v| v[0] == "OK" && v[1] == id.as_str()).await;
    assert_eq!(ok[2], false);
    // The same one again is fine, and stored once.
    let e = group("once");
    c.accepted(&e).await;
    c.accepted(&e).await;
    assert_eq!(c.contents(by_h()).await, ["once"]);
}

#[tokio::test]
async fn what_a_query_must_look_like() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.login(&m).await;
    c.denied(json!({"#h": [H]}), "blocked:").await;
    c.denied(json!({"kinds": [GROUP]}), "blocked:").await;
    c.denied(json!({"kinds": [GROUP], "#h": []}), "blocked:").await;
    c.denied(json!({"kinds": [WRAP]}), "blocked:").await;
    c.denied(json!({"kinds": [RELAY_LIST]}), "blocked:").await;
    c.denied(json!({"kinds": [DELETION], "authors": [pk(&m)]}), "blocked:").await;
    assert!(c.query(json!({"kinds": [1]})).await.unwrap().is_empty());
    // One bad filter refuses the whole REQ.
    assert!(c.subscribe(&[by_h(), json!({"kinds": [WRAP]})]).await.is_err());
    // COUNT is not served, and junk does not end the connection.
    c.send(json!(["COUNT", "c", by_h()])).await;
    c.get(|v| v[0] == "CLOSED" && v[1] == "c").await;
    c.send_text("junk".into()).await;
    c.get(|v| v[0] == "NOTICE").await;
    assert!(c.query(by_h()).await.is_ok());
}

#[tokio::test]
async fn filters_pick_the_right_events_newest_first() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.login(&m).await;
    let t = now() - 100;
    let mut ids = Vec::new();
    for i in 0..6u64 {
        let h = if i == 5 { "cc".repeat(32) } else { H.to_string() };
        let e = event_at(&Keys::generate(), GROUP, &i.to_string(), &[&["h", &h]], t + i);
        c.accepted(&e).await;
        ids.push(e.id.to_hex());
    }
    let f = |extra: serde_json::Value| {
        let mut f = by_h();
        f.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        f
    };
    assert_eq!(c.contents(by_h()).await, ["4", "3", "2", "1", "0"]);
    assert_eq!(c.contents(f(json!({"limit": 2}))).await, ["4", "3"]);
    assert_eq!(c.contents(f(json!({"since": t + 1, "until": t + 3}))).await, ["3", "2", "1"]);
    assert_eq!(c.contents(f(json!({"#h": [H, "cc".repeat(32)], "limit": 2}))).await, ["5", "4"]);
    let mut by_id = c.contents(f(json!({"ids": [ids[1], ids[3], ids[5]]}))).await;
    by_id.sort();
    assert_eq!(by_id, ["1", "3"]);
}

#[tokio::test]
async fn replaceable_events_keep_the_newest() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.login(&m).await;
    let t = now() - 60;
    for (at, text) in [(t, "old"), (t + 10, "new"), (t + 5, "late")] {
        c.publish(&event_at(&m, RELAY_LIST, text, &[], at)).await;
        c.publish(&event_at(&m, KEY_PACKAGE, text, &[&["d", "a"]], at)).await;
    }
    c.accepted(&event_at(&m, KEY_PACKAGE, "other slot", &[&["d", "b"]], t)).await;
    assert_eq!(c.contents(json!({"kinds": [RELAY_LIST], "authors": [pk(&m)]})).await, ["new"]);
    assert_eq!(c.contents(json!({"kinds": [KEY_PACKAGE], "authors": [pk(&m)]})).await, ["new", "other slot"]);
    assert_eq!(c.contents(json!({"kinds": [KEY_PACKAGE], "authors": [pk(&m)], "#d": ["b"]})).await, ["other slot"]);
}

#[tokio::test]
async fn a_device_deletes_its_own_key_package_and_nothing_else() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.login(&m).await;
    let list = event(&m, RELAY_LIST, "list", &[]);
    let kp = event(&m, KEY_PACKAGE, "kp", &[&["d", "0"]]);
    c.accepted(&list).await;
    c.accepted(&kp).await;
    let both = json!({"kinds": [RELAY_LIST, KEY_PACKAGE], "authors": [pk(&m)]});
    let a = format!("{KEY_PACKAGE}:{}:0", pk(&m));
    let del = |k: &Keys, tags: &[&[&str]]| event(k, DELETION, "", tags);

    let mut anon = relay.connect().await;
    anon.refused(&del(&m, &[&["a", &a]]), "auth-required:").await;
    let mut other = relay.login(&j).await;
    other.refused(&del(&j, &[&["a", &a]]), "restricted:").await;
    other.refused(&del(&m, &[&["a", &a]]), "restricted:").await;
    c.refused(&del(&m, &[&["e", &list.id.to_hex()]]), "restricted:").await;
    c.refused(&del(&m, &[&["a", &format!("{RELAY_LIST}:{}:", pk(&m))]]), "restricted:").await;
    c.refused(&del(&m, &[]), "invalid:").await;
    let many: Vec<&[&str]> = vec![&["k", "30443"]; 9];
    c.refused(&del(&m, &many), "invalid:").await;
    assert_eq!(c.query(both.clone()).await.unwrap().len(), 2);

    c.accepted(&del(&m, &[&["a", &a], &["k", "30443"]])).await;
    assert_eq!(c.contents(both).await, ["list"]);
    // The slot can be used again.
    c.accepted(&event_at(&m, KEY_PACKAGE, "next", &[&["d", "0"]], now() + 1)).await;
    assert_eq!(c.contents(json!({"kinds": [KEY_PACKAGE], "authors": [pk(&m)]})).await, ["next"]);
}

#[tokio::test]
async fn negentropy_under_the_same_rules() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let relay = Relay::with(&[&m], &[("MEMBER_RATE_PER_MINUTE", "10000")]).await;
    let mut c = relay.login(&m).await;
    let mut want = Vec::new();
    for i in 0..300 {
        let e = group(&i.to_string());
        c.accepted(&e).await;
        want.push(e.id.to_hex());
    }
    want.sort();
    let mut got = c.reconcile(by_h()).await.unwrap();
    got.sort();
    assert_eq!(got, want);
    assert!(c.reconcile(json!({"kinds": [GROUP]})).await.is_err());
    let mut joiner = relay.login(&j).await;
    assert!(joiner.reconcile(by_h()).await.unwrap_err().starts_with("restricted:"));
}

/// Devices ask to reconcile as they connect, before the login is through.
#[tokio::test]
async fn a_reconciliation_waits_for_the_login() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    relay.login(&m).await.accepted(&group("x")).await;
    let open = |id: &str| json!(["NEG-OPEN", id, by_h(), "6100000200"]);
    let mut c = relay.connect().await;
    c.send(open("a")).await;
    c.send(open("b")).await;
    c.send(json!(["NEG-CLOSE", "b"])).await;
    c.auth(&m).await;
    let a = c.get(|v| v[0].as_str().unwrap().starts_with("NEG")).await;
    assert_eq!((&a[0], &a[1]), (&json!("NEG-MSG"), &json!("a")));
    assert!(c.find(Duration::from_millis(300), |v| v[1] == "b").await.is_none());
    // Without a login it is refused, before the client takes the silence
    // for a relay without NIP-77.
    let mut c = relay.connect().await;
    c.send(open("a")).await;
    let a = c.find(Duration::from_secs(5), |v| v[0] == "NEG-ERR").await.expect("no answer");
    assert!(a[2].as_str().unwrap().starts_with("auth-required:"));
}

#[tokio::test]
async fn limits_hold_by_key_and_by_address() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let relay = Relay::with(&[&m], &[("JOIN_RATE_PER_MINUTE", "3"), ("MEMBER_RATE_PER_MINUTE", "5")]).await;
    let mut c = relay.login_from(&j, Some("1.2.3.4")).await;
    for _ in 0..3 {
        c.accepted(&wrap(&m, "")).await;
    }
    c.refused(&wrap(&m, ""), "rate-limited:").await;
    // A fresh key at the same address, then at another.
    let k = Keys::generate();
    relay.login_from(&k, Some("1.2.3.4")).await.refused(&wrap(&m, ""), "rate-limited:").await;
    relay.login_from(&k, Some("1.2.3.5")).await.accepted(&wrap(&m, "")).await;
    let mut c = relay.login(&m).await;
    for _ in 0..5 {
        c.accepted(&group("")).await;
    }
    c.refused(&group(""), "rate-limited:").await;
    // Queries: 60 a minute for a key that is not a member.
    let mut c = relay.login_from(&Keys::generate(), Some("5.5.5.5")).await;
    let f = json!({"kinds": [INBOX], "authors": [pk(&m)]});
    let mut refused = 0;
    for _ in 0..70 {
        refused += usize::from(c.query(f.clone()).await.is_err());
    }
    assert!((5..=11).contains(&refused), "{refused}");
}

#[tokio::test]
async fn only_the_groups_it_serves() {
    let m = Keys::generate();
    let relay = Relay::with(&[&m], &[("GROUPS", &format!(" {} ,", H.to_uppercase()))]).await;
    let mut c = relay.login(&m).await;
    c.accepted(&group("ours")).await;
    c.refused(&event(&Keys::generate(), GROUP, "", &[&["h", "11"]]), "restricted:").await;
}

/// Events outlive a restart; old ones go, members' own lists stay.
#[tokio::test]
async fn a_restart_keeps_events_and_prunes_old_ones() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let mut relay = Relay::with(&[&m], &[("ACCEPT_WINDOW_IN_MINUTES", "100000")]).await;
    let mut c = relay.login(&m).await;
    let old = now() - 40 * 86400;
    c.accepted(&group("fresh")).await;
    c.accepted(&event_at(&Keys::generate(), GROUP, "old", &[&["h", H]], old)).await;
    c.accepted(&event_at(&Keys::generate(), WRAP, "old", &[&["p", &pk(&m)]], old)).await;
    c.accepted(&event_at(&m, RELAY_LIST, "kept", &[], old)).await;
    let mut joiner = relay.login(&j).await;
    joiner.accepted(&event_at(&j, RELAY_LIST, "stranger", &[], old)).await;
    assert_eq!(c.contents(by_h()).await.len(), 2);
    relay.down().await;
    relay.up().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut c = relay.login(&m).await;
    assert_eq!(c.contents(by_h()).await, ["fresh"]);
    assert!(c.contents(json!({"kinds": [WRAP], "#p": [pk(&m)]})).await.is_empty());
    assert_eq!(c.contents(json!({"kinds": [RELAY_LIST], "authors": [pk(&m), pk(&j)]})).await, ["kept"]);
}

/// At boot Noscat may be waiting for this relay: the last list serves until
/// the source answers.
#[tokio::test]
async fn the_last_member_list_serves_until_the_source_answers() {
    let m = Keys::generate();
    let mut relay = Relay::start(&[&m]).await;
    relay.down().await;
    std::fs::remove_file(relay.members_file()).unwrap();
    relay.up().await;
    assert!(relay.login(&m).await.query(by_h()).await.is_ok());
}

/// A device the list does not have yet is let in on its first try.
#[tokio::test]
async fn a_new_member_is_found_without_waiting_for_the_refresh() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let relay = Relay::with(&[&m], &[("MEMBERS_REFRESH_SECONDS", "3600")]).await;
    let mut c = relay.login(&j).await;
    relay.set_members(&[&m, &j]);
    c.accepted(&group("hello")).await;
}

#[tokio::test]
async fn a_members_command() {
    let m = Keys::generate();
    let cmd = format!("echo mesh home; echo {} laptop online", m.public_key().to_bech32().unwrap());
    let relay = Relay::with(&[], &[("MEMBERS_COMMAND", &cmd)]).await;
    relay.login(&m).await.accepted(&group("x")).await;
}

#[tokio::test]
async fn oversized_messages_end_the_connection() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.login(&m).await;
    // The relay may hang up before all of it is sent.
    let _ = c.try_send(format!("[\"CLOSE\",\"{}\"]", "x".repeat(600_000))).await;
    assert!(c.closed(Duration::from_secs(5)).await);
}

/// What anyone can make the relay hold or work on has an end.
#[tokio::test]
async fn one_client_takes_only_so_much() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.connect().await;
    let bad = event(&m, 22242, "", &[&["challenge", "nope"]]);
    for _ in 0..10 {
        assert!(!c.auth_event(&bad).await.0);
    }
    assert!(c.closed(Duration::from_secs(5)).await, "tries logins without end");

    let mut c = relay.login(&m).await;
    let big = |n: u64| json!({"kinds": [INBOX], "authors": [pk(&m)], "#x": ["x".repeat(400_000)], "since": n});
    let mut subs = Vec::new();
    for i in 0..10 {
        subs.push(c.subscribe(&[big(i)]).await.unwrap().0);
    }
    assert!(c.subscribe(&[big(10)]).await.unwrap_err().starts_with("blocked:"));
    c.send(json!(["CLOSE", subs[0]])).await;
    assert!(c.subscribe(&[big(10)]).await.is_ok());

    let mut open = Vec::new();
    for _ in 0..256 {
        open.push(relay.connect_from(Some("1.2.3.4")).await);
    }
    assert!(relay.try_connect(Some("1.2.3.4")).await.is_none(), "no end to one address's connections");
    assert!(relay.try_connect(Some("1.2.3.5")).await.is_some());
    open.pop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(relay.try_connect(Some("1.2.3.4")).await.is_some());
}

/// A device that publishes without pause still gets everyone's events, and
/// is not taken for one that fell behind. (Only a `--release` client is fast
/// enough to bring that about.)
#[tokio::test(flavor = "multi_thread")]
async fn busy_publishers_keep_up_with_each_other() {
    const EACH: usize = 1500;
    let m = Keys::generate();
    let relay = Relay::with(&[&m], &[("MEMBER_RATE_PER_MINUTE", "1000000")]).await;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let mut c = relay.login(&m).await;
        let events: Vec<_> = (0..EACH).map(|_| group("")).collect();
        tasks.push(tokio::spawn(async move {
            let (sub, stored) = c.subscribe(&[by_h()]).await.unwrap();
            for e in &events {
                c.send(json!(["EVENT", e])).await;
            }
            for e in &events {
                let id = e.id.to_hex();
                let own = c.find(Duration::from_secs(30), |v| v[0] == "OK" && v[1] == id.as_str()).await;
                assert_eq!(own.expect("hung up on")[2], true);
            }
            let mut others: HashSet<_> = stored.iter().map(|e| e["id"].as_str().unwrap().to_string()).collect();
            while others.len() < 8 * EACH {
                let e = c.live(&sub).await.unwrap_or_else(|| panic!("{} of {} live events", others.len(), 8 * EACH));
                others.insert(e["id"].as_str().unwrap().to_string());
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test]
async fn its_information_document_and_page() {
    let m = Keys::generate();
    let relay = Relay::with(&[&m], &[("RELAY_NAME", "Home <relay>"), ("RELAY_CONTACT", "mailto:x@example.com")]).await;
    let http = format!("http://127.0.0.1:{}/", relay.port);
    let r = reqwest::Client::new().get(&http).header("Accept", "application/nostr+json").send().await.unwrap();
    assert_eq!(r.headers()["content-type"], "application/nostr+json");
    let r: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(r["name"], "Home <relay>");
    assert_eq!(r["contact"], "mailto:x@example.com");
    assert_eq!(r["supported_nips"], json!([1, 11, 40, 42, 59, 70, 77]));
    let l = &r["limitation"];
    assert_eq!(l["auth_required"], true);
    assert_eq!(l["restricted_writes"], true);
    assert_eq!(l["max_message_length"], 512_000);
    assert_eq!(l["max_limit"], 20_000);
    assert_eq!(l["max_content_length"], 256 << 10);
    assert_eq!(r["retention"], json!([{"kinds": [[WRAP, WRAP], [GROUP, GROUP]], "time": 30 * 86400}]));
    let page = reqwest::get(&http).await.unwrap().text().await.unwrap();
    assert!(page.contains("Home &lt;relay&gt;") && page.contains(&relay.url()), "{page}");
    assert_eq!(reqwest::get(format!("{http}nope")).await.unwrap().status(), 404);
}

#[tokio::test]
async fn stun_answers_binding_requests_only() {
    let port = udp_port();
    let addr = format!("127.0.0.1:{port}");
    let _relay = Relay::with(&[], &[("STUN_ADDR", &addr), ("STUN_RATE_PER_MINUTE", "3")]).await;
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut buf = [0u8; 200];
    let request = |kind: [u8; 2]| [&kind[..], &[0, 0, 0x21, 0x12, 0xa4, 0x42], &[7; 12]].concat();
    s.send_to(&request([0, 0x11]), &addr).unwrap();
    assert!(s.recv(&mut buf).is_err(), "answered an indication");
    for _ in 0..3 {
        s.send_to(&request([0, 1]), &addr).unwrap();
        let n = s.recv(&mut buf).unwrap();
        assert_eq!(n, 40);
        assert_eq!(buf[..8], [1, 1, 0, 20, 0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(buf[8..20], [7; 12]);
        assert_eq!(buf[20..26], [0, 0x20, 0, 8, 0, 1]);
        let local = s.local_addr().unwrap();
        assert_eq!(u16::from_be_bytes([buf[26] ^ 0x21, buf[27] ^ 0x12]), local.port());
        assert_eq!([buf[28] ^ 0x21, buf[29] ^ 0x12, buf[30] ^ 0xa4, buf[31] ^ 0x42], [127, 0, 0, 1]);
        assert_eq!(buf[32..36], [0x80, 0x28, 0, 4]);
    }
    s.send_to(&request([0, 1]), &addr).unwrap();
    assert!(s.recv(&mut buf).is_err(), "past its limit");
}

fn rss_kb(relay: &Relay) -> u64 {
    let s = std::fs::read_to_string(format!("/proc/{}/status", relay.pid())).unwrap();
    s.lines().find_map(|l| l.strip_prefix("VmRSS:")).unwrap().trim_end_matches("kB").trim().parse().unwrap()
}

/// Subscribing in the middle of a flood, and again with the same id, misses
/// nothing: what is stored between the query and its end comes live.
#[tokio::test(flavor = "multi_thread")]
async fn no_gap_between_stored_and_live_events() {
    let m = Keys::generate();
    let relay = Relay::with(&[&m], &[("MEMBER_RATE_PER_MINUTE", "1000000")]).await;
    let mut publishers = Vec::new();
    for _ in 0..6 {
        let mut c = relay.login(&m).await;
        publishers.push(tokio::spawn(async move {
            let events: Vec<_> = (0..500).map(|_| group("")).collect();
            for e in &events {
                c.accepted(e).await;
            }
            events.iter().map(|e| e.id.to_hex()).collect::<Vec<_>>()
        }));
    }
    let mut readers = Vec::new();
    for i in 0..10 {
        let mut c = relay.login(&m).await;
        tokio::time::sleep(Duration::from_millis(10 * i)).await;
        readers.push(tokio::spawn(async move {
            for _ in 0..3 {
                c.send(json!(["REQ", "g", by_h()])).await;
            }
            let (mut ends, mut got) = (0, HashSet::new());
            while let Some(v) = c.find(Duration::from_secs(4), |_| true).await {
                if v[0] == "EOSE" {
                    ends += 1;
                    if ends < 3 {
                        got.clear();
                    }
                } else if v[0] == "EVENT" {
                    got.insert(v[2]["id"].as_str().unwrap().to_string());
                }
            }
            got
        }));
    }
    let mut all = HashSet::new();
    for p in publishers {
        all.extend(p.await.unwrap());
    }
    for r in readers {
        let got = r.await.unwrap();
        assert_eq!(all.difference(&got).count(), 0, "missed some");
    }
}

/// One that does not read while thousands of events pass is hung up on, and
/// fetches them when it is back; it must not go on with a hole.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_fell_behind_is_hung_up_on() {
    let m = Keys::generate();
    let relay = Relay::with(&[&m], &[("MEMBER_RATE_PER_MINUTE", "1000000")]).await;
    let mut slow = relay.login(&m).await;
    slow.subscribe(&[by_h()]).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let mut c = relay.login(&m).await;
        tasks.push(tokio::spawn(async move {
            let body = "x".repeat(2000);
            for _ in 0..1000 {
                c.accepted(&group(&body)).await;
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let mut got = 0;
    while slow.find(Duration::from_secs(5), |v| v[0] == "EVENT").await.is_some() {
        got += 1;
    }
    assert!(got < 8000);
    assert!(slow.try_send("[\"CLOSE\",\"x\"]".into()).await.is_err(), "still connected after {got} of 8000");
}

/// A set past the cap is refused, not cut short.
#[tokio::test]
async fn a_reconciliation_has_a_largest_size() {
    let m = Keys::generate();
    let mut relay = Relay::start(&[&m]).await;
    relay.down().await;
    let file = relay.dir.path().join("events.jsonl");
    let k = Keys::generate();
    let lines: Vec<_> = (0..20_001).map(|i| event(&k, GROUP, &i.to_string(), &[&["h", H]]).as_json()).collect();
    std::fs::write(&file, lines.join("\n")).unwrap();
    relay.was_go(&format!("cat {}", file.display()));
    relay.up().await;
    let mut c = relay.login(&m).await;
    assert!(c.reconcile(by_h()).await.unwrap_err().starts_with("blocked:"));
    let mut f = by_h();
    f["limit"] = json!(20_000);
    assert_eq!(c.reconcile(f).await.unwrap().len(), 20_000);
}

/// Only what is not from a member counts towards the strangers' room.
#[tokio::test]
async fn strangers_events_are_counted() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let relay = Relay::start(&[&m]).await;
    let counted = || {
        let db = rusqlite::Connection::open(relay.dir.path().join("data/events.db")).unwrap();
        db.query_row("SELECT bytes FROM guests", [], |r| r.get::<_, i64>(0)).unwrap()
    };
    relay.login(&m).await.accepted(&wrap(&j, "x")).await;
    assert_eq!(counted(), 0);
    relay.login(&j).await.accepted(&wrap(&m, "x")).await;
    assert!(counted() > 300);
}

/// Thousands of kinds times thousands of values is millions of lookups.
#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_queries_do_not_hold_up_members() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut member = relay.login(&m).await;
    let values = |n: usize| (0..n).map(|i| format!("{i:x}")).collect::<Vec<_>>();
    for i in 0..3 {
        let tags = values(2700);
        let tags: Vec<[&str; 2]> = tags.iter().skip(i * 900).take(900).map(|v| ["x", v.as_str()]).collect();
        let mut tags: Vec<&[&str]> = tags.iter().map(|t| &t[..]).collect();
        tags.push(&["h", H]);
        member.accepted(&event(&Keys::generate(), GROUP, "", &tags)).await;
    }
    let kinds: Vec<u16> = (20_000..22_400).collect();
    let mut strangers = Vec::new();
    for _ in 0..8 {
        let mut c = relay.login_from(&Keys::generate(), Some("9.9.9.9")).await;
        let mut q = vec![json!("REQ"), json!("s")];
        q.extend((0..7).map(|_| json!({"kinds": kinds, "#x": values(2500)})));
        c.send(serde_json::Value::Array(q)).await;
        strangers.push(c);
    }
    // The same from a member: kinds nothing is stored under cost nothing.
    let t = std::time::Instant::now();
    member.query(json!({"kinds": kinds, "#x": values(2500)})).await.unwrap();
    assert_eq!(member.contents(by_h()).await.len(), 3);
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    for mut c in strangers {
        assert!(c.get(|v| v[0] == "CLOSED").await[2].as_str().unwrap().starts_with("blocked:"));
    }
}

/// Before the login, and from a key that is not a member, little is kept.
#[tokio::test(flavor = "multi_thread")]
async fn strangers_cannot_fill_the_memory() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut held = Vec::new();
    let start = rss_kb(&relay);
    let bomb = format!("[\"REQ\",\"{}\"{}]", "i".repeat(170_000), ",{}".repeat(110_000));
    for _ in 0..20 {
        let mut c = relay.connect().await;
        for _ in 0..20 {
            let sent = tokio::time::timeout(Duration::from_millis(300), c.try_send(bomb.clone())).await;
            if !matches!(sent, Ok(Ok(()))) {
                break;
            }
        }
        held.push(c);
    }
    let after = rss_kb(&relay);
    assert!(after < start + 60_000, "before the login: {start} to {after} KB");
    let mut c = relay.login(&Keys::generate()).await;
    let many: Vec<_> = (0..501).map(|i| i.to_string()).collect();
    let named = |x: &[String]| json!({"kinds": [INBOX], "authors": [pk(&m)], "#x": x});
    c.query(named(&many[..498])).await.unwrap();
    assert!(c.query(named(&many)).await.unwrap_err().starts_with("blocked:"));
    for _ in 0..16 {
        c.subscribe(&[json!({"kinds": [INBOX], "authors": [pk(&m)]})]).await.unwrap();
    }
    assert!(c.query(json!({"kinds": [INBOX], "authors": [pk(&m)]})).await.unwrap_err().starts_with("blocked:"));
    // An id this long is not repeated back.
    c.send(json!(["REQ", "i".repeat(100_000), {}])).await;
    assert!(c.get(|v| v[0] == "NOTICE").await[1].as_str().unwrap().len() < 200);
}

#[tokio::test]
async fn a_login_has_to_come_within_a_minute() {
    let m = Keys::generate();
    let relay = Relay::start(&[&m]).await;
    let mut c = relay.connect().await;
    let mut member = relay.login(&m).await;
    // The member's client answers pings as long as it is read.
    let (closed, _) = tokio::join!(c.closed(Duration::from_secs(70)), member.find(Duration::from_secs(62), |_| false));
    assert!(closed);
    member.accepted(&group("still here")).await;
}

/// A device removed while it reads an answer gets nothing stored since.
#[tokio::test(flavor = "multi_thread")]
async fn removal_ends_an_answer_under_way() {
    let (m, gone) = (Keys::generate(), Keys::generate());
    let relay = Relay::with(&[&m, &gone], &[("MEMBER_RATE_PER_MINUTE", "100000")]).await;
    let mut member = relay.login(&m).await;
    for _ in 0..100 {
        member.accepted(&group(&"x".repeat(250_000))).await;
    }
    let mut c = relay.login(&gone).await;
    c.send(json!(["REQ", "s", by_h(), by_h()])).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    relay.set_members(&[&m]);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let secret = group("after the removal");
    member.accepted(&secret).await;
    let id = secret.id.to_hex();
    let v = c.get(|v| v[0] == "CLOSED" || v[0] == "EOSE" || v[2]["id"] == id.as_str()).await;
    assert_eq!(v[0], "CLOSED", "{v}");
    let mut sent = 0;
    while c.find(Duration::ZERO, |v| v[0] == "EVENT").await.is_some() {
        sent += 1;
    }
    assert!(sent < 100, "the first answer went out whole");
    assert!(v[2].as_str().unwrap().starts_with("restricted:"));
}
