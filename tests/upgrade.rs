//! Moving from the Go relay (0.4 and older).

mod common;

use common::*;
use nostr::prelude::*;
use serde_json::json;

/// Updating is starting the new relay: the events are there, once, and the
/// old database is left alone.
#[tokio::test]
async fn the_first_start_moves_the_events() {
    let m = Keys::generate();
    let mut relay = Relay::start(&[&m]).await;
    relay.down().await;
    let lines =
        [group("one").as_json().as_bytes(), b"{\"not\": \"\xff\"}", group("two").as_json().as_bytes()].join(&b'\n');
    std::fs::write(relay.dir.path().join("events"), lines).unwrap();
    relay.was_go("echo ran >> runs; test -e \"$1/MANIFEST\" && cat events");
    for _ in 0..2 {
        relay.up().await;
        let all = json!({"kinds": [GROUP], "#h": [H]});
        assert_eq!(relay.login(&m).await.contents(all).await.len(), 2);
        relay.down().await;
    }
    assert_eq!(std::fs::read_to_string(relay.dir.path().join("runs")).unwrap(), "ran\n");
    assert!(relay.dir.path().join("data/database/MANIFEST").exists());
}

/// Starting without all of them would lose, without a word, what devices
/// that are offline have not fetched yet. The next start tries again.
#[tokio::test]
async fn a_failed_move_keeps_it_from_starting() {
    let m = Keys::generate();
    let mut relay = Relay::start(&[&m]).await;
    relay.down().await;
    std::fs::write(relay.dir.path().join("events"), group("one").as_json()).unwrap();
    relay.was_go("cat events; test -e fixed");
    for _ in 0..2 {
        let out = relay.command().stderr(std::process::Stdio::piped()).output().await.unwrap();
        assert!(!out.status.success());
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(said.contains("could not move the events") && said.contains("data/database"), "{said}");
    }
    std::fs::write(relay.dir.path().join("fixed"), "").unwrap();
    relay.up().await;
    assert_eq!(relay.login(&m).await.contents(json!({"kinds": [GROUP], "#h": [H]})).await.len(), 1);
}

/// Killed in the middle of it, or the machine goes down.
#[tokio::test]
async fn a_move_cut_short_starts_over() {
    let m = Keys::generate();
    let mut relay = Relay::start(&[&m]).await;
    relay.down().await;
    let lines: Vec<_> = (0..1200).map(|i| group(&i.to_string()).as_json()).collect();
    std::fs::write(relay.dir.path().join("events"), lines.join("\n")).unwrap();
    relay.was_go("test -e again && exec cat events; touch again; head -n 900 events; sleep 1; kill -9 $PPID");
    assert!(!relay.command().status().await.unwrap().success());
    relay.up().await;
    assert_eq!(relay.login(&m).await.count(json!({"kinds": [GROUP], "#h": [H]})).await, 1200);
}

/// Going back to the old relay for a while, then updating again: what came
/// in meanwhile moves too.
#[tokio::test]
async fn it_moves_again_after_the_old_relay_ran_again() {
    let m = Keys::generate();
    let mut relay = Relay::start(&[&m]).await;
    relay.down().await;
    std::fs::write(relay.dir.path().join("events"), group("0").as_json()).unwrap();
    relay.was_go("cat events");
    relay.up().await;
    relay.down().await;
    std::fs::write(relay.dir.path().join("events"), group("later").as_json()).unwrap();
    std::fs::write(relay.dir.path().join("data/database/000002.sst"), "x").unwrap();
    relay.up().await;
    let mut all = relay.login(&m).await.contents(json!({"kinds": [GROUP], "#h": [H]})).await;
    all.sort();
    assert_eq!(all, ["0", "later"]);
}

/// Started in the wrong place it says so, with the folder it looked in.
#[tokio::test]
async fn a_new_database_is_announced() {
    let m = Keys::generate();
    let mut relay = Relay::start(&[&m]).await;
    relay.down().await;
    let log = async |relay: &Relay| {
        let mut c = relay.command();
        let child = c.stderr(std::process::Stdio::piped()).spawn().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        std::process::Command::new("kill").arg(child.id().unwrap().to_string()).status().unwrap();
        String::from_utf8(child.wait_with_output().await.unwrap().stderr).unwrap()
    };
    assert!(!log(&relay).await.contains("new, empty database"));
    std::fs::remove_dir_all(relay.dir.path().join("data")).unwrap();
    let said = log(&relay).await;
    assert!(said.contains("new, empty database") && said.contains(relay.dir.path().to_str().unwrap()), "{said}");
}

/// An old relay that never held anything is no reason to refuse.
#[tokio::test]
async fn an_empty_old_database_is_fine() {
    let m = Keys::generate();
    let mut relay = Relay::start(&[&m]).await;
    relay.down().await;
    relay.was_go("true");
    relay.up().await;
}

/// The whole way, with the real old relay (`OLD_RELAY_BIN`) and a release
/// build of this one (`NOSCAT_RELAY_BIN`), which carries the exporter.
#[tokio::test]
#[ignore = "needs the old relay and a release build"]
async fn events_move_over_from_the_old_relay() {
    let (m, j) = (Keys::generate(), Keys::generate());
    let mut relay =
        Relay::with(&[&m], &[("MEMBER_RATE_PER_MINUTE", "100000"), ("ACCEPT_WINDOW_IN_MINUTES", "100000")]).await;
    relay.down().await;
    std::fs::remove_dir_all(relay.dir.path().join("data")).unwrap();
    let start_old = async |relay: &Relay| {
        let mut env = relay.command();
        let mut c = tokio::process::Command::new(std::env::var("OLD_RELAY_BIN").unwrap());
        c.envs(env.as_std_mut().get_envs().filter_map(|(k, v)| Some((k, v?)))).kill_on_drop(true);
        let child = c.spawn().unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        child
    };
    let stop = async |mut child: tokio::process::Child| {
        std::process::Command::new("kill").arg(child.id().unwrap().to_string()).status().unwrap();
        assert!(child.wait().await.unwrap().success());
    };
    let child = start_old(&relay).await;
    let mut c = relay.login(&m).await;
    for i in 0..2500u64 {
        let at = now() - i * 600;
        c.accepted(&event_at(
            &Keys::generate(),
            GROUP,
            &format!("message {i} \u{1f980}\n\"quoted\""),
            &[&["h", H]],
            at,
        ))
        .await;
    }
    c.accepted(&wrap(&m, "wrapped")).await;
    c.accepted(&event_at(&m, RELAY_LIST, "", &[&["r", "wss://x", "read"]], now() - 50 * 86400)).await;
    c.accepted(&event(&m, KEY_PACKAGE, "kp", &[&["d", "0"]])).await;
    let mut joiner = relay.login(&j).await;
    joiner.accepted(&event(&j, INBOX, "", &[&["relay", "wss://x"]])).await;
    let mut all = Vec::new();
    let asked = [
        json!({"kinds": [GROUP], "#h": [H], "limit": 20000}),
        json!({"kinds": [WRAP], "#p": [pk(&m)]}),
        json!({"kinds": [RELAY_LIST, KEY_PACKAGE, INBOX], "authors": [pk(&m), pk(&j)]}),
    ];
    for f in &asked {
        all.push(c.query(f.clone()).await.unwrap());
    }
    assert_eq!(all.iter().map(Vec::len).collect::<Vec<_>>(), [2500, 1, 3]);
    // Not while the old relay still runs.
    let out = relay.command().stderr(std::process::Stdio::piped()).output().await.unwrap();
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(said.contains("could not move the events"), "{said}");
    stop(child).await;
    // Nor does being killed in the middle of it do harm.
    for ms in [60, 150, 300] {
        let mut killed = relay.command().spawn().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        killed.kill().await.unwrap();
    }

    relay.up().await;
    let mut c = relay.login(&m).await;
    for (f, want) in asked.iter().zip(&all) {
        let sorted = |v: &[serde_json::Value]| {
            let mut v = v.to_vec();
            v.sort_by_key(|e| e["id"].to_string());
            v
        };
        assert_eq!(sorted(&c.query(f.clone()).await.unwrap()), sorted(want));
    }
    assert!(!relay.dir.path().join("data/noscat-relay-export").exists());
    // Back to the old one for a while, and here again.
    relay.down().await;
    let child = start_old(&relay).await;
    let later = group("on the old relay again");
    relay.login(&m).await.accepted(&later).await;
    stop(child).await;
    for _ in 0..2 {
        relay.up().await;
        let found = relay.login(&m).await.query(json!({"kinds": [GROUP], "#h": [H]})).await.unwrap();
        assert_eq!((found.len(), &found[0]["id"]), (2501, &json!(later.id.to_hex())));
        relay.down().await;
    }
}
