//! Times what a mesh's devices do, against any relay binary:
//!
//! `NOSCAT_RELAY_BIN=<relay> cargo test --release --test bench -- --ignored --nocapture`
//!
//! One line per measure: `BENCH <name> <value> <unit>`.

#![cfg(target_os = "linux")]
#![allow(clippy::cast_precision_loss, clippy::too_many_lines)]

mod common;

use std::time::{Duration, Instant};

use common::*;
use nostr::prelude::*;
use serde_json::json;

/// A busy mesh's month: one advert every 80 seconds or so.
const EVENTS: u64 = 30_000;
const APART: u64 = 80;

fn report(name: &str, value: f64, unit: &str) {
    println!("BENCH\t{name}\t{value:.2}\t{unit}");
}

fn percentiles(name: &str, mut t: Vec<Duration>) {
    t.sort();
    let at = |p: usize| t[(t.len() * p / 100).min(t.len() - 1)].as_secs_f64() * 1e3;
    report(&format!("{name} (median)"), at(50), "ms");
    report(&format!("{name} (p99)"), at(99), "ms");
}

/// A line of `/proc/<pid>/status`, in MB.
fn memory(pid: u32, key: &str) -> f64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = s.lines().find(|l| l.starts_with(key)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<f64>().unwrap() / 1024.0
}

/// User and system time spent so far, in seconds.
fn cpu(pid: u32) -> f64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let f: Vec<&str> = s.rsplit_once(')').unwrap().1.split_whitespace().collect();
    (f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap()) / 100.0
}

fn disk(dir: &std::path::Path) -> f64 {
    use std::os::unix::fs::MetadataExt;
    let each = std::fs::read_dir(dir).unwrap().map(|e| {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() { disk(&e.path()) } else { e.metadata().unwrap().blocks() as f64 / 2048.0 }
    });
    each.sum()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a benchmark"]
async fn bench() {
    // The budget for queries is per member, so each part has its own.
    let keys: Vec<Keys> = (0..8).map(|_| Keys::generate()).collect();
    let env = [
        ("MEMBER_RATE_PER_MINUTE", "100000000"),
        ("ACCEPT_WINDOW_IN_MINUTES", "100000"),
        ("RETENTION_DAYS", "90"),
        ("MEMBERS_REFRESH_SECONDS", "60"),
    ];
    let mut relay = Relay::with(&keys.iter().collect::<Vec<_>>(), &env).await;
    let pid = relay.pid();
    report("memory, just started", memory(pid, "VmRSS"), "MB");

    let start = now();
    let signer = Keys::generate();
    // As an advert is: encrypted, so it does not compress.
    let advert = move |i: u64| {
        let body = hex::encode(rand::random::<[u8; 600]>());
        event_at(&signer, GROUP, &body, &[&["h", H]], start - i * APART)
    };

    // One device, one event after another.
    let mut c = relay.login(&keys[0]).await;
    let mut t = Vec::new();
    for i in 0..2000 {
        let e = advert(i);
        let at = Instant::now();
        c.accepted(&e).await;
        t.push(at.elapsed());
    }
    percentiles("publish one event", t);

    // Eight at once. Signed beforehand, so only the relay is timed.
    let mut parts: Vec<Vec<Event>> = vec![Vec::new(); 8];
    for i in 2000..EVENTS {
        parts[usize::try_from(i % 8).unwrap()].push(advert(i));
    }
    let mut tasks = Vec::new();
    let mut clients = Vec::new();
    for _ in 0..8 {
        clients.push(relay.login(&keys[0]).await);
    }
    let (at, spent) = (Instant::now(), cpu(pid));
    for (mut c, part) in clients.into_iter().zip(parts) {
        tasks.push(tokio::spawn(async move {
            for e in part {
                c.accepted(&e).await;
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    report("publish from 8 devices", (EVENTS - 2000) as f64 / at.elapsed().as_secs_f64(), "events/s");
    report("CPU for 1000 of those", (cpu(pid) - spent) / (EVENTS - 2000) as f64 * 1e6, "ms");

    report("memory, after publishing", memory(pid, "VmRSS"), "MB");

    // Catching up.
    let spent = cpu(pid);
    let mut c = relay.login(&keys[1]).await;
    let times = async |c: &mut Client, name: &str, rounds: u64, f: &dyn Fn(u64) -> (serde_json::Value, usize)| {
        let mut t = Vec::new();
        for i in 0..rounds {
            let (f, want) = f(i);
            let at = Instant::now();
            assert_eq!(c.count(f).await, want, "{name}");
            t.push(at.elapsed());
        }
        percentiles(name, t);
    };
    let all = json!({"kinds": [GROUP], "#h": [H], "limit": 20000});
    times(&mut c, "read 20000 events", 10, &|_| (all.clone(), 20000)).await;
    let page = |i: u64| (json!({"kinds": [GROUP], "#h": [H], "limit": 500, "until": start - i * 10000}), 500);
    times(&mut c, "read a page of 500", 100, &page).await;
    let few = |i: u64| {
        let until = start - i * 5000;
        (json!({"kinds": [GROUP], "#h": [H], "since": until - 10 * APART + 1, "until": until}), 10)
    };
    times(&mut c, "read 10 events", 300, &|i| {
        let (f, _) = few(i);
        let (since, until) = (f["since"].as_u64().unwrap(), f["until"].as_u64().unwrap());
        let n = (0..EVENTS).filter(|i| (since..=until).contains(&(start - i * APART))).count();
        (f, n)
    })
    .await;
    let mut t = Vec::new();
    let mut c = relay.login(&keys[2]).await;
    for day in 0..20 {
        let until = start - day * 86400;
        let at = Instant::now();
        let n = c.reconcile(json!({"kinds": [GROUP], "#h": [H], "since": until - 86399, "until": until})).await;
        t.push(at.elapsed());
        assert_eq!(n.unwrap().len(), 1080);
    }
    percentiles("reconcile a day (1080 events)", t);
    report("CPU for all of that reading", cpu(pid) - spent, "s");

    report("memory, after reading", memory(pid, "VmRSS"), "MB");

    // A mesh online: every device gets every advert.
    let mut t = Vec::new();
    let mut subs = Vec::new();
    for _ in 0..100 {
        let at = Instant::now();
        let mut c = relay.login(&keys[3]).await;
        t.push(at.elapsed());
        let (sub, _) = c.subscribe(&[json!({"kinds": [GROUP], "#h": [H], "limit": 0})]).await.unwrap();
        subs.push((c, sub));
    }
    percentiles("connect and log in", t);
    report("memory, 100 devices online", memory(pid, "VmRSS"), "MB");
    let mut publisher = relay.login(&keys[4]).await;
    let spent = cpu(pid);
    let mut t = Vec::new();
    for i in 0..200 {
        let e = event(&Keys::generate(), GROUP, &format!("live {i}"), &[&["h", H]]);
        let at = Instant::now();
        let ((), ()) = tokio::join!(publisher.accepted(&e), async {
            for (c, sub) in &mut subs {
                c.live(sub).await.expect("not delivered");
            }
        });
        t.push(at.elapsed());
    }
    percentiles("an event to 100 devices", t);
    report("CPU for 200 of those", (cpu(pid) - spent) * 1e3, "ms");
    drop(subs);

    let spent = cpu(pid);
    tokio::time::sleep(Duration::from_secs(20)).await;
    report("CPU idle, per minute", (cpu(pid) - spent) * 3000.0, "ms");
    report("memory, idle afterwards", memory(pid, "VmRSS"), "MB");
    report("memory, peak", memory(pid, "VmHWM"), "MB");
    report("disk", disk(&relay.dir.path().join("data")), "MB");
    let at = Instant::now();
    relay.down().await;
    report("stop", at.elapsed().as_secs_f64() * 1e3, "ms");
    let at = Instant::now();
    let mut child = relay.command().spawn().unwrap();
    while tokio::net::TcpStream::connect(("127.0.0.1", relay.port)).await.is_err() {
        assert!(at.elapsed() < Duration::from_secs(20));
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    report("start with 30000 events", at.elapsed().as_secs_f64() * 1e3, "ms");
    child.kill().await.unwrap();
}
