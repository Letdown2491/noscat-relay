//! Who may use the relay: the mesh's members, from a file, a command, or
//! both.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{PoisonError, RwLock, RwLockReadGuard};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use nostr::prelude::*;
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::{info, warn};

use crate::private_file;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// A failed first load is tried again this soon, doubling up to the refresh
/// interval: at boot noscat may still be starting.
const FIRST_RETRY: Duration = Duration::from_secs(2);
/// Reloads on demand start at most this often.
const RELOAD_GAP: Duration = Duration::from_secs(2);
/// How long a caller waits at most for a reload someone else caused.
const RELOAD_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default)]
pub struct MemberSource {
    pub file: Option<PathBuf>,
    pub command: Option<String>,
    /// Keeps the last list that loaded, for the next start: at boot noscat
    /// may need this relay to start, and the relay needs noscat for the
    /// list; with nobody let in, each would wait for the other.
    pub cache: Option<PathBuf>,
}

pub struct Members {
    list: RwLock<HashSet<PublicKey>>,
    source: MemberSource,
    /// When the last reload on demand began. Held during every load, so that
    /// one which started earlier cannot finish later and undo a newer list.
    reload: Mutex<Option<Instant>>,
}

impl Members {
    pub fn new(source: MemberSource) -> Self {
        Self { list: RwLock::default(), source, reload: Mutex::new(None) }
    }

    fn list(&self) -> RwLockReadGuard<'_, HashSet<PublicKey>> {
        self.list.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn has(&self, pk: &PublicKey) -> bool {
        self.list().contains(pk)
    }

    pub fn all(&self) -> HashSet<PublicKey> {
        self.list().clone()
    }

    pub fn set(&self, new: HashSet<PublicKey>) {
        *self.list.write().unwrap_or_else(PoisonError::into_inner) = new;
    }

    /// Serve the list the last run loaded, if there is one.
    pub fn load_cache(&self) {
        let Some(text) = self.source.cache.as_ref().and_then(|p| std::fs::read_to_string(p).ok()) else { return };
        let list = parse(&text);
        if !list.is_empty() {
            info!("members: {} from the last run, until the source answers", list.len());
            self.set(list);
        }
    }

    /// Load the list. A failed or empty load keeps the one in use: a hiccup
    /// in noscat must not lock the mesh out.
    async fn update(&self) -> bool {
        let before = self.all();
        let new = match self.source.load().await {
            Err(e) => {
                warn!("members: {e:#}; keeping {}", before.len());
                return false;
            }
            Ok(new) if new.is_empty() => {
                warn!("members: the source listed nobody; keeping {}", before.len());
                return false;
            }
            Ok(new) => new,
        };
        if new != before {
            info!("members: {} (was {})", new.len(), before.len());
            if let Some(p) = &self.source.cache
                && let Err(e) = save_cache(p, &new)
            {
                warn!("members cache: {e}");
            }
            self.set(new);
        }
        true
    }

    /// Load now, again soon until that succeeds, then every interval.
    pub async fn refresh(&self, every: Duration) {
        let load = async || {
            let _alone = self.reload.lock().await;
            self.update().await
        };
        let mut wait = FIRST_RETRY.min(every);
        while !load().await {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(every);
        }
        loop {
            tokio::time::sleep(every).await;
            load().await;
        }
    }

    /// Reload for a key the list does not have: it may have joined moments
    /// ago. One that comes too soon after the last reload waits the gap out
    /// instead of being turned away: devices join right after one another.
    pub async fn reload(&self, pk: &PublicKey) {
        if self.source.file.is_none() && self.source.command.is_none() {
            return;
        }
        let came = Instant::now();
        let Ok(mut last) = tokio::time::timeout(RELOAD_WAIT, self.reload.lock()).await else { return };
        // Others may have waited too: one reload serves them all.
        if self.has(pk) || last.is_some_and(|t| t >= came) {
            return;
        }
        if let Some(t) = *last {
            tokio::time::sleep_until(t + RELOAD_GAP).await;
        }
        // Counted from the start, so a slow command does not let every miss
        // meanwhile start another when it ends.
        *last = Some(Instant::now());
        self.update().await;
    }
}

impl MemberSource {
    async fn load(&self) -> Result<HashSet<PublicKey>> {
        let mut text = String::new();
        if let Some(f) = &self.file {
            text = tokio::fs::read_to_string(f).await.with_context(|| format!("reading {}", f.display()))?;
            text.push('\n');
        }
        if let Some(c) = &self.command {
            text += &run(c, COMMAND_TIMEOUT).await.context("command")?;
        }
        Ok(parse(&text))
    }
}

async fn run(command: &str, limit: Duration) -> Result<String> {
    let mut c = if cfg!(windows) { Command::new("cmd") } else { Command::new("sh") };
    c.arg(if cfg!(windows) { "/C" } else { "-c" })
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    c.process_group(0);
    let child = c.spawn()?;
    let group = Group(child.id());
    let out = tokio::time::timeout(limit, child.wait_with_output()).await;
    drop(group);
    let out = out.context("timed out")??;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("{}: {}", out.status, err.trim().lines().last().unwrap_or_default());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Ends the command's process group with it, so a pipeline that timed out
/// leaves nothing behind. Without process groups only the shell is killed.
struct Group(#[allow(dead_code)] Option<u32>);

impl Drop for Group {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.0.and_then(|p| i32::try_from(p).ok()) {
            // SAFETY: kill takes no pointers. The group is the one made for
            // this command; once it is empty this does nothing.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }
}

/// The first word of each line, when it is an npub or a hex key, so this
/// reads a plain list (`#` comments) and the output of `noscat mesh members`
/// alike. Only the first word: a name comes from the member's own adverts,
/// and one named "npub1<someone>" must not let that key in.
pub fn parse(text: &str) -> HashSet<PublicKey> {
    text.lines()
        .filter_map(|line| {
            let word = line.split('#').next()?.split_whitespace().next()?;
            if word.starts_with("npub1") {
                PublicKey::from_bech32(word).ok()
            } else if word.len() == 64 {
                PublicKey::from_hex(word).ok()
            } else {
                None
            }
        })
        .collect()
}

fn save_cache(path: &Path, list: &HashSet<PublicKey>) -> std::io::Result<()> {
    let mut lines: Vec<String> = list.iter().map(PublicKey::to_hex).collect();
    lines.sort();
    let tmp = path.with_extension("cache.tmp");
    let mut f = private_file().truncate(true).open(&tmp)?;
    f.write_all((lines.join("\n") + "\n").as_bytes())?;
    std::fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_word_of_a_line_counts() {
        let (a, b, c) = (Keys::generate().public_key(), Keys::generate().public_key(), Keys::generate().public_key());
        let (npub_a, npub_b) = (a.to_bech32().unwrap(), b.to_bech32().unwrap());
        let text = format!(
            "mesh \"home {npub_b}\", 3 member(s)\n{npub_a}  motherbox  this device\n{}  named {npub_b} to get it in\n\
             # {} commented out\n  {npub_a} again\nnpub1bad not one\n",
            c.to_hex(),
            b.to_hex()
        );
        assert_eq!(parse(&text), HashSet::from([a, c]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failing_command_keeps_the_list() {
        let pk = Keys::generate().public_key();
        for cmd in ["echo broken >&2; exit 3", "true"] {
            let m = Members::new(MemberSource { command: Some(cmd.into()), ..Default::default() });
            m.set(HashSet::from([pk]));
            assert!(!m.update().await);
            assert!(m.has(&pk));
        }
        let e = run("echo broken >&2; exit 3", COMMAND_TIMEOUT).await.unwrap_err().to_string();
        assert!(e.contains("broken"), "{e}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_that_takes_too_long_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let late = dir.path().join("late");
        let cmd = format!("(sleep 1; touch {}) | cat", late.display());
        assert!(run(&cmd, Duration::from_millis(200)).await.is_err());
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!late.exists(), "part of it ran on");
    }

    /// Misses that come while a reload runs wait for it, and only one runs.
    #[cfg(unix)]
    #[tokio::test]
    async fn one_reload_serves_everyone_waiting() {
        let pk = Keys::generate().public_key();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("runs");
        let cmd = format!("echo x >> {}; sleep 0.3; echo {}", log.display(), pk.to_hex());
        let m = Members::new(MemberSource { command: Some(cmd), ..Default::default() });
        tokio::join!(
            async {
                m.reload(&pk).await;
                assert!(m.has(&pk));
            },
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                m.reload(&pk).await;
                assert!(m.has(&pk), "did not wait for the reload in progress");
            }
        );
        m.reload(&pk).await;
        assert_eq!(std::fs::read_to_string(log).unwrap(), "x\n");
    }

    /// A slow refresh that read the list before a device joined must not
    /// finish after the reload that found it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_slow_refresh_does_not_undo_a_newer_list() {
        let (a, b) = (Keys::generate().public_key(), Keys::generate().public_key());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("members");
        std::fs::write(&file, a.to_hex()).unwrap();
        // Slow the first time only.
        let cmd = format!("cat {0}; test -e {0}.ran || {{ touch {0}.ran; sleep 0.5; }}", file.display());
        let m = Members::new(MemberSource { command: Some(cmd), ..Default::default() });
        let joins = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            std::fs::write(&file, format!("{}\n{}", a.to_hex(), b.to_hex())).unwrap();
            m.reload(&b).await;
            assert!(m.has(&b));
            tokio::time::sleep(Duration::from_millis(600)).await;
        };
        tokio::select! {
            () = m.refresh(Duration::from_secs(60)) => {}
            () = joins => {}
        }
        assert!(m.has(&a) && m.has(&b), "the older list won");
    }

    /// Two devices joining one right after the other are both let in.
    #[tokio::test]
    async fn a_reload_moments_ago_does_not_turn_a_newcomer_away() {
        let (a, b) = (Keys::generate().public_key(), Keys::generate().public_key());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("members");
        let m = Members::new(MemberSource { file: Some(file.clone()), ..Default::default() });
        std::fs::write(&file, a.to_hex()).unwrap();
        m.reload(&a).await;
        std::fs::write(&file, format!("{}\n{}", a.to_hex(), b.to_hex())).unwrap();
        let t = Instant::now();
        m.reload(&b).await;
        assert!(m.has(&a) && m.has(&b));
        assert!(t.elapsed() > RELOAD_GAP / 2, "reloaded without a gap");
    }
}
