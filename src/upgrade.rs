//! Moving the events of a Go relay (0.4 and older) over, at the first start.
//!
//! Its database can only be read with the library that wrote it, so a small
//! Go program does that (`migrate/`). Releases carry it inside the relay.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use nostr::prelude::*;
use tracing::{info, warn};

use crate::config::Config;
use crate::policy::is_stored;
use crate::store::Store;

const EXPORTER: &str = "noscat-relay-export";
const BATCH: usize = 500;

#[cfg(exporter)]
const BUILT_IN: Option<&[u8]> = Some(include_bytes!(env!("EXPORTER")));
#[cfg(not(exporter))]
const BUILT_IN: Option<&[u8]> = None;

/// Move an old database's events into `store`, unless that was done and the
/// old relay has not run since (someone may go back to it for a while). The
/// old one stays. An error means the relay must not start: it would
/// come up without events that devices still have to fetch.
pub fn from_go(config: &Config, store: &Store) -> Result<()> {
    let old = config.working_dir.join("database");
    if !old.join("MANIFEST").exists() || store.moved()? == Some(files(&old)?) {
        return Ok(());
    }
    info!("moving the events of noscat-relay 0.4 or older over from {}", old.display());
    let moved = run(config, &old, store).with_context(|| {
        format!(
            "could not move the events from {} (nothing in it is lost; to start without them, \
             and have devices that are offline now miss what they had not fetched, move that folder away)",
            old.display()
        )
    })?;
    info!("moved {moved} events; {} is no longer used and can be deleted", old.display());
    Ok(())
}

/// The files of the old database and their sizes: any run of the old relay
/// adds to them, while a copy or a restored backup looks the same.
fn files(old: &Path) -> Result<String> {
    let mut files = Vec::new();
    for f in std::fs::read_dir(old)? {
        let f = f?;
        files.push(format!("{} {}", f.file_name().to_string_lossy(), f.metadata()?.len()));
    }
    files.sort();
    Ok(files.join("\n"))
}

fn run(config: &Config, old: &Path, store: &Store) -> Result<usize> {
    let exporter = Exporter::find(&config.working_dir)?;
    let mut child = Command::new(&exporter.path)
        .arg(old)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", exporter.path.display()))?;
    let events = BufReader::new(child.stdout.take().expect("piped"));
    let read = read(events, store);
    // It checks that it wrote every event there is.
    let status = child.wait()?;
    let (read, invalid) = read?;
    ensure!(status.success(), "the export failed ({status})");
    if invalid > 0 {
        warn!("left out {invalid} that are not valid events");
    }
    // As the exporter left it: opening it can change the files.
    store.set_moved(&files(old)?)?;
    Ok(read)
}

/// Store events, one JSON object per line. Doing so again does no harm.
/// Returns how many there were, and how many lines were something else.
fn read(mut lines: impl BufRead, store: &Store) -> Result<(usize, usize)> {
    let (mut events, mut invalid) = (0, 0);
    let mut batch = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let end = lines.read_until(b'\n', &mut line)? == 0;
        if !end {
            match Event::from_json(&line) {
                Ok(e) if e.verify().is_ok() && is_stored(e.kind.as_u16()) => batch.push(e),
                _ => invalid += 1,
            }
        }
        if batch.len() == BATCH || end {
            store.save_all(&batch)?;
            events += batch.len();
            batch.clear();
        }
        if end {
            return Ok((events, invalid));
        }
    }
}

struct Exporter {
    path: PathBuf,
    unpacked: bool,
}

impl Exporter {
    /// The one beside the relay, for who built it from source, or the one
    /// inside.
    fn find(dir: &Path) -> Result<Self> {
        let beside = std::env::current_exe()?.with_file_name(EXPORTER);
        if beside.exists() {
            return Ok(Self { path: beside, unpacked: false });
        }
        let Some(program) = BUILT_IN else {
            bail!(
                "this relay was built without the exporter: build it with Go (`cd migrate && go build -o {} .`) \
                 and start the relay again, or use a released binary",
                beside.display()
            );
        };
        let e = Self { path: dir.join(EXPORTER), unpacked: true };
        // Left over from a start that was cut short, maybe still running.
        let _ = std::fs::remove_file(&e.path);
        let mut options = crate::private_file();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o700);
        options.open(&e.path)?.write_all(program).with_context(|| format!("writing {}", e.path.display()))?;
        Ok(e)
    }
}

impl Drop for Exporter {
    fn drop(&mut self) {
        if self.unpacked {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
