use std::io::IsTerminal;

use anyhow::{Result, bail};
use noscat_relay::{Config, Relay};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage: noscat-relay              run the relay (settings: .env.example)
       noscat-relay --version";

fn main() -> Result<()> {
    // A local .env for bare runs; real environment variables (systemd, docker)
    // take precedence.
    let env = std::fs::read_to_string(".env").map(|t| dotenvy::from_read(quoted(&t).as_bytes()));
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_target(false)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .init();
    match env {
        Ok(Err(e)) => tracing::warn!("could not read all of .env: {e}"),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => tracing::warn!("could not read .env: {e}"),
        _ => {}
    }

    match std::env::args().skip(1).collect::<Vec<_>>().iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => run(),
        ["--version" | "-V"] => {
            println!("noscat-relay {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["--help" | "-h"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
}

/// Values with spaces need no quotes, as with systemd and the Go relay.
fn quoted(env: &str) -> String {
    let line = |l: &str| match l.split_once('=') {
        Some((k, v)) if !k.trim_start().starts_with('#') => {
            let v = v.split(" #").next().unwrap_or_default().trim();
            if v.contains(char::is_whitespace) && !v.starts_with(['"', '\'']) {
                format!("{k}=\"{}\"\n", v.replace('\\', "\\\\").replace('"', "\\\""))
            } else {
                format!("{l}\n")
            }
        }
        _ => format!("{l}\n"),
    };
    env.lines().map(line).collect()
}

#[tokio::main]
async fn run() -> Result<()> {
    tracing::info!("noscat-relay {}", env!("CARGO_PKG_VERSION"));
    allow_many_files();
    let relay = Relay::open(Config::from_env()?)?;
    relay.run(stop_signal()?).await
}

/// Every connection is an open file, and the usual limit of 1024 is only the
/// soft one.
#[cfg(unix)]
fn allow_many_files() {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls only use `l`, which outlives them.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut l) == 0 {
            l.rlim_cur = l.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const l);
        }
    }
}

#[cfg(not(unix))]
fn allow_many_files() {}

#[cfg(unix)]
fn stop_signal() -> Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    })
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn stop_signal() -> Result<impl Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_with_spaces_needs_no_quotes() {
        let env = "# A=b c\nA=/bin/x mesh members # why\nB=\"d e\"\nC='f g' # h\nD=say \"hi\" now\nE=\nF=i\n";
        let read: Vec<_> = dotenvy::from_read_iter(quoted(env).as_bytes()).map(Result::unwrap).collect();
        let want =
            [("A", "/bin/x mesh members"), ("B", "d e"), ("C", "f g"), ("D", "say \"hi\" now"), ("E", ""), ("F", "i")];
        assert_eq!(read, want.map(|(k, v)| (k.to_string(), v.to_string())));
    }
}
