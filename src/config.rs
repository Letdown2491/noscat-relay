//! Settings, from the environment (`.env.example` describes each).

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;

use crate::conn::MAX_MESSAGE;
use crate::members::MemberSource;

#[derive(Debug, Clone)]
pub struct Config {
    /// The public URL: logins (NIP-42) must name it.
    pub url: String,
    pub listen: String,
    pub working_dir: PathBuf,
    pub members_file: Option<PathBuf>,
    pub members_command: Option<String>,
    pub members_refresh_secs: u64,
    /// `#h` routing ids served, lowercase; empty for any.
    pub groups: HashSet<String>,
    pub retention_days: u64,
    /// Accepted clock skew.
    pub window_secs: u64,
    pub member_rate: u32,
    pub join_rate: u32,
    pub max_content: usize,
    pub trusted_proxies: Vec<IpNet>,
    pub stun_addr: Option<String>,
    pub stun_rate: u32,
    pub name: String,
    pub description: String,
    pub pubkey: Option<String>,
    pub contact: Option<String>,
    pub icon: Option<String>,
    pub banner: Option<String>,
    /// For a host program, which may run on a phone: how much to store, the
    /// oldest group messages and gift wraps going first, and how many KB one
    /// member may add in an hour. 0 for no limit.
    pub max_store_bytes: u64,
    pub member_kb_per_hour: u32,
    /// Log in devices whose clock is off. For a host program that knows who
    /// is at the other end.
    pub any_clock: bool,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// An empty value counts as unset.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = &|k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let list = |k: &str| -> Vec<String> {
            get(k).iter().flat_map(|v| v.split(',')).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
        };
        Ok(Self {
            url: get("RELAY_URL").unwrap_or_default(),
            listen: get("RELAY_PORT").unwrap_or_else(|| "127.0.0.1:3340".into()),
            working_dir: get("WORKING_DIR").unwrap_or_else(|| "./noscat-relay-data".into()).into(),
            members_file: get("MEMBERS_FILE").map(Into::into),
            members_command: get("MEMBERS_COMMAND"),
            members_refresh_secs: number(get, "MEMBERS_REFRESH_SECONDS", 60)?,
            groups: list("GROUPS").iter().map(|g| g.to_lowercase()).collect(),
            retention_days: number(get, "RETENTION_DAYS", 30)?,
            window_secs: number::<u64>(get, "ACCEPT_WINDOW_IN_MINUTES", 15)? * 60,
            member_rate: number(get, "MEMBER_RATE_PER_MINUTE", 120)?,
            join_rate: number(get, "JOIN_RATE_PER_MINUTE", 10)?,
            max_content: match number(get, "MAX_CONTENT_KB", 256)? {
                0 => MAX_MESSAGE,
                kb => usize::saturating_mul(kb, 1024).min(MAX_MESSAGE),
            },
            trusted_proxies: list("TRUSTED_PROXIES")
                .iter()
                .map(|s| {
                    s.parse::<IpNet>()
                        .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                        .with_context(|| format!("TRUSTED_PROXIES: {s:?} is not an address"))
                })
                .collect::<Result<_>>()?,
            stun_addr: get("STUN_ADDR"),
            stun_rate: number(get, "STUN_RATE_PER_MINUTE", 60)?,
            name: get("RELAY_NAME").unwrap_or_else(|| "noscat relay".into()),
            description: get("RELAY_DESCRIPTION").unwrap_or_else(|| "A members-only relay for a noscat mesh".into()),
            pubkey: get("RELAY_PUBKEY"),
            contact: get("RELAY_CONTACT"),
            icon: get("RELAY_ICON"),
            banner: get("RELAY_BANNER"),
            max_store_bytes: 0,
            member_kb_per_hour: 0,
            any_clock: false,
        })
    }

    /// What running needs (importing events does not).
    pub fn check(&self) -> Result<()> {
        if !self.url.starts_with("wss://") && !self.url.starts_with("ws://") {
            bail!("RELAY_URL must be the relay's public wss:// URL (NIP-42 logins are checked against it)");
        }
        ensure!(
            self.members_file.is_some() || self.members_command.is_some(),
            "set MEMBERS_FILE or MEMBERS_COMMAND: the relay serves mesh members only"
        );
        ensure!(self.members_refresh_secs > 0, "MEMBERS_REFRESH_SECONDS must be at least 1");
        ensure!(self.window_secs > 0, "ACCEPT_WINDOW_IN_MINUTES must be at least 1");
        ensure!(self.member_rate > 0, "MEMBER_RATE_PER_MINUTE must be at least 1");
        ensure!(self.retention_days > 0, "RETENTION_DAYS must be at least 1");
        Ok(())
    }

    pub fn database(&self) -> PathBuf {
        self.working_dir.join("events.db")
    }

    pub(crate) fn member_source(&self) -> MemberSource {
        MemberSource {
            file: self.members_file.clone(),
            command: self.members_command.clone(),
            cache: Some(self.working_dir.join("members.cache")),
        }
    }
}

fn number<T: FromStr>(get: &impl Fn(&str) -> Option<String>, key: &str, default: T) -> Result<T> {
    match get(key) {
        None => Ok(default),
        Some(v) => v.parse().ok().with_context(|| format!("{key}: {v:?} is not a number it can be")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(pairs: &[(&str, &str)]) -> Result<Config> {
        Config::from_lookup(|k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_string()))
    }

    #[test]
    fn defaults_and_what_is_required() {
        let c = with(&[("RELAY_PUBKEY", "")]).unwrap();
        assert_eq!((c.listen.as_str(), c.retention_days, c.max_content), ("127.0.0.1:3340", 30, 256 << 10));
        assert!(c.pubkey.is_none());
        assert!(c.check().is_err());
        assert!(with(&[("RELAY_URL", "wss://r"), ("MEMBERS_FILE", "m")]).unwrap().check().is_ok());
        assert!(with(&[("RELAY_URL", "https://r"), ("MEMBERS_FILE", "m")]).unwrap().check().is_err());
        assert!(with(&[("RELAY_URL", "wss://r")]).unwrap().check().is_err());
        for k in ["ACCEPT_WINDOW_IN_MINUTES", "MEMBER_RATE_PER_MINUTE", "RETENTION_DAYS"] {
            let c = with(&[("RELAY_URL", "wss://r"), ("MEMBERS_FILE", "m"), (k, "0")]).unwrap();
            assert!(c.check().is_err(), "{k}=0 would refuse or delete everything");
        }
    }

    #[test]
    fn no_content_limit_leaves_that_of_a_message() {
        assert_eq!(with(&[("MAX_CONTENT_KB", "0")]).unwrap().max_content, MAX_MESSAGE);
    }

    #[test]
    fn bad_values_are_errors() {
        assert!(with(&[("RETENTION_DAYS", "soon")]).is_err());
        assert!(with(&[("JOIN_RATE_PER_MINUTE", "-1")]).is_err());
        assert!(with(&[("TRUSTED_PROXIES", "nonsense")]).is_err());
        let c = with(&[("TRUSTED_PROXIES", "172.16.0.0/12, 10.0.0.9 ,fc00::/7")]).unwrap();
        assert_eq!(c.trusted_proxies.len(), 3);
    }
}
