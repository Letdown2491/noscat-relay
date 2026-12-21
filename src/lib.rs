//! A members-only Nostr relay for one Noscat mesh.
//!
//! [`Relay::open`] takes a [`Config`] and [`Relay::run`] serves until told to
//! stop, so the relay runs as its own process (`main.rs`) or inside another.

mod config;
mod conn;
mod http;
mod limit;
mod members;
mod policy;
mod store;
mod stun;
mod upgrade;

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::future::Future;
use std::hash::RandomState;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use nostr::prelude::*;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, watch};
use tracing::{info, warn};

pub use config::Config;
pub use http::Embedded;
use members::Members;
use policy::Policy;
pub use policy::{NOT_A_MEMBER, stored_size};
use store::Store;

/// Live events one connection may fall behind by before it is dropped (it
/// reconnects and catches up, rather than miss some without knowing).
const LIVE_QUEUE: usize = 4096;
const GUEST_TURNS: usize = 2;
const PRUNE_EVERY: Duration = Duration::from_secs(3600);

/// An event just stored, with the JSON every subscriber gets.
pub(crate) struct Live {
    pub event: Event,
    pub json: String,
}

pub struct Relay {
    pub(crate) config: Config,
    pub(crate) store: Arc<Store>,
    pub(crate) policy: Policy,
    pub(crate) live: broadcast::Sender<Arc<Live>>,
    /// Turns at the store for keys that are not members.
    pub(crate) guests: Arc<Semaphore>,
    /// Makes numbers of addresses that nobody can turn back.
    pub(crate) sources: RandomState,
}

impl Relay {
    pub fn open(config: Config) -> Result<Arc<Self>> {
        config.check()?;
        Self::open_embedded(config)
    }

    /// For a host program that sets the members itself.
    pub fn open_embedded(config: Config) -> Result<Arc<Self>> {
        let dir = &config.working_dir;
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let db = config.database();
        let new = !db.exists();
        let store = Store::open(&db).with_context(|| format!("opening {}", db.display()))?;
        upgrade::from_go(&config, &store)?;
        if new && store.moved()?.is_none() {
            let dir = std::path::absolute(dir)?;
            info!("starting with a new, empty database: nothing from an earlier relay in {}", dir.display());
        }
        info!("storage: {}, retention {} days", db.display(), config.retention_days);
        let members = Arc::new(Members::new(config.member_source()));
        Ok(Arc::new(Self {
            policy: Policy::new(&config, members),
            store: Arc::new(store),
            live: broadcast::channel(LIVE_QUEUE).0,
            guests: Arc::new(Semaphore::new(GUEST_TURNS)),
            sources: RandomState::new(),
            config,
        }))
    }

    /// Serve until `shutdown` resolves, then let connections finish.
    pub async fn run(self: Arc<Self>, shutdown: impl Future<Output = ()>) -> Result<()> {
        let members = self.policy.members.clone();
        members.load_cache();
        let listener = bind(&self.config.listen).await?;
        info!("listening on {} for {}", listener.local_addr()?, self.config.url);

        let (stop, stopping) = watch::channel(false);
        let refresh = Duration::from_secs(self.config.members_refresh_secs);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move { members.refresh(refresh).await });
        tasks.spawn(self.clone().prune_loop());
        let stun = match &self.config.stun_addr {
            Some(addr) => Some(stun::Server::bind(addr, self.config.stun_rate).await.context("STUN")?),
            None => None,
        };
        if let Some(s) = stun {
            tasks.spawn(s.serve());
        }

        let serve = http::serve(listener, self.clone(), stopping);
        tokio::pin!(serve, shutdown);
        tokio::select! {
            () = &mut serve => {}
            // They run for as long as the relay does. Without one (no
            // pruning, a member list that stands still) it is better to
            // stop and be started again.
            Some(r) = tasks.join_next() => {
                r.context("a background task ended")?;
                bail!("a background task ended");
            }
            () = &mut shutdown => {
                info!("shutting down");
                let _ = stop.send(true);
                serve.await;
            }
        }
        tasks.shutdown().await;
        Ok(())
    }

    pub fn set_members(&self, members: HashSet<PublicKey>) {
        self.policy.members.set(members);
    }

    /// Those of `ids` this relay holds.
    pub async fn held(&self, ids: Vec<EventId>) -> Result<HashSet<EventId>> {
        let mut out = HashSet::new();
        for some in ids.chunks(200) {
            let f = Filter::new().ids(some.to_vec());
            let found = self
                .db(move |s| {
                    let found = s.find(&f, 200)?;
                    Ok(found.iter().map(|x| EventId::from_byte_array(x.id)).collect::<Vec<_>>())
                })
                .await?;
            out.extend(found);
        }
        Ok(out)
    }

    /// Keep an event the host program got elsewhere; true when it is new.
    pub async fn keep(&self, e: &Event) -> Result<bool> {
        let newest = Timestamp::now().as_secs() + self.config.window_secs;
        if stored_size(e) > self.config.max_content + policy::ROOM_FOR_TAGS || e.created_at.as_secs() > newest {
            return Ok(false);
        }
        let stored = e.clone();
        let new = matches!(self.db(move |s| s.save(&stored, &[], None)).await?, store::Saved::New);
        if new {
            let _ = self.live.send(Arc::new(Live { event: e.clone(), json: e.as_json() }));
        }
        Ok(new)
    }

    /// Pruning, and STUN when configured, for as long as it is polled.
    pub async fn background(self: Arc<Self>) -> Result<()> {
        if let Some(addr) = &self.config.stun_addr {
            // The relay does without it: the port may be taken.
            match stun::Server::bind(addr, self.config.stun_rate).await {
                // Together, so that both stop when this is dropped.
                Ok(s) => {
                    tokio::join!(s.serve(), self.prune_loop());
                    return Ok(());
                }
                Err(e) => warn!("no STUN on {addr}: {e:#}"),
            }
        }
        self.prune_loop().await;
        Ok(())
    }

    async fn prune_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(PRUNE_EVERY);
        loop {
            tick.tick().await;
            let cutoff = Timestamp::now().as_secs().saturating_sub(self.config.retention_days * 86400);
            let members = self.policy.members.all();
            let max = match self.config.max_store_bytes {
                0 => u64::MAX,
                n => n,
            };
            match self.db(move |s| Ok(s.prune(cutoff, &members)? + s.shrink(max)?)).await {
                Ok(0) => {}
                Ok(n) => info!("pruned {n} events"),
                Err(e) => warn!("prune: {e}"),
            }
        }
    }

    /// Run a store operation off the async threads.
    pub(crate) async fn db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Store) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            if store.is_closed() {
                bail!("the relay is closed");
            }
            Ok(f(&store)?)
        })
        .await?
    }

    /// Close the relay's database files now. An embedding program calls it
    /// when it stops, so its data folder can be deleted at once (on Windows
    /// an open file cannot be). Anything asked of the store afterwards fails.
    pub async fn close(&self) {
        let store = self.store.clone();
        let _ = tokio::task::spawn_blocking(move || store.close()).await;
    }
}

/// Resolves once the relay is told to stop.
async fn stopped(stopping: &mut watch::Receiver<bool>) {
    let _ = stopping.wait_for(|s| *s).await;
}

/// What a panic elsewhere left behind is still whole: nothing here breaks
/// off halfway through a change.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// For writing files only this user may read: who talks to whom, and when.
fn private_file() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

/// `:port` means every interface, as it did for the Go relay.
fn addresses(listen: &str) -> Vec<String> {
    if listen.starts_with(':') {
        vec![format!("[::]{listen}"), format!("0.0.0.0{listen}")]
    } else {
        vec![listen.to_string()]
    }
}

async fn bind(listen: &str) -> Result<TcpListener> {
    let mut last = None;
    for a in addresses(listen) {
        match TcpListener::bind(&a).await {
            Ok(l) => return Ok(l),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("at least one address")).with_context(|| format!("listening on {listen}"))
}
