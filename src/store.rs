//! The events, in one SQLite file.
//!
//! The relay holds a few kinds and answers few shapes of query, so the
//! indexes match those: a tag's events by kind and time (a group's messages,
//! a device's gift wraps), an author's by kind, and a kind's by time (for
//! pruning). Every write is synced to disk: a lost commit would split the
//! mesh.

use std::collections::{BTreeSet, BinaryHeap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nostr::prelude::*;
use rusqlite::{Connection, OptionalExtension, Result, Statement, Transaction, params, params_from_iter, types::Value};

use crate::policy::{DELETION, GIFT_WRAP, GROUP, INBOX, KEY_PACKAGE, RELAY_LIST, expires, tag_value};
use crate::{lock, private_file};

const SCHEMA: i64 = 1;
const READERS: usize = 4;
/// Rows one prune step deletes before letting other writes in.
const PRUNE_STEP: usize = 1000;
/// How much event JSON [`Store::page`] returns at once.
const PAGE_BYTES: usize = 256 << 10;
/// Longer queries are not kept prepared. Their text differs with the number
/// of values asked for, and one with thousands takes about a megabyte.
const KEEP_SQL: usize = 1000;
/// The room on disk for events from keys that were not members, all
/// together. Anyone may log in and publish a join request; a real one is a
/// few KB.
const GUEST_BYTES: i64 = 64 << 20;
/// What a tag takes in the indexes besides its text, about.
const TAG_BYTES: usize = 100;
/// The longest a query may take. The relay's own take milliseconds.
const QUERY_MAX: Duration = Duration::from_secs(5);
/// How many instructions SQLite runs between looks at the clock.
const CLOCK_EVERY: i32 = 100_000;
/// What the write-ahead log shrinks back to after a burst.
const LOG_BYTES: i64 = 16 << 20;

pub struct Store {
    writer: Mutex<Connection>,
    /// Those not in use.
    readers: Mutex<Vec<Connection>>,
    returned: Condvar,
    guest_room: i64,
    /// Set by [`Store::close`]: its files are closed.
    closed: AtomicBool,
}

/// Where an event that is not from a member came from.
pub struct Guest {
    /// Who the members are now.
    pub members: HashSet<PublicKey>,
    /// Stands for the sender's address; means nothing after a restart.
    pub source: i64,
}

/// A reader on loan.
struct Reader<'a> {
    store: &'a Store,
    c: Option<Connection>,
}

impl std::ops::Deref for Reader<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.c.as_ref().expect("held until dropped")
    }
}

impl Drop for Reader<'_> {
    fn drop(&mut self) {
        // A reader out when the store closed is closed with it. Checked
        // under the pool's lock, which `close` takes after marking the store
        // closed, so none comes back after the pool was emptied.
        let mut free = lock(&self.store.readers);
        if !self.store.is_closed() {
            free.extend(self.c.take());
        }
        drop(free);
        self.store.returned.notify_one();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    New,
    Duplicate,
    /// A newer version of this replaceable event is stored.
    Superseded,
}

/// A stored event that matches: its row, time and id.
#[derive(Debug, Clone, Copy)]
pub struct Found {
    pub row: i64,
    pub at: u64,
    pub id: [u8; 32],
}

/// Part of an answer, in one piece of memory: thousands of small ones at a
/// time leave the heap full of holes.
pub struct Page {
    pub text: String,
    /// Where each event's text ends.
    pub ends: Vec<usize>,
    /// How many of the events asked for it covers.
    pub covers: usize,
}

fn connect(path: &Path) -> Result<Connection> {
    let c = Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(10))?;
    c.set_prepared_statement_cache_capacity(64);
    // In KB. The system caches the file anyway, and these pages, allocated
    // one by one, keep the heap from shrinking.
    c.pragma_update(None, "cache_size", -512)?;
    Ok(c)
}

/// SQLite's integers are signed; a time past that is as good as never.
fn int(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        // SQLite gives its other files the same mode.
        private_file().open(path)?;
        let c = connect(path)?;
        // Only takes hold before the first table.
        c.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.pragma_update(None, "synchronous", "FULL")?;
        c.pragma_update(None, "journal_size_limit", LOG_BYTES)?;
        let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA {
            anyhow::bail!("made by a newer noscat-relay (layout {version})");
        }
        c.execute_batch(
            "BEGIN;
             CREATE TABLE IF NOT EXISTS events (
                 row INTEGER PRIMARY KEY AUTOINCREMENT, -- never used twice
                 id BLOB NOT NULL UNIQUE,
                 pubkey BLOB NOT NULL,
                 kind INTEGER NOT NULL,
                 at INTEGER NOT NULL,
                 expires INTEGER,
                 slot TEXT,          -- replaceable events: the d tag, or ''
                 json TEXT NOT NULL,
                 guest INTEGER NOT NULL DEFAULT 0, -- its size, if not from a member
                 source INTEGER NOT NULL DEFAULT 0, -- and what stands for where it came from
                 UNIQUE (pubkey, kind, slot)
             );
             CREATE INDEX IF NOT EXISTS events_kind ON events (kind, at);
             CREATE INDEX IF NOT EXISTS events_expires ON events (expires) WHERE expires IS NOT NULL;
             CREATE TABLE IF NOT EXISTS tags (
                 name TEXT NOT NULL,
                 value TEXT NOT NULL,
                 kind INTEGER NOT NULL,
                 at INTEGER NOT NULL,
                 row INTEGER NOT NULL,
                 PRIMARY KEY (name, value, kind, at, row)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS tags_row ON tags (row);
             CREATE INDEX IF NOT EXISTS events_guest ON events (source, row, guest) WHERE guest > 0;
             CREATE TABLE IF NOT EXISTS moved (old TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS guests (bytes INTEGER NOT NULL);
             INSERT INTO guests SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM guests);
             CREATE TRIGGER IF NOT EXISTS guest_in AFTER INSERT ON events WHEN new.guest > 0
                 BEGIN UPDATE guests SET bytes = bytes + new.guest; END;
             CREATE TRIGGER IF NOT EXISTS guest_out AFTER DELETE ON events WHEN old.guest > 0
                 BEGIN UPDATE guests SET bytes = bytes - old.guest; END;
             CREATE TRIGGER IF NOT EXISTS guest_joined AFTER UPDATE OF guest ON events
                 BEGIN UPDATE guests SET bytes = bytes - old.guest + new.guest; END;
             PRAGMA user_version = 1;
             COMMIT;",
        )?;
        let readers = (0..READERS)
            .map(|_| {
                let c = connect(path)?;
                c.pragma_update(None, "query_only", true)?;
                Ok(c)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            writer: Mutex::new(c),
            readers: Mutex::new(readers),
            returned: Condvar::new(),
            guest_room: GUEST_BYTES,
            closed: AtomicBool::new(false),
        })
    }

    /// Close the database files now, rather than when the last handle to
    /// the store goes: a file that is still open cannot be deleted on
    /// Windows. What is still running finishes first; anything after fails.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(empty) = Connection::open_in_memory() {
            // The writer's connection closes last, which folds the
            // write-ahead log into the database and removes it.
            lock(&self.readers).clear();
            drop(std::mem::replace(&mut *lock(&self.writer), empty));
        }
        self.returned.notify_all();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// What the old relay's database looked like when its events were moved
    /// into this store.
    pub fn moved(&self) -> Result<Option<String>> {
        lock(&self.writer).query_row("SELECT old FROM moved", [], |r| r.get(0)).optional()
    }

    pub fn set_moved(&self, old: &str) -> Result<()> {
        let mut w = lock(&self.writer);
        let tx = w.transaction()?;
        tx.execute("DELETE FROM moved", [])?;
        tx.execute("INSERT INTO moved VALUES (?)", [old])?;
        tx.commit()
    }

    fn reader(&self) -> Result<Reader<'_>> {
        let mut free = lock(&self.readers);
        loop {
            if self.is_closed() {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISUSE),
                    Some("the store is closed".into()),
                ));
            }
            if let Some(c) = free.pop() {
                let mut r = Reader { store: self, c: Some(c) };
                let until = Instant::now() + QUERY_MAX;
                let c = r.c.as_mut().expect("just put there");
                c.progress_handler(CLOCK_EVERY, Some(move || Instant::now() > until))?;
                return Ok(r);
            }
            free = self.returned.wait(free).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Save many in one transaction.
    pub fn save_all(&self, events: &[Event]) -> Result<()> {
        let mut w = lock(&self.writer);
        let tx = w.transaction()?;
        for e in events {
            save(&tx, e)?;
        }
        tx.commit()
    }

    /// Save an event. A deletion request also removes its author's key
    /// packages in `slots`, up to its time. An event from a key that is not a
    /// member counts towards the room those share.
    pub fn save(&self, e: &Event, slots: &[String], guest: Option<&Guest>) -> Result<Saved> {
        let mut w = lock(&self.writer);
        let tx = w.transaction()?;
        for slot in slots {
            let rows = rows(
                &tx,
                "SELECT row FROM events WHERE pubkey = ? AND kind = ? AND slot = ? AND at <= ?",
                params![e.pubkey.as_bytes(), KEY_PACKAGE, slot, int(e.created_at.as_secs())],
            )?;
            remove(&tx, &rows)?;
        }
        let r = save(&tx, e)?;
        if let (Saved::New, Some(g)) = (&r, guest) {
            count_guest(&tx, e, g.source)?;
            make_room(&tx, self.guest_room, &g.members)?;
        }
        tx.commit()?;
        Ok(r)
    }

    /// Unexpired events that match, newest first (ties by id), up to
    /// `limit`.
    pub fn find(&self, f: &Filter, limit: usize) -> Result<Vec<Found>> {
        if matches_nothing(f) || limit == 0 {
            return Ok(Vec::new());
        }
        let (sql, args) = select(f, limit);
        let c = self.reader()?;
        let run = |q: &mut Statement| {
            let found = q.query_map(params_from_iter(&args), |r| {
                Ok(Found { row: r.get(0)?, at: r.get::<_, i64>(1)?.unsigned_abs(), id: r.get(2)? })
            })?;
            found.collect()
        };
        if sql.len() > KEEP_SQL { run(&mut c.prepare(&sql)?) } else { run(&mut *c.prepare_cached(&sql)?) }
    }

    /// The JSON of the first of `found`, each between `before` and `after`,
    /// about [`PAGE_BYTES`] of it. Events gone meanwhile are left out.
    pub fn page(&self, found: &[Found], before: &str, after: &str) -> Result<Page> {
        let c = self.reader()?;
        let mut q = c.prepare_cached("SELECT json FROM events WHERE row = ? AND id = ?")?;
        let mut page = Page { text: String::with_capacity(PAGE_BYTES * 5 / 4), ends: Vec::new(), covers: 0 };
        for f in found {
            page.covers += 1;
            let mut rows = q.query(params![f.row, f.id])?;
            if let Some(r) = rows.next()? {
                page.text += before;
                page.text += r.get_ref(0)?.as_str()?;
                page.text += after;
                page.ends.push(page.text.len());
            }
            if page.text.len() >= PAGE_BYTES {
                break;
            }
        }
        Ok(page)
    }

    /// Delete group messages, gift wraps and deletion requests up to
    /// `cutoff`, and key packages and relay lists as old from keys that are
    /// not members (anyone may publish those; members' own are one per
    /// device, and stay), and what has expired. An empty member list means
    /// it is not known yet: nobody is a stranger then.
    pub fn prune(&self, cutoff: u64, members: &HashSet<PublicKey>) -> Result<usize> {
        let cutoff = int(cutoff);
        let mut doomed = Vec::new();
        {
            let c = self.reader()?;
            for k in [GROUP, GIFT_WRAP, DELETION] {
                doomed.extend(rows(&c, "SELECT row FROM events WHERE kind = ? AND at <= ?", params![k, cutoff])?);
            }
            let now = int(Timestamp::now().as_secs());
            doomed.extend(rows(&c, "SELECT row FROM events WHERE expires <= ?", params![now])?);
            if !members.is_empty() {
                let mut q = c.prepare("SELECT row, pubkey FROM events WHERE kind IN (?, ?, ?) AND at <= ?")?;
                let old = q.query_map(params![KEY_PACKAGE, RELAY_LIST, INBOX, cutoff], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, [u8; 32]>(1)?))
                })?;
                for r in old {
                    let (row, pk) = r?;
                    if !members.contains(&PublicKey::from_byte_array(pk)) {
                        doomed.push(row);
                    }
                }
            }
        }
        doomed.sort_unstable();
        doomed.dedup();
        self.drop_rows(&doomed)?;
        Ok(doomed.len())
    }

    fn drop_rows(&self, doomed: &[i64]) -> Result<()> {
        for step in doomed.chunks(PRUNE_STEP) {
            let mut w = lock(&self.writer);
            let tx = w.transaction()?;
            remove(&tx, step)?;
            tx.commit()?;
        }
        if !doomed.is_empty() {
            // Give the freed pages back to the disk: one a step, so step
            // through them all.
            let w = lock(&self.writer);
            let mut q = w.prepare("PRAGMA incremental_vacuum")?;
            let mut pages = q.query([])?;
            while pages.next()?.is_some() {}
        }
        Ok(())
    }

    /// Bytes in use, free pages aside.
    pub fn size(&self) -> Result<u64> {
        let c = self.reader()?;
        let get = |p: &str| c.query_row(&format!("PRAGMA {p}"), [], |r| r.get::<_, i64>(0));
        let pages = get("page_count")? - get("freelist_count")?;
        Ok(u64::try_from(pages * get("page_size")?).unwrap_or_default())
    }

    /// Drop the oldest group messages and gift wraps until what is stored
    /// takes at most `max` bytes.
    pub fn shrink(&self, max: u64) -> Result<usize> {
        let mut gone = 0;
        while self.size()? > max {
            let oldest = {
                let c = self.reader()?;
                rows(
                    &c,
                    "SELECT row FROM events WHERE kind IN (?, ?) ORDER BY at LIMIT ?",
                    params![GROUP, GIFT_WRAP, int(PRUNE_STEP as u64)],
                )?
            };
            if oldest.is_empty() {
                break;
            }
            self.drop_rows(&oldest)?;
            gone += oldest.len();
        }
        Ok(gone)
    }
}

fn rows(c: &Connection, sql: &str, p: impl rusqlite::Params) -> Result<Vec<i64>> {
    c.prepare_cached(sql)?.query_map(p, |r| r.get(0))?.collect()
}

fn remove(tx: &Transaction, rows: &[i64]) -> Result<()> {
    let mut tags = tx.prepare_cached("DELETE FROM tags WHERE row = ?")?;
    let mut events = tx.prepare_cached("DELETE FROM events WHERE row = ?")?;
    for r in rows {
        tags.execute([r])?;
        events.execute([r])?;
    }
    Ok(())
}

/// Count the event just saved towards the guests' room, as what it takes on
/// disk: a tag is in the JSON and in two indexes.
fn count_guest(tx: &Transaction, e: &Event, source: i64) -> Result<()> {
    let tags =
        e.tags.iter().map(Tag::as_slice).map(|t| TAG_BYTES + 2 * t.iter().take(2).map(String::len).sum::<usize>());
    let size = int((e.as_json().len() + tags.sum::<usize>()) as u64);
    tx.prepare_cached("UPDATE events SET guest = ?, source = ? WHERE id = ?")?.execute(params![
        size,
        source,
        e.id.as_bytes()
    ])?;
    Ok(())
}

/// When guests fill their room, the oldest events of whoever takes the most
/// of it go. Refusing new ones, or dropping simply the oldest, would let a
/// flood from a few addresses keep real devices from joining. Frees a bit
/// more than needed, so that this is rare.
fn make_room(tx: &Transaction, room: i64, members: &HashSet<PublicKey>) -> Result<()> {
    let bytes: i64 = tx.prepare_cached("SELECT bytes FROM guests")?.query_row([], |r| r.get(0))?;
    if bytes <= room {
        return Ok(());
    }
    {
        // What a device published before it joined is a member's now, and
        // stays. (The + keeps SQLite on the index by key.)
        let mut q = tx.prepare_cached("UPDATE events SET guest = 0 WHERE pubkey = ? AND +guest > 0")?;
        for m in members {
            q.execute([m.as_bytes()])?;
        }
    }
    let mut sources: BinaryHeap<(i64, i64)> = tx
        .prepare_cached("SELECT sum(guest), source FROM events WHERE guest > 0 GROUP BY source")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_>>()?;
    let mut left: i64 = sources.iter().map(|(n, _)| n).sum();
    while left > room / 16 * 15
        && let Some((held, source)) = sources.pop()
    {
        let (row, size): (i64, i64) = tx
            .prepare_cached("SELECT row, guest FROM events WHERE guest > 0 AND source = ? ORDER BY row LIMIT 1")?
            .query_row([source], |r| Ok((r.get(0)?, r.get(1)?)))?;
        remove(tx, &[row])?;
        left -= size;
        if held > size {
            sources.push((held - size, source));
        }
    }
    tx.prepare_cached("UPDATE guests SET bytes = ?")?.execute([left])?;
    Ok(())
}

fn save(tx: &Transaction, e: &Event) -> Result<Saved> {
    let (id, kind, at) = (e.id.as_bytes(), e.kind.as_u16(), int(e.created_at.as_secs()));
    if tx.prepare_cached("SELECT 1 FROM events WHERE id = ?")?.exists([id])? {
        return Ok(Saved::Duplicate);
    }
    let slot = if e.kind.is_addressable() {
        Some(tag_value(e, "d").unwrap_or_default())
    } else {
        e.kind.is_replaceable().then_some("")
    };
    if let Some(slot) = slot {
        let held: Option<(i64, i64, [u8; 32])> = tx
            .prepare_cached("SELECT row, at, id FROM events WHERE pubkey = ? AND kind = ? AND slot = ?")?
            .query_row(params![e.pubkey.as_bytes(), kind, slot], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        if let Some((row, held_at, held_id)) = held {
            // NIP-01: at the same second, the lower id stays.
            if held_at > at || (held_at == at && held_id < *id) {
                return Ok(Saved::Superseded);
            }
            remove(tx, &[row])?;
        }
    }
    tx.prepare_cached("INSERT INTO events (id, pubkey, kind, at, expires, slot, json) VALUES (?, ?, ?, ?, ?, ?, ?)")?
        .execute(params![id, e.pubkey.as_bytes(), kind, at, expires(e).map(int), slot, e.as_json()])?;
    let row = tx.last_insert_rowid();
    let mut q = tx.prepare_cached("INSERT OR IGNORE INTO tags (name, value, kind, at, row) VALUES (?, ?, ?, ?, ?)")?;
    for t in e.tags.iter().map(Tag::as_slice) {
        if t.len() >= 2 && t[0].len() == 1 && t[0].as_bytes()[0].is_ascii_alphabetic() {
            q.execute(params![t[0], t[1], kind, at, row])?;
        }
    }
    Ok(Saved::New)
}

/// An empty list in a filter names nothing, so nothing matches; and there is
/// no text search here.
pub fn matches_nothing(f: &Filter) -> bool {
    f.search.is_some()
        || f.ids.as_ref().is_some_and(BTreeSet::is_empty)
        || f.authors.as_ref().is_some_and(BTreeSet::is_empty)
        || f.kinds.as_ref().is_some_and(BTreeSet::is_empty)
        || f.generic_tags.values().any(BTreeSet::is_empty)
}

/// The query for a filter. With a tag it starts from the tag index, which is
/// in time order for one value and kind; the rest are checked per event.
fn select(f: &Filter, limit: usize) -> (String, Vec<Value>) {
    let mut args: Vec<Value> = Vec::new();
    let mut conds: Vec<String> = Vec::new();
    let mut tags: Vec<_> = f.generic_tags.iter().collect();
    // Ids are the narrowest way in.
    let lead = if f.ids.is_some() { None } else { tags.pop() };
    let (from, order) = match lead {
        None => ("events e", "e.at DESC, e.id"),
        // CROSS JOIN: start from the tags, whatever the planner thinks.
        Some((name, values)) => {
            args.push(name.to_string().into());
            args.extend(values.iter().map(|v| v.clone().into()));
            conds.push(format!("t.name = ? AND t.value IN ({})", marks(values.len())));
            ("tags t CROSS JOIN events e ON e.row = t.row", "t.at DESC, e.id")
        }
    };
    let t = if lead.is_some() { "t" } else { "e" };
    if let Some(ids) = &f.ids {
        args.extend(ids.iter().map(|i| i.as_bytes().to_vec().into()));
        conds.push(format!("e.id IN ({})", marks(ids.len())));
    }
    if let Some(kinds) = &f.kinds {
        args.extend(kinds.iter().map(|k| i64::from(k.as_u16()).into()));
        conds.push(format!("{t}.kind IN ({})", marks(kinds.len())));
    }
    if let Some(authors) = &f.authors {
        args.extend(authors.iter().map(|a| a.as_bytes().to_vec().into()));
        conds.push(format!("e.pubkey IN ({})", marks(authors.len())));
    }
    if let Some(s) = f.since {
        args.push(int(s.as_secs()).into());
        conds.push(format!("{t}.at >= ?"));
    }
    if let Some(u) = f.until {
        args.push(int(u.as_secs()).into());
        conds.push(format!("{t}.at <= ?"));
    }
    for (name, values) in tags {
        args.push(name.to_string().into());
        args.extend(values.iter().map(|v| v.clone().into()));
        conds.push(format!(
            "EXISTS (SELECT 1 FROM tags x WHERE x.name = ? AND x.value IN ({}) AND x.kind = e.kind AND x.at = e.at AND x.row = e.row)",
            marks(values.len())
        ));
    }
    args.push(int(Timestamp::now().as_secs()).into());
    conds.push("(e.expires IS NULL OR e.expires > ?)".into());
    args.push(int(limit as u64).into());
    // An event can hold several of the values asked for.
    let distinct = if lead.is_some_and(|(_, v)| v.len() > 1) { "DISTINCT " } else { "" };
    let sql = format!(
        "SELECT {distinct}e.row, e.at, e.id FROM {from} WHERE {} ORDER BY {order} LIMIT ?",
        conds.join(" AND ")
    );
    (sql, args)
}

fn marks(n: usize) -> String {
    vec!["?"; n].join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    fn ev(k: &Keys, kind: u16, at: u64, tags: &[[&str; 2]]) -> Event {
        EventBuilder::new(Kind::from(kind), "")
            .tags(tags.iter().map(|t| Tag::parse(*t).unwrap()))
            .custom_created_at(Timestamp::from(at))
            .finalize(k)
            .unwrap()
    }

    fn open() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(&d.path().join("events.db")).unwrap();
        (d, s)
    }

    /// The store against a list in memory, over random events and filters.
    #[test]
    fn finds_what_a_plain_scan_finds() {
        let (_d, s) = open();
        let mut r = rand::rng();
        let keys: Vec<Keys> = (0..4).map(|_| Keys::generate()).collect();
        let kinds = [GROUP, GIFT_WRAP, RELAY_LIST, KEY_PACKAGE];
        let vals = ["a", "b", "c"];
        let mut all: Vec<Event> = Vec::new();
        for _ in 0..600 {
            let mut tags = Vec::new();
            for name in ["h", "p", "d"] {
                for _ in 0..r.random_range(0..3) {
                    tags.push([name, vals[r.random_range(0..3)]]);
                }
            }
            let e = ev(&keys[r.random_range(0..4)], kinds[r.random_range(0..4)], 1000 + r.random_range(0..200), &tags);
            if s.save(&e, &[], None).unwrap() == Saved::New {
                // What a new version replaces.
                let d = |e: &Event| {
                    let d = e.tags.iter().find(|t| t.as_slice()[0] == "d").map(|t| t.as_slice()[1].clone());
                    e.kind.is_addressable().then(|| d.unwrap_or_default())
                };
                if e.kind.is_replaceable() || e.kind.is_addressable() {
                    all.retain(|o| (o.pubkey, o.kind, d(o)) != (e.pubkey, e.kind, d(&e)));
                }
                all.push(e);
            }
        }
        all.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        let mut hits = 0;
        for _ in 0..1000 {
            let mut f = Filter::new();
            if r.random_bool(0.6) {
                f = f.kinds((0..r.random_range(1..3)).map(|_| Kind::from(kinds[r.random_range(0..4)])));
            }
            if r.random_bool(0.3) {
                f = f.authors((0..r.random_range(1..3)).map(|_| keys[r.random_range(0..4)].public_key()));
            }
            if r.random_bool(0.2) {
                f = f.ids((0..20).map(|_| all[r.random_range(0..all.len())].id));
            }
            for a in ['h', 'p', 'd'] {
                if r.random_bool(0.3) {
                    let v = (0..r.random_range(1..3)).map(|_| vals[r.random_range(0..3)]);
                    f = f.custom_tags(SingleLetterTag::from_char(a).unwrap(), v);
                }
            }
            if r.random_bool(0.3) {
                f = f.since(Timestamp::from(1000 + r.random_range(0..200)));
            }
            if r.random_bool(0.3) {
                f = f.until(Timestamp::from(1000 + r.random_range(0..200)));
            }
            let limit = r.random_range(1..80);
            let want: Vec<_> = all
                .iter()
                .filter(|e| f.match_event(e, MatchEventOptions::new()))
                .take(limit)
                .map(|e| *e.id.as_bytes())
                .collect();
            let got: Vec<_> = s.find(&f, limit).unwrap().iter().map(|f| f.id).collect();
            assert_eq!(got, want, "{}", f.as_json());
            hits += got.len();
        }
        assert!(hits > 1000, "the filters matched almost nothing");
    }

    #[test]
    fn at_one_second_the_lower_id_stays() {
        let (_d, s) = open();
        let k = Keys::generate();
        let mut two = [ev(&k, RELAY_LIST, 5, &[["r", "a"]]), ev(&k, RELAY_LIST, 5, &[["r", "b"]])];
        two.sort_by_key(|e| e.id);
        for order in [[0, 1], [1, 0]] {
            for i in order {
                s.save(&two[i], &[], None).unwrap();
            }
            let got = s.find(&Filter::new().kind(Kind::from(RELAY_LIST)), 10).unwrap();
            assert_eq!(got.iter().map(|f| f.id).collect::<Vec<_>>(), [*two[0].id.as_bytes()]);
        }
    }

    #[test]
    fn expired_events_are_not_served_and_go() {
        let (_d, s) = open();
        let now = Timestamp::now().as_secs();
        for at in [now - 5, now + 500] {
            s.save(&ev(&Keys::generate(), GROUP, now, &[["h", "a"], ["expiration", &at.to_string()]]), &[], None)
                .unwrap();
        }
        assert_eq!(s.find(&Filter::new(), 10).unwrap().len(), 1);
        assert_eq!(s.prune(0, &HashSet::new()).unwrap(), 1);
    }

    #[test]
    fn the_oldest_go_when_there_is_too_much() {
        let (_d, s) = open();
        let k = Keys::generate();
        s.save(&ev(&k, INBOX, 1, &[]), &[], None).unwrap();
        let long = "x".repeat(1000);
        for at in 0..3000 {
            s.save(&ev(&Keys::generate(), GROUP, 100 + at, &[["h", "a"], ["x", &long]]), &[], None).unwrap();
        }
        let max = s.size().unwrap() / 2;
        assert_eq!(s.shrink(u64::MAX).unwrap(), 0);
        assert!(s.shrink(max).unwrap() > 0);
        assert!(s.size().unwrap() <= max);
        let left = s.find(&Filter::new().kind(Kind::from(GROUP)), 3000).unwrap();
        assert!(left.len() > 500 && left.iter().all(|e| e.at > 1000), "{}", left.len());
        assert_eq!(s.find(&Filter::new().kind(Kind::from(INBOX)), 1).unwrap().len(), 1);
    }

    #[test]
    fn strangers_lists_go_and_members_stay() {
        let (_d, s) = open();
        let (m, x) = (Keys::generate(), Keys::generate());
        for k in [&m, &x] {
            for kind in [INBOX, KEY_PACKAGE] {
                s.save(&ev(k, kind, 100, &[["d", "0"]]), &[], None).unwrap();
            }
        }
        assert_eq!(s.prune(200, &HashSet::new()).unwrap(), 0, "no list yet: nobody is a stranger");
        assert_eq!(s.prune(99, &HashSet::from([m.public_key()])).unwrap(), 0);
        assert_eq!(s.prune(200, &HashSet::from([m.public_key()])).unwrap(), 2);
        assert_eq!(s.find(&Filter::new().author(m.public_key()), 10).unwrap().len(), 2);
        let orphans: i64 = lock(&s.writer)
            .query_row("SELECT count(*) FROM tags WHERE row NOT IN (SELECT row FROM events)", [], |r| r.get(0))
            .unwrap();
        assert_eq!(orphans, 0);
    }

    /// Pruning gives the space back, and a row number is not used again: one
    /// picked for deletion could be another event by the time it goes.
    #[test]
    fn pruning_shrinks_the_file_and_rows_stay_unique() {
        let (d, s) = open();
        let body = "x".repeat(10_000);
        let k = Keys::generate();
        for i in 0..200 {
            let e = EventBuilder::new(Kind::from(GROUP), &body).custom_created_at(Timestamp::from(i)).finalize(&k);
            s.save(&e.unwrap(), &[], None).unwrap();
        }
        let top = s.find(&Filter::new(), 1).unwrap()[0].row;
        let size = || {
            lock(&s.writer).query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).unwrap();
            std::fs::metadata(d.path().join("events.db")).unwrap().len()
        };
        let before = size();
        assert_eq!(s.prune(1000, &HashSet::new()).unwrap(), 200);
        assert!(size() < before / 10, "{before} bytes before, {} after", size());
        s.save(&ev(&k, GROUP, 5000, &[]), &[], None).unwrap();
        assert!(s.find(&Filter::new(), 1).unwrap()[0].row > top);
    }

    /// A flood from one address pushes out its own events: never a
    /// member's, nor those of a device that is waiting to be let in.
    #[test]
    fn strangers_share_a_bounded_room() {
        let (_d, mut s) = open();
        s.guest_room = 10_000;
        let (m, joined, waiting) = (Keys::generate(), Keys::generate(), Keys::generate());
        let from = |source| Guest { members: HashSet::from([m.public_key(), joined.public_key()]), source };
        s.save(&ev(&m, GROUP, 1, &[["h", "a"]]), &[], None).unwrap();
        // Published before it joined.
        s.save(&ev(&joined, INBOX, 1, &[]), &[], Some(&from(1))).unwrap();
        s.save(&ev(&waiting, KEY_PACKAGE, 1, &[["d", "0"]]), &[], Some(&from(2))).unwrap();
        let mut last = None;
        for i in 0..100 {
            let e = ev(&Keys::generate(), GIFT_WRAP, 1000 - i, &[["p", "x"]]);
            assert_eq!(s.save(&e, &[], Some(&from(3))).unwrap(), Saved::New);
            last = Some(*e.id.as_bytes());
        }
        let left = s.find(&Filter::new(), 1000).unwrap();
        assert!((8..30).contains(&left.len()), "{}", left.len());
        assert!(left.iter().any(|f| Some(f.id) == last), "the newest to arrive is gone");
        let kinds = |k: u16| s.find(&Filter::new().kind(Kind::from(k)), 10).unwrap().len();
        assert_eq!((kinds(GROUP), kinds(INBOX), kinds(KEY_PACKAGE)), (1, 1, 1));
        let bytes = || lock(&s.writer).query_row("SELECT bytes FROM guests", [], |r| r.get::<_, i64>(0)).unwrap();
        assert!((1..=10_000).contains(&bytes()));
        s.prune(2000, &from(0).members).unwrap();
        assert_eq!(bytes(), 0, "the count drifted");
    }

    #[test]
    fn a_query_cannot_run_on() {
        let (_d, s) = open();
        let c = s.reader().unwrap();
        let t = Instant::now();
        let endless = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n";
        assert!(c.query_row(endless, [], |r| r.get::<_, i64>(0)).is_err());
        assert!(t.elapsed() < QUERY_MAX * 2);
    }

    /// Closed, the store lets go of its files at once (the write-ahead log
    /// folded in and gone), and what comes after fails instead of reopening.
    #[test]
    fn a_closed_store_lets_go_of_its_files() {
        let (d, s) = open();
        s.save(&ev(&Keys::generate(), GROUP, 1, &[]), &[], None).unwrap();
        let held = s.reader().unwrap();
        s.close();
        drop(held);
        assert!(s.is_closed() && lock(&s.readers).is_empty());
        assert!(s.find(&Filter::new(), 9).is_err());
        assert!(!d.path().join("events.db-wal").exists());
        std::fs::remove_dir_all(d.path()).unwrap();
    }

    #[test]
    fn readers_are_shared() {
        let (_d, s) = open();
        s.save(&ev(&Keys::generate(), GROUP, 1, &[]), &[], None).unwrap();
        std::thread::scope(|t| {
            for _ in 0..READERS * 4 {
                t.spawn(|| (0..50).for_each(|_| assert_eq!(s.find(&Filter::new(), 9).unwrap().len(), 1)));
            }
        });
        assert_eq!(lock(&s.readers).len(), READERS);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_reads_the_files() {
        use std::os::unix::fs::PermissionsExt;
        let (d, s) = open();
        s.save(&ev(&Keys::generate(), GROUP, 1, &[]), &[], None).unwrap();
        for f in std::fs::read_dir(d.path()).unwrap().map(Result::unwrap) {
            assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600, "{:?}", f.file_name());
        }
    }

    #[test]
    fn answers_come_in_pages() {
        let (_d, s) = open();
        for i in 0..5 {
            let big = "x".repeat(100 << 10);
            let e = EventBuilder::new(Kind::from(GROUP), big)
                .custom_created_at(Timestamp::from(i))
                .finalize(&Keys::generate())
                .unwrap();
            s.save(&e, &[], None).unwrap();
        }
        let found = s.find(&Filter::new(), 10).unwrap();
        let p = s.page(&found, "<", ">").unwrap();
        assert_eq!((p.ends.len(), p.covers), (3, 3));
        assert!(
            p.text.starts_with("<{") && p.text[..p.ends[0]].ends_with("}>") && p.text[p.ends[0]..].starts_with("<{")
        );
        assert_eq!(s.page(&found[p.covers..], "", "").unwrap().covers, 2);
    }
}
