# Changelog

All notable changes to this project are documented in this file.

## [0.5.0] (unreleased)

The relay is now written in Rust. Updating is replacing the binary and restarting: settings and addresses are the same, and so are the rules for members, and the stored events move over by themselves.

### Security

- A query for gift wraps with `limit: 0` got past the rules in every earlier version: a connection that never logged in received new gift wraps as they arrived. Their contents are encrypted, but they name the device being invited.
- A query by `ids` ignored the rest of its filter.
- A key that is not a member could store events of up to 512 KB by filling them with tags, since only the content counted towards its limit. The whole event counts now, up to 48 KB and 50 tags; a member's may have 1000 tags.
- Events from keys that are not members share 64 MB of storage. When it is full, the oldest from whichever address holds the most make room. Before, strangers could fill the disk.
- Strangers can no longer slow the relay down for members, or fill its memory: before the login only small messages are read, it has to come within a minute, and keys that are not members get fewer subscriptions, smaller queries and two turns at the database at a time.
- A device removed from the mesh while it was still reading an answer could receive group messages sent after its removal. The answer ends now.
- Signatures are checked after the rate limits, so that a stranger cannot keep the relay busy with bad ones, and a connection is closed after 10 failed logins.
- One address may have 256 open connections, and one connection's open subscriptions may take about 4 MB of memory. All together, 4096 connections may be open.
- The database is readable only by the user the relay runs as.

### Changed

- Events are stored in a new format. The first start moves those of 0.4 over, which takes up to half a minute, and leaves the old database in place (README, "Updating from 0.4").
- Lighter and faster. With 30000 events and 100 devices online it peaks at about 25 MB of memory against 223 MB, answers queries two to four times as fast, takes in events from many devices twenty times as fast, and does nearly nothing while idle. The database is larger: 74 MB against 43 MB for those events.
- A device that joins right after another one is let in at once. Its first messages were refused when the member list had been re-read less than five seconds before.
- A NEG-OPEN sent before the login is answered after it, and refusals carry NIP-77's `NEG-ERR` label (it was `NEG-ERROR`, which clients could not read).
- A client that falls too far behind on live events is disconnected, so that it reconnects and catches up instead of missing some.
- One connection may have 128 open subscriptions, 64 filters in a query and 5000 values in a filter.
- Events past their expiration (NIP-40) are refused, and no longer served. NIP-11 lists NIP-40 and NIP-70, which the relay follows.
- A slow refresh of the member list can no longer undo a newer one and shut out a device that just joined.
- 0 for `MEMBER_RATE_PER_MINUTE` or `ACCEPT_WINDOW_IN_MINUTES`, which refused everything, is now an error at the start.
- `GOMEMLIMIT` no longer does anything.
- The relay is also a library (`noscat-relay` on crates.io). From 0.11.0, Noscat runs it inside every device, and a mesh that has switched to those needs this relay only as a last resort.

## [0.4.0] (2026-11-29)

### Added

- NIP-77 (negentropy) for catching up, listed in NIP-11. NEG-OPEN goes
  through the same filter checks as a query (members only, scoped by
  `#h`, after login). Noscat 0.8.0 reconciles group messages with it
  instead of paging back through them by time.

### Security

- Kind 5: khatru carried out a deletion request before the event policy
  ran, so a connection that never logged in could delete any event of
  the request's signer, of any kind. Only a logged-in device's own key
  packages may go now, and khatru's lookups for a deletion request return
  nothing to a connection that has not logged in.
- The per-IP join limit used the first public `X-Forwarded-For` entry,
  which the client writes. Behind the local reverse proxy it is now the
  last entry (the proxy's); from anywhere else, the connection's own
  address.
- A NEG-OPEN whose set would pass the query cap is refused instead of
  built from the newest events only (the client took the rest as
  reconciled), and group message limits are no longer filled in for
  NEG-OPEN.
- Each write to a client has a 10-second deadline: a subscriber that
  stopped reading stalled every publish its subscription matched.
- A data race in khatru between publishing and unsubscribing (`go test
  -race`): khatru is vendored in `third_party/` with the fix until a
  release has it.
- khatru looked up every tag of a deletion request before the event
  policy ran, so one kind 5 event could make it run thousands of queries.
  The policy runs first now (a vendored patch), and a deletion request
  has at most 8 tags.
- A connection keeps at most 8 NIP-77 reconciliations open at once
  (vendored patch; each holds its event set for 7 seconds).
- In Docker, Caddy on the host reaches the relay from the bridge
  gateway, not loopback, so its `X-Forwarded-For` was ignored and every
  client shared one address's join limit. `TRUSTED_PROXIES` (IPs or
  CIDRs) names proxies to believe besides loopback; `docker-compose.yml`
  sets the private ranges.
- A key that is not a member is limited per address on queries too, as
  on events: fresh keys per query no longer get a fresh budget each.

### Changed

- Limits on what strangers can grow: gift wraps need exactly one `p` tag;
  a key that is not a member publishes at most 32 KB of content per
  event; the per-IP join limit is checked before the per-key one; the
  limiters for keys anyone can make up track at most 100000 keys; queries
  (REQ and NEG-OPEN) are limited per key (1200 a minute for members, 60
  for others); member list reloads on a miss are limited per key and to
  one every five seconds.
- STUN: IPv6 sources are limited by /64, at most 50000 sources are
  tracked, and at most 200 replies a second go out in all; a source over
  its own limit no longer spends the shared budget.
- A limiter that tracks all the keys it may drops the least recently used
  of a sample for a newcomer, instead of refusing every new key (made up
  keys could lock real newcomers out).
- A miss waits at most 5 seconds for a member list reload already
  running, instead of the command's whole timeout; the command runs in
  its own process group, killed whole on timeout. The docs no
  longer claim a reply cannot amplify (it is about 2.5 times a request).
- Pruning loads 500 events at a time, and no longer stops walking back
  when a whole batch of members' events shares one second, and deletes the key packages and
  relay lists of keys that never became members once they are as old as
  the retention period.
- The member list takes only the first word of each line (an npub or hex
  key), so a member named after another key no longer lets that key in.
  A `MEMBERS_FILE` in another layout (JSON, or keys inside other text)
  that worked because any npub anywhere counted now lists nobody: write
  one key per line. `noscat mesh members` output needs no change;
  an unchanged list is not rewritten to the cache; the command's pipes
  are bounded after its timeout.
- NIP-11 states only limits the relay enforces.
- The landing page has its styles inline: no Tailwind CDN, no Google
  Fonts.
- Go 1.26; badger 4.9.6, eventstore 0.17.15, x/net, x/crypto and other
  modules updated (govulncheck: none found).

## [0.3.0] (2026-11-27)

### Added

- Kind 5 (NIP-09) deletion requests for the author's own key packages,
  by `a` coordinate only. Noscat 0.7.0 deletes a device's used key package
  after it joins, so a stale copy cannot be used to invite it again. The
  relay carries out the deletion and never serves the request back; the
  requests are pruned with group messages and gift wraps.

## [0.2.0] (2026-11-26)

### Added

- STUN (RFC 8489 binding requests only) on UDP when `STUN_ADDR` is set, so
  a mesh's devices learn their public address from the mesh's own relay
  instead of a third party. Rate limited per source IP
  (`STUN_RATE_PER_MINUTE`); replies are about the size of the request, so
  it cannot amplify. Off by default.

### Fixed

- A failed first member load (at boot, noscat still starting) is retried
  within seconds, backing off to `MEMBERS_REFRESH_SECONDS`, instead of
  leaving the relay closed to every member until the next refresh.
- The last member list that loaded is kept (`members.cache` in the working
  directory) and served from the start until the source answers. At boot
  noscat may need this relay to start while the relay needs noscat for the
  list; with nobody allowed, each waited out the other (26 s on a restart).

## [0.1.0] (2026-11-25)

First release as noscat-relay: a members-only relay for one noscat mesh,
forked from nip46-relay 1.0.0. Releases before this one are nip46-relay's.

### Added

- Accepts only noscat's kinds: 445 (group messages), 1059 (gift wraps),
  30443 (key packages), 10050 and 10002 (inbox and relay lists).
- NIP-42 login required for every read and write. Group messages and key
  packages are for members only; a device that is not a member yet may
  publish its own key package and relay lists and gift wraps, and read gift
  wraps addressed to it, so it can join through this relay alone.
- Member list from `MEMBERS_COMMAND` (e.g. `noscat mesh members`) and/or
  `MEMBERS_FILE`, re-read every `MEMBERS_REFRESH_SECONDS`; a failed or empty
  read keeps the previous list.
- The member list is also reloaded at once (at most every two seconds)
  when a logged-in key it does not have asks for group messages or key
  packages, so a device that just joined, or a mesh just made private, is
  let in right away.
- A removed member's open subscriptions stop receiving group messages and
  key packages at once.
- Scoped reads: group messages by `#h`, gift wraps by `#p` (your own only),
  device-authored kinds by author.
- Optional `GROUPS` allowlist of `#h` routing ids.
- Retention by age (`RETENTION_DAYS`, default 30) for group messages and
  gift wraps, pruned hourly in batches.
- Per-kind time window: gift wraps may be backdated up to two days (NIP-59).
- Rate limits per member and per joining device and IP
  (`MEMBER_RATE_PER_MINUTE`, `JOIN_RATE_PER_MINUTE`), and `MAX_CONTENT_KB`.
- Unlimited group message queries get the full result cap, so a device
  catching up is not handed a truncated slice.
- End-to-end test against a live relay (member, joining device, outsider).

### Changed

- Storage is badger on disk with synchronous writes, sized for a 1 GB box.
- Listens on `127.0.0.1:3340` by default, for Caddy in front.
- The systemd unit is a user unit, next to `noscat service install`.

### Removed

- The in-memory store and its byte budget (`STORAGE_BACKEND`,
  `MAX_MEMORY_MB`, `KEEP_IN_MINUTES`): a mesh's commits must survive
  restarts.

## [1.0.0] (2026-06-14)

First stable release. Graduates the relay from beta and makes the in-memory
store the default backend.

### Added

- In-memory event store (now the default backend), purpose-built for NIP-46:
  O(1) inserts indexed by recipient (`#p` tag) and author, with self-eviction on
  both a time window and a byte budget.
- `STORAGE_BACKEND` config (`memory` default, or `badger` for persistence across
  restarts).
- `MAX_MEMORY_MB` config to cap the in-memory store's byte budget; `0` auto-detects.
- Automatic memory detection (cgroup v2/v1, then `/proc/meminfo`) that tunes
  `GOMEMLIMIT` so the relay stays within its ceiling even on small (1 GB) hosts.
- Periodic in-memory store stats log (events buffered, MB, cumulative evictions)
  for production headroom visibility.
- `ReadHeaderTimeout` on the HTTP server to blunt slowloris-style attacks without
  affecting live WebSocket connections.
- Test suite for the in-memory store covering recipient/author routing, query
  ordering and limits, byte-budget and TTL eviction, delete/index cleanup,
  dedup, and concurrent access (passes under `-race`).
- `.env` is now loaded at startup if present (via `godotenv`), so bare/local
  runs honor it like the systemd (`EnvironmentFile`) and docker paths do. Real
  environment variables still take precedence.

### Changed

- Subscription filters for kinds the relay doesn't store now return an empty
  EOSE instead of a `CLOSED` rejection, so relay monitors (NIP-66) can measure
  read latency and the relay reports as responsive. NIP-46 traffic still must be
  scoped by `authors`, `#p`, or `ids`; unscoped queries that could match stored
  signing messages are still rejected, preventing firehose harvesting. Writes
  remain NIP-46-only, so usage is unchanged.
- The in-memory store now resolves `ids`-scoped queries (direct lookup by event
  id), making id-only filters return correctly.
- The prune + value-log GC cycle now runs only for the Badger backend; the
  in-memory store evicts itself.
- Rate limiter is now a per-key token bucket (O(1) time and memory) instead of a
  per-request scan over a slice of timestamps.
- `docker-compose.yml` now reads configuration from `.env` (`env_file`,
  optional) instead of a hardcoded `environment:` block, so `.env` is a single
  source of truth across local, docker, and systemd deployments. The container's
  `WORKING_DIR` is still pinned to the mounted volume.
- `.env.example` documents every config variable, grouped into required (active)
  and optional (commented-out) sections, so `cp .env.example .env` yields a
  working config that boots as-is.
- Docker builds use `-trimpath` and `-ldflags="-s -w"` for a smaller, more
  reproducible binary.

### Removed

- Unused `ADMIN_PUBKEYS` config field (it was read into config but never
  referenced anywhere).

### Fixed

- Memory auto-tuning now respects an operator-configured `GOMEMLIMIT` instead of
  overriding it; the in-memory event budget is derived from that limit when set.
  Auto-detection only applies when no `GOMEMLIMIT` is configured.
- Badger value-log garbage collection is now run periodically. Previously deleted
  events only wrote tombstones, so `.vlog` files grew without bound under the
  relay's write-then-delete workload.
- `pruneOldEvents` no longer risks leaking the eventstore query goroutine on a
  cleanup timeout: the result channel is always drained to completion.

### Performance

- Removed disk I/O from the signing hot path. Ephemeral messages were previously
  committed to Badger before khatru broadcast them to live subscribers; the
  in-memory backend makes this a cheap map insert and decouples live delivery
  from storage health.
- `pruneOldEvents` (Badger backend) streams deletes as events arrive instead of
  buffering the entire expired set in memory.

[1.0.0]: https://github.com/Letdown2491/nip46-relay/releases/tag/v1.0.0
