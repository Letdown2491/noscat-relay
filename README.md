# noscat-relay

A members-only Nostr relay for one [Noscat](https://github.com/Letdown2491/noscat) mesh. It carries only Noscat's events, and only for the mesh's devices.

**Do you need it?** Since Noscat 0.11.0 every device is a relay for its own mesh, built from this same code, so a new mesh needs no separate relay. Run this one for a mesh that has not switched yet (keep it running until `noscat mesh relays` says `built in`), or as a last resort for devices that can reach no member.

Setting it up from nothing, with a domain and HTTPS, step by step: [the private mesh guide for Noscat 0.10](https://github.com/Letdown2491/noscat/blob/v0.10.0/docs/private-mesh.md). A mesh without this relay: [the current guide](https://github.com/Letdown2491/noscat/blob/main/docs/private-mesh.md).

Run in place of public relays, it keeps a mesh's metadata off third-party infrastructure: which devices are in it, who gets invited, when each device is online. The storage load (adverts every two minutes per device) lands on your box instead of someone else's. Design and rationale: [Noscat#18](https://github.com/Letdown2491/noscat/issues/18).

Forked from [nip46-relay](https://github.com/Letdown2491/nip46-relay), itself based on [Bunklay](https://github.com/dezh-tech/ddsr) from dezh-tech. Versions up to 0.4 were in Go, on [khatru](https://github.com/fiatjaf/khatru); since 0.5 it is written in Rust.

In short:

- **Members only.** Every connection logs in with its device key, and the member list comes from the mesh itself.
- **Nothing readable.** Group messages and invitations are end-to-end encrypted; the relay cannot open them.
- **One small server.** A single static binary with built-in storage, and optional STUN so your devices need no public one.
- **Quick to catch up.** NIP-77, so a device back from a long absence fetches only what it missed.

[What it accepts](#what-it-accepts) · [Running it](#running-it) · [Updating](#updating) · [Configuration](#configuration) · [Moving a mesh onto it](#moving-a-mesh-onto-it) · [Changelog](CHANGELOG.md)

## What it accepts

Every connection logs in with its device key (NIP-42) before it reads or writes anything.

| Kind | What | Write | Read |
|---|---|---|---|
| 445 | Group messages (commits, adverts) | members | members, scoped by `#h` |
| 1059 | Gift wraps (invitations, join requests), each with exactly one `p` tag | anyone logged in | only those addressed to you (`#p`) |
| 30443 | Key packages | your own | members, scoped by author |
| 10050, 10002 | Inbox and relay lists | your own | anyone logged in, scoped by author |
| 5 | Deletion of your own key package (after a join) | your own, logged in, key packages only | nobody |

Everything else is refused. A device that is not a member yet can still join through this relay alone: it publishes its key package, relay lists and a join request, and picks up its invitation. Group traffic stays members only.

- **Members** come from the mesh itself: the output of `noscat mesh members` (or a file), re-read every minute, and at once (at most every two seconds, and twice a minute per key) when a logged-in key the relay does not know asks for group messages or key packages, so a device that just joined is let in right away. A failed read keeps the previous list.
- **Removal counts from the next read of the member list**, so within a minute: a removed device's open subscriptions stop receiving group messages, an answer still on its way ends, and its next query or event is refused.
- **Retention**: group messages, gift wraps and deletion requests are deleted after 30 days (configurable). A device offline for longer cannot catch up and must rejoin. Members' relay lists and key packages are replaceable and kept; those of keys that never became members are deleted at the same age.
- **Timestamps**: within 15 minutes of now; gift wraps may be backdated up to two days, as NIP-59 allows.
- **Rate limits**: events per logged-in member, and per joining device and per IP (an IPv6 client by its /64); queries (REQ and NEG-OPEN) per key, 20 a second for members and one a second for others. Group messages and gift wraps are signed by a fresh random key per event, so limits by author would not work. No event has more than 1000 tags.
- **Keys that are not members** get what joining takes and little more: events of at most 48 KB and 50 tags, 16 open subscriptions, 500 values in a filter, a minute per answer, and ten times one address's rate for a whole IPv6 /48. Their events share 64 MB of storage; when it is full, the oldest from whichever address holds the most make room, so a flood cannot push out a device that is waiting to be let in.
- **Client address**: behind a reverse proxy on the same host (Caddy, as below) the relay takes the last `X-Forwarded-For` entry, the one the proxy added; a connection from anywhere else counts by its own address. A proxy elsewhere (another host, or Caddy on the host reaching the relay in Docker from the bridge gateway) is believed only when its address is in `TRUSTED_PROXIES`; `docker-compose.yml` sets the private ranges, safe while the port is published on loopback only.
- **Catching up**: NIP-77 (negentropy) for members, under the same checks as a query, so a device back from a long absence fetches only what it lacks. A NEG-OPEN whose set would pass 20000 events is refused rather than cut short (Noscat reconciles in six-hour windows). Noscat 0.8.0 and later use it.
- **Storage**: SQLite, one file (`events.db` in `WORKING_DIR`), with synchronous writes: a lost commit would split the mesh. A month of a busy mesh (30000 events, 100 devices online) takes about 25 MB of memory and 75 MB of disk.
- **Limits per connection**: 128 open subscriptions (about 4 MB of memory in all), 64 filters in a query, 5000 values in a filter, 20000 events in an answer, 8 open reconciliations, 10 failed logins, and a minute to log in. One address may have 256 connections open (an IPv6 client by its /64), and all together 4096.
- **Expiration**: an event past its NIP-40 expiration is refused, or no longer served and then deleted.

## Running it

On the server that runs the mesh's reachable member (`noscat --reachable service install`), as the same user. Releases ship static Linux binaries (`noscat-relay-linux-amd64` and `-arm64`, with `SHA256SUMS`):

```bash
mkdir -p ~/noscat-relay && cd ~/noscat-relay
curl -fsSL -o noscat-relay https://github.com/Letdown2491/noscat-relay/releases/latest/download/noscat-relay-linux-amd64
chmod +x noscat-relay
curl -fsSLO https://raw.githubusercontent.com/Letdown2491/noscat-relay/main/noscat-relay.service
curl -fsSL -o .env https://raw.githubusercontent.com/Letdown2491/noscat-relay/main/.env.example
nano .env   # RELAY_URL, and MEMBERS_COMMAND if noscat is elsewhere
```

Or build it from source, with Rust 1.89 or later and a C compiler (for SQLite):

```bash
git clone https://github.com/Letdown2491/noscat-relay ~/noscat-relay
cd ~/noscat-relay
cargo build --release --locked && cp target/release/noscat-relay .
cp .env.example .env
```

As a systemd user service, next to Noscat's:

```bash
mkdir -p ~/.config/systemd/user
cp noscat-relay.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now noscat-relay
journalctl --user -u noscat-relay -f
```

The two units can start in either order (a reboot, a deploy). The relay
serves the last member list it loaded (`members.cache` in its working
directory) from the moment it starts, until `MEMBERS_COMMAND` answers, so
noscat can log in while it starts; with Noscat 0.6 or later, `noscat up`
also waits for a `MEMBERS_COMMAND` that is using its state directory.

STUN, so the mesh's devices learn their public address from this server:
set `STUN_ADDR=:3478` in `.env`, open UDP 3478 on the host, restart the
relay, and list it in the mesh once: `noscat mesh stun add <public ip>:3478`.

Behind Caddy for TLS (see `Caddyfile.example`):

```caddyfile
relay.example.com {
    reverse_proxy localhost:3340
}
```

`RELAY_URL` must be exactly the public `wss://` URL: NIP-42 logins name the relay they are for.

Docker works too (`docker compose up -d`), with `MEMBERS_FILE` instead of `MEMBERS_COMMAND`, since a container cannot reach the host's noscat.

## Updating

Read the [changelog](CHANGELOG.md) first: a release may change what a setting accepts. Then download the new binary beside the old one, replace it and restart (on ARM, use `noscat-relay-linux-arm64`):

```bash
cd ~/noscat-relay
curl -fsSL -o noscat-relay.new https://github.com/Letdown2491/noscat-relay/releases/latest/download/noscat-relay-linux-amd64
chmod +x noscat-relay.new && mv noscat-relay.new noscat-relay
systemctl --user restart noscat-relay
```

### Updating from 0.4

Nothing more to do. 0.5.0 keeps its events in a new format, and moves those of the old relay over the first time it starts, which takes up to half a minute for a busy mesh (50000 events) on a small server (`journalctl --user -u noscat-relay` says how many). Your `.env`, the relay's address and your devices stay as they are. With Docker, `docker compose up -d --build` does the same.

If the move fails, the relay says why and does not start: devices that are offline would miss what it held for them. Nothing is lost, and the next start tries again. The old database stays in `database` in the data folder, so you can go back to 0.4 (without what arrived since), and what it takes in meanwhile moves over when you update again. Delete it once your devices have been online.

Start the new relay where the old one ran, with the same `WORKING_DIR`: that is where it looks. If the log says `starting with a new, empty database`, it found no old one there. Stop the old relay first, and leave room on the disk for a second, somewhat larger copy of its data.

### Updating from 0.3 or older

`MEMBERS_FILE` needs one member per line, with the npub or hex key as the first word. `noscat mesh members` output already has that layout. Files in JSON, or with keys inside other text, no longer work.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `RELAY_URL` | (required) | Public `wss://` URL |
| `MEMBERS_COMMAND` | | Command whose output lists the members, e.g. `noscat mesh members`: one per line, the first word an npub or hex key |
| `MEMBERS_FILE` | | File listing the members in the same layout; merged with the command's output |
| `MEMBERS_REFRESH_SECONDS` | `60` | How often the member list is re-read |
| `GROUPS` | | Comma-separated `#h` routing ids to serve; empty = any |
| `RETENTION_DAYS` | `30` | Age at which group messages and gift wraps are deleted |
| `ACCEPT_WINDOW_IN_MINUTES` | `15` | Accepted clock skew |
| `MEMBER_RATE_PER_MINUTE` | `120` | Events per minute per member |
| `JOIN_RATE_PER_MINUTE` | `10` | Events per minute per joining device and per IP; `0` lets no new device join |
| `MAX_CONTENT_KB` | `256` | Largest event content; `0` for no limit but that of a message (500 KB) |
| `RELAY_PORT` | `127.0.0.1:3340` | Listen address (plain WebSocket) |
| `TRUSTED_PROXIES` | (empty) | IPs or CIDRs, comma-separated, of reverse proxies whose `X-Forwarded-For` counts, besides loopback |
| `STUN_ADDR` | (off) | UDP address for STUN, e.g. `:3478`. The mesh's devices learn their public address here instead of from a third party's STUN server. Open this UDP port on the host: Caddy proxies TCP only |
| `STUN_RATE_PER_MINUTE` | `60` | STUN requests per minute per source IP (IPv6 by /64); at most 200 replies a second in all |
| `WORKING_DIR` | `./noscat-relay-data` | Data directory |
| `RUST_LOG` | `info` | How much to log: `warn`, `info` or `debug` (why each connection ended) |
| `RELAY_NAME`, `RELAY_DESCRIPTION`, `RELAY_PUBKEY`, `RELAY_CONTACT`, `RELAY_ICON`, `RELAY_BANNER` | | NIP-11 information |

## Moving a mesh onto it

Needs Noscat 0.5.0 or later. On any member:

```bash
noscat mesh relays add wss://relay.example.com
noscat mesh private        # devices use only the mesh's relays, and log in to them
noscat mesh relays remove wss://relay.snort.social   # and the other public ones
noscat mesh relays         # check
```

`mesh private` publishes on the relays in use until then, so members that are offline pick it up from the public relays when they come back. From then on every device uses only the mesh's relays and logs in to them with its device key; Noscat never logs in to any other relay.

New devices join with a member's QR (`noscat mesh qr`, or the one `noscat up` prints), which now names the relay: `noscat:npub1...?relay=wss%3A%2F%2Frelay.example.com`. Scanning it in the apps, or `noscat mesh join '<that code>'`, joins through this relay alone. When the member whose QR was scanned is the Noscat service on this server, approve the request there with `noscat mesh requests` (it asks y/n for each device that asked to join).

A mesh made with Noscat 0.11.0 or newer uses its own devices as relays from the start. To give it this relay as a last resort: `noscat mesh relays add wss://relay.example.com`. With Noscat 0.10 a new mesh can start here directly: `noscat --relay wss://relay.example.com up`, then `noscat mesh create <name>` and `noscat mesh private`.

## Development

```bash
cargo test
```

`tests/relay.rs` drives the real binary over WebSockets: a member, a joining device and an outsider log in and exercise every rule. `NOSCAT_RELAY_BIN` points it at another binary. `migrate/` is the exporter for the Go versions' database, in Go because it reads with the library that wrote it. A build with `NOSCAT_RELAY_EXPORT=<path to it>` carries it inside, as releases and the Docker image do; otherwise the relay looks for `noscat-relay-export` beside itself, and needs it only to move from 0.4. `tests/upgrade.rs` covers the whole move, given the old relay and a release build (`OLD_RELAY_BIN`, `NOSCAT_RELAY_BIN`, `cargo test --test upgrade -- --ignored`). Add `--release` before a release: one of the tests needs a fast client to mean anything.

`tests/bench.rs` times a relay binary as a mesh's devices would use it: `NOSCAT_RELAY_BIN=<path> cargo test --release --test bench -- --ignored --nocapture`. Measure the static musl binary that ships, since memory use differs a lot between C libraries.

## License

MIT
