# noscat-relay

A members-only Nostr relay for one [Noscat](https://github.com/Letdown2491/noscat) mesh. It carries only Noscat's events, and only for the mesh's devices.

Setting up a whole private mesh (this relay, a reachable member, your devices) step by step: [Noscat's private mesh guide](https://github.com/Letdown2491/noscat/blob/main/docs/private-mesh.md).

Run in place of public relays, it keeps a mesh's metadata off third-party infrastructure: which devices are in it, who gets invited, when each device is online. The storage load (adverts every two minutes per device) lands on your box instead of someone else's. Design and rationale: [Noscat#18](https://github.com/Letdown2491/noscat/issues/18).

Forked from [nip46-relay](https://github.com/Letdown2491/nip46-relay), itself based on [Bunklay](https://github.com/dezh-tech/ddsr) from dezh-tech. Built on [khatru](https://github.com/fiatjaf/khatru).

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

- **Members** come from the mesh itself: the output of `noscat mesh members` (or a file), re-read every minute, and at once (at most every five seconds, and twice a minute per key) when a logged-in key the relay does not know asks for group messages or key packages, so a device that just joined is let in right away. A failed read keeps the previous list.
- **Removal is immediate**: a removed device's open subscriptions stop receiving group messages, and its next query or event is refused.
- **Retention**: group messages, gift wraps and deletion requests are deleted after 30 days (configurable). A device offline for longer cannot catch up and must rejoin. Members' relay lists and key packages are replaceable and kept; those of keys that never became members are deleted at the same age.
- **Timestamps**: within 15 minutes of now; gift wraps may be backdated up to two days, as NIP-59 allows.
- **Rate limits**: events per logged-in member, and per joining device and per IP (an IPv6 client by its /64); queries (REQ and NEG-OPEN) per key, 20 a second for members and one a second for others. Group messages and gift wraps are signed by a fresh random key per event, so limits by author would not work. A key that is not a member publishes at most 32 KB of content per event.
- **Client address**: behind a reverse proxy on the same host (Caddy, as below) the relay takes the last `X-Forwarded-For` entry, the one the proxy added; a connection from anywhere else counts by its own address. A proxy elsewhere (another host, or Caddy on the host reaching the relay in Docker from the bridge gateway) is believed only when its address is in `TRUSTED_PROXIES`; `docker-compose.yml` sets the private ranges, safe while the port is published on loopback only.
- **Catching up**: NIP-77 (negentropy) for members, under the same checks as a query, so a device back from a long absence fetches only what it lacks. A NEG-OPEN whose set would pass 20000 events is refused rather than cut short (Noscat reconciles in six-hour windows). Noscat 0.8.0 and later use it.
- **Storage**: badger on disk, synchronous writes (a lost commit would split the mesh), tuned for a 1 GB box.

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

Or build it from source, with Go 1.26 or later:

```bash
git clone https://github.com/Letdown2491/noscat-relay ~/noscat-relay
cd ~/noscat-relay
go build -trimpath -ldflags="-s -w" -o noscat-relay .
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

From 0.4.0, `MEMBERS_FILE` needs one member per line, with the npub or hex key as the first word. `noscat mesh members` output already has that layout. Files in JSON, or with keys inside other text, no longer work.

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
| `JOIN_RATE_PER_MINUTE` | `10` | Events per minute per joining device and per IP |
| `MAX_CONTENT_KB` | `256` | Largest event content |
| `RELAY_PORT` | `127.0.0.1:3340` | Listen address (plain WebSocket) |
| `TRUSTED_PROXIES` | (empty) | IPs or CIDRs, comma-separated, of reverse proxies whose `X-Forwarded-For` counts, besides loopback |
| `STUN_ADDR` | (off) | UDP address for STUN, e.g. `:3478`. The mesh's devices learn their public address here instead of from a third party's STUN server. Open this UDP port on the host: Caddy proxies TCP only |
| `STUN_RATE_PER_MINUTE` | `60` | STUN requests per minute per source IP (IPv6 by /64); at most 200 replies a second in all |
| `WORKING_DIR` | `./noscat-relay-data` | Data directory |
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

A new mesh can start here directly: `noscat --relay wss://relay.example.com up`, then `noscat mesh create <name>` and `noscat mesh private`.

## Development

```bash
go test -race ./...
```

The tests include an end-to-end run against a live relay: a member, a joining device and an outsider log in and exercise every rule.

## License

MIT
