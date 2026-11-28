package main

import (
	"context"
	_ "embed"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	badgerdb "github.com/dgraph-io/badger/v4"
	"github.com/fiatjaf/eventstore"
	"github.com/fiatjaf/eventstore/badger"
	"github.com/fiatjaf/khatru"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip11"
)

// maxLimit caps one query. noscat catches up on group messages with an
// unlimited query from where it left off, so those get the full cap (see
// fillGroupLimit) rather than a truncated newest-first slice.
const maxLimit = 20000

// Query budgets per key and minute: a member catching up after weeks
// away reconciles in many windows and fetches in batches; a key that is
// not a member reads its gift wraps and relay lists. limiterMaxKeys bounds
// the keys tracked for limits anyone can feed with fresh keys.
const (
	memberReadsPerMinute = 1200
	joinerReadsPerMinute = 60
	limiterMaxKeys       = 100000
	// missReloadsPerMinute bounds the member list reloads one key that is
	// not (yet) a member can trigger (see Policy.recheck).
	missReloadsPerMinute = 2
)

// supportedNIPs is the NIP list in NIP-11 (khatru would add NIP-9 for the
// delete hook; this relay serves no deletions).
var supportedNIPs = []any{1, 11, 42, 59, 77}

// STUN bounds: sources tracked at once (about 200 bytes each), and replies
// per second in all (a mesh's devices ask a few times a minute each).
const (
	stunMaxSources       = 50000
	stunRepliesPerSecond = 200
)

//go:embed static/index.html
var landingTempl []byte

// openStore opens the badger store, sized for a small box: the data set is
// a few hundred MB at most.
func openStore(dir string) (*badger.BadgerBackend, error) {
	b := &badger.BadgerBackend{
		Path:     dir,
		MaxLimit: maxLimit,
		BadgerOptionsModifier: func(o badgerdb.Options) badgerdb.Options {
			// Commits must survive a crash: keep synchronous writes (the
			// write rate is a few events a minute per device).
			o.SyncWrites = true
			o.MemTableSize = 16 << 20
			o.NumMemtables = 2
			o.BlockCacheSize = 32 << 20
			o.IndexCacheSize = 16 << 20
			o.ValueLogFileSize = 64 << 20
			o.Logger = nil
			return o
		},
	}
	if err := b.Init(); err != nil {
		return nil, err
	}
	// Init sets the NEG-OPEN cap to the query cap; state it.
	b.MaxLimitNegentropy = maxLimit
	return b, nil
}

// negentropyCap refuses a NEG-OPEN whose set would pass the cap (the
// store would build it from the newest events only, and the client would
// miss the rest without knowing): the client narrows its window or pages.
// strfry answers the same way.
func negentropyCap(store *badger.BadgerBackend) func(context.Context, nostr.Filter) (bool, string) {
	return func(ctx context.Context, f nostr.Filter) (bool, string) {
		if !eventstore.IsNegentropySession(ctx) {
			return false, ""
		}
		n, err := store.CountEvents(ctx, f)
		if err != nil {
			return true, "error: could not size the set"
		}
		if n > int64(maxLimit) {
			return true, "blocked: too many results, use a narrower time window"
		}
		return false, ""
	}
}

// authedQuery serves stored events to logged-in connections only. Every
// REQ and NEG-OPEN needs a login already (CheckFilter); this also covers
// khatru's own lookups for a kind 5 request, which run before the event
// policy and would otherwise let anyone make the relay look up every tag
// of a huge deletion request.
func authedQuery(store *badger.BadgerBackend) func(context.Context, nostr.Filter) (chan *nostr.Event, error) {
	return func(ctx context.Context, f nostr.Filter) (chan *nostr.Event, error) {
		if khatru.GetAuthed(ctx) == "" {
			ch := make(chan *nostr.Event)
			close(ch)
			return ch, nil
		}
		return store.QueryEvents(ctx, f)
	}
}

// deletionOutcome: khatru carries out a kind 5 request before the event
// policy runs, deleting any event of the request's author. Only a
// logged-in device's own key packages may go (it deletes its used one
// after joining).
func deletionOutcome(ctx context.Context, target, del *nostr.Event) (bool, string) {
	if authed := khatru.GetAuthed(ctx); authed == "" || authed != del.PubKey {
		return false, "auth-required: log in with your device key"
	}
	if target.Kind != KindKeyPackage || target.PubKey != del.PubKey {
		return false, "delete only your own key packages"
	}
	if msg := checkDeletion(del); msg != "" {
		return false, msg
	}
	return true, ""
}

// fillGroupLimit gives unlimited group message queries the full cap. Not
// a NEG-OPEN: there a limit would make the set the newest so many events,
// and the client would take the oldest as reconciled (see negentropyCap).
func fillGroupLimit(ctx context.Context, f *nostr.Filter) {
	if f.Limit != 0 || eventstore.IsNegentropySession(ctx) {
		return
	}
	for _, k := range f.Kinds {
		if k == KindGroup {
			f.Limit = maxLimit
			return
		}
	}
}

// newRelay builds the relay around a store and a policy.
func newRelay(cfg Config, store *badger.BadgerBackend, policy *Policy) *khatru.Relay {
	relay := khatru.NewRelay()
	// NIP-42 logins must name this URL.
	relay.ServiceURL = cfg.RelayURL

	relay.Info.Name = cfg.RelayName
	relay.Info.Software = "https://github.com/Letdown2491/noscat-relay"
	relay.Info.Version = StringVersion()
	relay.Info.PubKey = cfg.RelayPubkey
	relay.Info.Description = cfg.RelayDescription
	relay.Info.Icon = cfg.RelayIcon
	relay.Info.Contact = cfg.RelayContact
	relay.Info.URL = cfg.RelayURL
	relay.Info.Banner = cfg.RelayBanner
	relay.Info.SupportedNIPs = supportedNIPs
	// NIP-77 (negentropy) for catching up: NEG-OPEN runs through the same
	// RejectFilter as a REQ, so the member, login and #h checks apply.
	relay.Negentropy = true
	relay.Info.Limitation = &nip11.RelayLimitationDocument{
		// khatru's own cap on a WebSocket message.
		MaxMessageLength: 512000,
		MaxContentLength: cfg.MaxContentKB << 10,
		MaxLimit:         maxLimit,
		AuthRequired:     true,
		RestrictedWrites: true,
	}
	relay.Info.Retention = []*nip11.RelayRetentionDocument{
		{Kinds: [][]int{{KindGiftWrap, KindGiftWrap}, {KindGroup, KindGroup}}, Time: int64(cfg.RetentionDays) * 86400},
	}

	// khatru adds NIP-9 (deletions) when a delete hook exists; this relay
	// refuses kind 5, so state the real list.
	relay.OverwriteRelayInformation = append(relay.OverwriteRelayInformation,
		func(_ context.Context, _ *http.Request, info nip11.RelayInformationDocument) nip11.RelayInformationDocument {
			info.SupportedNIPs = supportedNIPs
			return info
		})

	policy.Install(relay)
	relay.OverwriteFilter = append(relay.OverwriteFilter, fillGroupLimit)
	relay.RejectFilter = append(relay.RejectFilter, negentropyCap(store))
	relay.OverwriteDeletionOutcome = append(relay.OverwriteDeletionOutcome, deletionOutcome)
	relay.StoreEvent = append(relay.StoreEvent, store.SaveEvent)
	relay.ReplaceEvent = append(relay.ReplaceEvent, store.ReplaceEvent)
	relay.QueryEvents = append(relay.QueryEvents, authedQuery(store))
	relay.DeleteEvent = append(relay.DeleteEvent, store.DeleteEvent)
	return relay
}

func main() {
	log.SetPrefix("noscat-relay ")
	log.Printf("Running %s", StringVersion())
	cfg := LoadConfig()

	if !strings.HasPrefix(cfg.RelayURL, "wss://") && !strings.HasPrefix(cfg.RelayURL, "ws://") {
		log.Fatalf("RELAY_URL must be the relay's public wss:// URL (NIP-42 logins are checked against it)")
	}
	proxies, err := parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		log.Fatalf("%s", err)
	}
	trustedProxies = proxies
	source := MemberSource{File: cfg.MembersFile, Command: cfg.MembersCommand}
	if !source.Configured() {
		log.Fatalf("set MEMBERS_FILE or MEMBERS_COMMAND: the relay serves mesh members only")
	}

	configureMemory()

	dbPath := path.Join(cfg.WorkingDirectory, "database")
	store, err := openStore(dbPath)
	if err != nil {
		log.Fatalf("failed to open storage at %s: %s", dbPath, err)
	}
	log.Printf("Storage: %s, retention %d days", dbPath, cfg.RetentionDays)

	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	members := NewAllowlist()
	source.Cache = path.Join(cfg.WorkingDirectory, "members.cache")
	source.LoadCache(members)
	go source.Refresh(ctx, members, time.Duration(cfg.MembersRefreshSeconds)*time.Second)

	groups := map[string]bool{}
	for _, g := range cfg.Groups {
		if g = strings.TrimSpace(strings.ToLower(g)); g != "" {
			groups[g] = true
		}
	}
	policy := &Policy{
		Members:         members,
		Groups:          groups,
		Window:          time.Duration(cfg.AcceptWindowMinutes) * time.Minute,
		MaxContentBytes: cfg.MaxContentKB << 10,
		MemberLimit:     NewRateLimiter(cfg.MemberRatePerMinute, time.Minute),
		JoinLimit:       NewBoundedRateLimiter(cfg.JoinRatePerMinute, time.Minute, limiterMaxKeys),
		MissLimit:       NewBoundedRateLimiter(missReloadsPerMinute, time.Minute, limiterMaxKeys),
		ReadLimit:       NewRateLimiter(memberReadsPerMinute, time.Minute),
		JoinReadLimit:   NewBoundedRateLimiter(joinerReadsPerMinute, time.Minute, limiterMaxKeys),
	}
	reloader := &Reloader{Every: 5 * time.Second, Load: func() { source.Update(ctx, members) }}
	policy.OnMiss = reloader.Reload
	relay := newRelay(cfg, store, policy)
	go pruneLoop(ctx, store, time.Duration(cfg.RetentionDays)*24*time.Hour, members)

	page := template.Must(template.New("webpage").Parse(string(landingTempl)))
	relay.Router().HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		if err := page.Execute(w, relay.Info); err != nil {
			http.Error(w, "Error executing template", http.StatusInternalServerError)
		}
	})

	server := &http.Server{
		Addr:    cfg.RelayPort,
		Handler: relay,
		// Bounds the HTTP handshake only, not the WebSocket afterwards.
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", cfg.RelayPort)
	if err != nil {
		log.Fatalf("listen error: %s", err)
	}
	go func() {
		log.Printf("Relay listening on %s for %s", cfg.RelayPort, cfg.RelayURL)
		if err := server.Serve(deadlineListener{ln}); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve error: %s", err)
		}
	}()

	if cfg.STUNAddr != "" {
		limit := NewBoundedRateLimiter(cfg.STUNRatePerMinute, time.Minute, stunMaxSources)
		total := NewRateLimiter(stunRepliesPerSecond, time.Second)
		go func() {
			if err := serveSTUN(ctx, cfg.STUNAddr, limit, total); err != nil {
				log.Fatalf("STUN: %s", err)
			}
		}()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	log.Printf("Received %s: shutting down", <-sig)
	stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP server shutdown error: %s", err)
	}
	store.Close()
	log.Println("Shutdown complete")
}

// writeWait bounds each write to a client. khatru writes to subscribers
// from the publisher's goroutine with no deadline: one subscriber that
// stops reading (and keeps its read side alive with pongs) would stall
// every publish its subscription matches.
const writeWait = 10 * time.Second

// deadlineListener gives each accepted connection a deadline per write
// (hijacked WebSocket connections are these too).
type deadlineListener struct{ net.Listener }

func (l deadlineListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return deadlineConn{c}, nil
}

type deadlineConn struct{ net.Conn }

func (c deadlineConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(writeWait))
	return c.Conn.Write(b)
}
