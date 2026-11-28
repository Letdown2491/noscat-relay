package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

func TestConfigureMemoryRespectsExplicitLimit(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })
	const want = 1500 << 20 // simulate operator GOMEMLIMIT=1500MiB
	debug.SetMemoryLimit(want)
	if got := configureMemory(); got != want {
		t.Fatalf("configureMemory() = %d, want %d", got, want)
	}
	if got := debug.SetMemoryLimit(-1); got != want {
		t.Fatalf("GOMEMLIMIT was overridden: got %d, want %d", got, want)
	}
}

const (
	memberPK = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	joinerPK = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	randomPK = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

var fixedNow = time.Unix(1_800_000_000, 0)

func testPolicy() *Policy {
	return &Policy{
		Members:         NewAllowlist(memberPK),
		Window:          15 * time.Minute,
		MaxContentBytes: 1024,
		Now:             func() time.Time { return fixedNow },
	}
}

// to is a gift wrap's recipient tag.
func to(pk string) nostr.Tag { return nostr.Tag{"p", pk} }

func ev(kind int, pubkey string, age time.Duration, tags ...nostr.Tag) *nostr.Event {
	return &nostr.Event{Kind: kind, PubKey: pubkey, CreatedAt: nostr.Timestamp(fixedNow.Add(-age).Unix()), Tags: tags}
}

func TestCheckEvent(t *testing.T) {
	h := nostr.Tag{"h", "00"}
	cases := []struct {
		name   string
		evt    *nostr.Event
		authed string
		reject bool
	}{
		{"not a noscat kind", ev(1, memberPK, 0), memberPK, true},
		{"not logged in", ev(KindGroup, randomPK, 0, h), "", true},
		{"member group message", ev(KindGroup, randomPK, 0, h), memberPK, false},
		{"group message without h", ev(KindGroup, randomPK, 0), memberPK, true},
		{"non-member group message", ev(KindGroup, randomPK, 0, h), joinerPK, true},
		{"joiner key package", ev(KindKeyPackage, joinerPK, 0), joinerPK, false},
		{"joiner inbox relays", ev(KindInbox, joinerPK, 0), joinerPK, false},
		{"someone else's key package", ev(KindKeyPackage, memberPK, 0), joinerPK, true},
		{"joiner gift wrap (join request)", ev(KindGiftWrap, randomPK, 0, to(memberPK)), joinerPK, false},
		{"gift wrap backdated two days", ev(KindGiftWrap, randomPK, 47*time.Hour, to(joinerPK)), memberPK, false},
		{"gift wrap backdated three days", ev(KindGiftWrap, randomPK, 72*time.Hour, to(joinerPK)), memberPK, true},
		{"gift wrap to nobody", ev(KindGiftWrap, randomPK, 0), memberPK, true},
		{"gift wrap to two", ev(KindGiftWrap, randomPK, 0, to(joinerPK), to(memberPK)), memberPK, true},
		{"group message an hour old", ev(KindGroup, randomPK, time.Hour, h), memberPK, true},
		{"from the future", ev(KindGroup, randomPK, -time.Hour, h), memberPK, true},
		{"deleting own key package", ev(KindDeletion, joinerPK, 0, nostr.Tag{"a", "30443:" + joinerPK + ":ab"}, nostr.Tag{"k", "30443"}), joinerPK, false},
		{"deletion not logged in", ev(KindDeletion, joinerPK, 0, nostr.Tag{"a", "30443:" + joinerPK + ":ab"}), "", true},
		{"deleting someone else's key package", ev(KindDeletion, joinerPK, 0, nostr.Tag{"a", "30443:" + memberPK + ":ab"}), joinerPK, true},
		{"deletion signed by someone else", ev(KindDeletion, memberPK, 0, nostr.Tag{"a", "30443:" + memberPK + ":ab"}), joinerPK, true},
		{"deleting another kind", ev(KindDeletion, joinerPK, 0, nostr.Tag{"a", "10002:" + joinerPK + ":"}), joinerPK, true},
		{"deleting by event id", ev(KindDeletion, joinerPK, 0, nostr.Tag{"e", "00"}), joinerPK, true},
		{"deletion naming nothing", ev(KindDeletion, joinerPK, 0), joinerPK, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, msg := testPolicy().CheckEvent(tc.evt, tc.authed, "")
			if got != tc.reject {
				t.Fatalf("CheckEvent = %v (%q), want %v", got, msg, tc.reject)
			}
		})
	}
}

func TestCheckEventLimits(t *testing.T) {
	p := testPolicy()
	big := ev(KindGiftWrap, randomPK, 0, to(joinerPK))
	big.Content = string(make([]byte, 2048))
	if r, _ := p.CheckEvent(big, memberPK, ""); !r {
		t.Fatal("oversized content accepted")
	}
	// A key that is not a member publishes small events only.
	p.MaxContentBytes = 256 << 10
	big.Content = string(make([]byte, joinerMaxContent+1))
	if r, _ := p.CheckEvent(big, joinerPK, ""); !r {
		t.Fatal("a joiner's oversized gift wrap accepted")
	}
	if r, msg := p.CheckEvent(big, memberPK, ""); r {
		t.Fatalf("a member's Welcome-sized gift wrap refused: %s", msg)
	}
	p.Groups = map[string]bool{"11": true}
	if r, _ := p.CheckEvent(ev(KindGroup, randomPK, 0, nostr.Tag{"h", "22"}), memberPK, ""); !r {
		t.Fatal("group message for another group accepted")
	}
	if r, msg := p.CheckEvent(ev(KindGroup, randomPK, 0, nostr.Tag{"h", "11"}), memberPK, ""); r {
		t.Fatalf("group message for a served group rejected: %s", msg)
	}
	p.JoinLimit = NewRateLimiter(2, time.Minute)
	for i := 0; i < 2; i++ {
		if r, msg := p.CheckEvent(ev(KindGiftWrap, randomPK, 0, to(memberPK)), joinerPK, "1.2.3.4"); r {
			t.Fatalf("join %d rejected: %s", i, msg)
		}
	}
	if r, _ := p.CheckEvent(ev(KindGiftWrap, randomPK, 0, to(memberPK)), joinerPK, "1.2.3.4"); !r {
		t.Fatal("joiner past its rate limit accepted")
	}
	// The address counts first: fresh keys from it are refused, and not
	// tracked.
	fresh := nostr.GeneratePrivateKey()
	freshPK, _ := nostr.GetPublicKey(fresh)
	if r, _ := p.CheckEvent(ev(KindGiftWrap, randomPK, 0, to(memberPK)), freshPK, "1.2.3.4"); !r {
		t.Fatal("a fresh key from an address past its limit accepted")
	}
	if _, tracked := p.JoinLimit.keys.Load("pk:" + freshPK); tracked {
		t.Fatal("a key from an address past its limit was tracked")
	}
}

func TestCheckFilter(t *testing.T) {
	h := nostr.TagMap{"h": {"00"}}
	cases := []struct {
		name   string
		filter nostr.Filter
		authed string
		reject bool
	}{
		{"not logged in", nostr.Filter{Kinds: []int{KindGroup}, Tags: h}, "", true},
		{"no kinds", nostr.Filter{Tags: h}, memberPK, true},
		{"member groups by h", nostr.Filter{Kinds: []int{KindGroup}, Tags: h}, memberPK, false},
		{"member groups unscoped", nostr.Filter{Kinds: []int{KindGroup}}, memberPK, true},
		{"non-member groups", nostr.Filter{Kinds: []int{KindGroup}, Tags: h}, joinerPK, true},
		{"own gift wraps", nostr.Filter{Kinds: []int{KindGiftWrap}, Tags: nostr.TagMap{"p": {joinerPK}}}, joinerPK, false},
		{"someone else's gift wraps", nostr.Filter{Kinds: []int{KindGiftWrap}, Tags: nostr.TagMap{"p": {memberPK}}}, joinerPK, true},
		{"gift wraps unscoped", nostr.Filter{Kinds: []int{KindGiftWrap}}, memberPK, true},
		{"member key packages by author", nostr.Filter{Kinds: []int{KindKeyPackage}, Authors: []string{joinerPK}}, memberPK, false},
		{"non-member key packages", nostr.Filter{Kinds: []int{KindKeyPackage}, Authors: []string{memberPK}}, joinerPK, true},
		{"joiner reads inbox relays", nostr.Filter{Kinds: []int{KindInbox}, Authors: []string{memberPK}}, joinerPK, false},
		{"relay lists unscoped", nostr.Filter{Kinds: []int{KindRelayList}}, memberPK, true},
		{"other kinds: empty answer", nostr.Filter{Kinds: []int{1}}, joinerPK, false},
		{"deletion requests", nostr.Filter{Kinds: []int{KindDeletion}, Authors: []string{joinerPK}}, memberPK, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, msg := testPolicy().CheckFilter(tc.filter, tc.authed)
			if got != tc.reject {
				t.Fatalf("CheckFilter = %v (%q), want %v", got, msg, tc.reject)
			}
		})
	}
}

func TestParseMembers(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	npub := mustNpub(t, pk)
	sk2 := nostr.GeneratePrivateKey()
	pk2, _ := nostr.GetPublicKey(sk2)
	text := "mesh \"home " + mustNpub(t, pk2) + "\", 3 member(s)\n" +
		npub + "  motherbox            this device\n" +
		memberPK + "  named " + mustNpub(t, pk2) + " to get it in\n" +
		"# " + randomPK + " commented out\n" +
		memberPK + "\n" +
		npub + " again\n" +
		"npub1bad not one\n"
	got := ParseMembers(text)
	if len(got) != 2 || got[0] != pk || got[1] != memberPK {
		t.Fatalf("ParseMembers = %v, want [%s %s]", got, pk, memberPK)
	}
}

// A member the list does not have yet is let in after an on-demand reload,
// and reloads are rate limited.
func TestRecheckReloadsOnMiss(t *testing.T) {
	p := testPolicy()
	loads := 0
	r := &Reloader{Every: time.Hour, Load: func() { loads++; p.Members.Set([]string{memberPK, joinerPK}) }}
	p.OnMiss = r.Reload
	h := nostr.Tag{"h", "00"}
	if reject, msg := p.CheckEvent(ev(KindGroup, randomPK, 0, h), joinerPK, ""); reject {
		t.Fatalf("new member refused after reload: %s", msg)
	}
	if reject, _ := p.CheckFilter(nostr.Filter{Kinds: []int{KindGroup}, Tags: nostr.TagMap{"h": {"00"}}}, randomPK); !reject {
		t.Fatal("outsider let in")
	}
	if loads != 1 {
		t.Fatalf("%d reloads, want 1 (rate limited)", loads)
	}
}

// At boot the members command can fail (noscat still starting): the first
// load is retried soon, not after a whole refresh interval.
func TestRefreshRetriesAFailedFirstLoad(t *testing.T) {
	prev := firstLoadRetry
	firstLoadRetry = 50 * time.Millisecond
	t.Cleanup(func() { firstLoadRetry = prev })
	file := filepath.Join(t.TempDir(), "members")
	a := NewAllowlist()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go MemberSource{File: file}.Refresh(ctx, a, time.Hour)
	time.Sleep(100 * time.Millisecond)
	if a.Len() != 0 {
		t.Fatalf("loaded %d before the file existed", a.Len())
	}
	pk := nostr.GeneratePrivateKey()
	pub, _ := nostr.GetPublicKey(pk)
	if err := os.WriteFile(file, []byte(pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for a.Len() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the failed first load was not retried")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The list that loaded last time is served at the next start, before the
// source answers (at boot noscat may be waiting for this very relay).
func TestTheLastListIsServedUntilTheSourceAnswers(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "members")
	pk := nostr.GeneratePrivateKey()
	pub, _ := nostr.GetPublicKey(pk)
	if err := os.WriteFile(file, []byte(pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := MemberSource{File: file, Cache: filepath.Join(dir, "members.cache")}
	if !src.Update(context.Background(), NewAllowlist()) {
		t.Fatal("first load failed")
	}
	// Next start: the source is gone for now.
	os.Remove(file)
	a := NewAllowlist()
	src.LoadCache(a)
	if !a.Has(pub) || a.Len() != 1 {
		t.Fatalf("cache not served: %d members", a.Len())
	}
}

// IPv6 clients are limited by their /64, and a full limiter refuses new
// keys instead of growing.
func TestRateLimiterKeys(t *testing.T) {
	if a, b := ipKeyString("2001:db8:1:2::1"), ipKeyString("2001:db8:1:2:ffff::9"); a != b {
		t.Fatalf("one /64, two keys: %s %s", a, b)
	}
	if ipKeyString("2001:db8:1:3::1") == ipKeyString("2001:db8:1:2::1") {
		t.Fatal("two /64s, one key")
	}
	if ipKeyString("1.2.3.4") != "1.2.3.4" {
		t.Fatal("IPv4 changed")
	}
	l := NewBoundedRateLimiter(1, time.Minute, 2)
	defer l.Stop()
	if !l.Allow("a") || !l.Allow("b") {
		t.Fatal("refused under the bound")
	}
	// A newcomer past the bound is tracked, in place of an old key: made
	// up keys must not lock real newcomers out.
	if !l.Allow("c") {
		t.Fatal("a new key refused at the bound")
	}
	if n := l.size.Load(); n != 2 {
		t.Fatalf("%d keys tracked, bound 2", n)
	}
	if l.Allow("c") {
		t.Fatal("the newcomer's limit does not hold")
	}
}

// Behind the local proxy the client is the entry the proxy appended; a
// header from anyone else counts for nothing.
func TestClientIP(t *testing.T) {
	r := func(remote string, xff ...string) *http.Request {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = remote
		for _, v := range xff {
			req.Header.Add("X-Forwarded-For", v)
		}
		return req
	}
	cases := []struct {
		req  *http.Request
		want string
	}{
		{r("127.0.0.1:5000", "6.6.6.6, 1.2.3.4"), "1.2.3.4"},
		{r("127.0.0.1:5000", "6.6.6.6", "1.2.3.4"), "1.2.3.4"},
		{r("[::1]:5000", "2001:db8::1"), "2001:db8::1"},
		{r("127.0.0.1:5000"), "127.0.0.1"},
		{r("9.9.9.9:5000", "1.2.3.4"), "9.9.9.9"},
	}
	for _, c := range cases {
		if got := clientIP(c.req); got != c.want {
			t.Errorf("clientIP(%s %v) = %s, want %s", c.req.RemoteAddr, c.req.Header.Values("X-Forwarded-For"), got, c.want)
		}
	}
	// A proxy in TRUSTED_PROXIES (Caddy reaching a container from the
	// bridge gateway) counts like loopback; other addresses still do not.
	proxies, err := parseTrustedProxies([]string{"172.16.0.0/12", " 10.0.0.9 "})
	if err != nil {
		t.Fatal(err)
	}
	trustedProxies = proxies
	defer func() { trustedProxies = nil }()
	if got := clientIP(r("172.17.0.1:5000", "1.2.3.4")); got != "1.2.3.4" {
		t.Errorf("trusted proxy: %s", got)
	}
	if got := clientIP(r("10.0.0.9:5000", "1.2.3.4")); got != "1.2.3.4" {
		t.Errorf("trusted proxy by address: %s", got)
	}
	if got := clientIP(r("10.0.0.8:5000", "1.2.3.4")); got != "10.0.0.8" {
		t.Errorf("untrusted neighbour: %s", got)
	}
	if _, err := parseTrustedProxies([]string{"nonsense"}); err == nil {
		t.Error("a bad entry accepted")
	}
}

// A miss while someone else's reload runs waits for it and sees its
// result, but no longer than reloadWait; only one load runs.
func TestReloadWaitsForTheOneInProgress(t *testing.T) {
	var loads atomic.Int32
	release := make(chan struct{})
	r := &Reloader{Every: time.Hour, Load: func() { loads.Add(1); <-release }}
	done := make(chan struct{})
	go func() { r.Reload(); close(done) }()
	for loads.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	waited := make(chan struct{})
	go func() { r.Reload(); close(waited) }()
	select {
	case <-waited:
		t.Fatal("did not wait for the reload in progress")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-done
	<-waited
	if n := loads.Load(); n != 1 {
		t.Fatalf("%d loads, want 1", n)
	}
}

// A deletion request is checked before khatru looks up its tags, and may
// not be huge.
func TestDeletionTagLimit(t *testing.T) {
	pk := memberPK
	tags := nostr.Tags{}
	for i := 0; i <= maxDeletionTags; i++ {
		tags = append(tags, nostr.Tag{"a", fmt.Sprintf("%d:%s:%d", KindKeyPackage, pk, i)})
	}
	if msg := checkDeletion(&nostr.Event{Kind: KindDeletion, PubKey: pk, Tags: tags}); msg == "" {
		t.Fatal("a huge deletion request passed")
	}
	if msg := checkDeletion(&nostr.Event{Kind: KindDeletion, PubKey: pk, Tags: tags[:2]}); msg != "" {
		t.Fatalf("a small one refused: %s", msg)
	}
}

// A key that is not a member is limited by its address too: fresh keys
// per query do not get a fresh budget each.
func TestJoinerReadsLimitedByAddress(t *testing.T) {
	p := testPolicy()
	p.JoinReadLimit = NewBoundedRateLimiter(2, time.Minute, 100)
	defer p.JoinReadLimit.Stop()
	f := nostr.Filter{Kinds: []int{KindRelayList}, Authors: []string{memberPK}}
	refused := false
	for i := 0; i < 4; i++ {
		if reject, _ := p.CheckFilterFrom(f, fmt.Sprintf("%064x", i+1), "9.9.9.9"); reject {
			refused = true
		}
	}
	if !refused {
		t.Fatal("fresh keys from one address read past its limit")
	}
}
