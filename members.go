package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr/nip19"
)

// Allowlist is the set of mesh members (hex pubkeys) allowed to use the
// relay. It is replaced as a whole on every refresh.
type Allowlist struct {
	mu      sync.RWMutex
	members map[string]bool
}

func NewAllowlist(pubkeys ...string) *Allowlist {
	a := &Allowlist{}
	a.Set(pubkeys)
	return a
}

func (a *Allowlist) Has(pubkey string) bool {
	if pubkey == "" {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.members[pubkey]
}

func (a *Allowlist) Len() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.members)
}

// Same reports whether the list holds exactly pubkeys.
func (a *Allowlist) Same(pubkeys []string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if len(a.members) != len(pubkeys) {
		return false
	}
	for _, pk := range pubkeys {
		if !a.members[pk] {
			return false
		}
	}
	return true
}

func (a *Allowlist) Set(pubkeys []string) {
	m := make(map[string]bool, len(pubkeys))
	for _, pk := range pubkeys {
		m[pk] = true
	}
	a.mu.Lock()
	a.members = m
	a.mu.Unlock()
}

var memberToken = regexp.MustCompile(`^(npub1[02-9ac-hj-np-z]{58}|[0-9a-f]{64})$`)

// ParseMembers reads the first word of each line as a member when it is an
// npub or a 64-character hex pubkey, so it reads a plain list (one per
// line, # comments) as well as the output of `noscat mesh members` (the
// npub, then the name and state). Only the first word: a member's name
// comes from its own adverts, and one named "npub1<someone>" must not let
// that key in. Returns hex pubkeys.
func ParseMembers(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || !memberToken.MatchString(fields[0]) {
			continue
		}
		// The first word of a line (`noscat mesh members` puts a name and
		// state after it).
		pk := fields[0]
		if strings.HasPrefix(pk, "npub1") {
			_, v, err := nip19.Decode(pk)
			if err != nil {
				continue
			}
			s, ok := v.(string)
			if !ok {
				continue
			}
			pk = s
		} else if _, err := hex.DecodeString(pk); err != nil {
			continue
		}
		if !seen[pk] {
			seen[pk] = true
			out = append(out, pk)
		}
	}
	return out
}

// MemberSource reads the member list from a file, a command, or both
// (merged).
type MemberSource struct {
	File    string
	Command string
	// Cache keeps the last list that loaded, for the next start: until a
	// fresh load succeeds the relay serves that list instead of nobody.
	// At boot noscat may need this relay to start, and the relay needs
	// noscat for the list; with nobody allowed, each waited for the other.
	Cache string
}

// LoadCache fills a with the list the last run loaded, if there is one.
func (s MemberSource) LoadCache(a *Allowlist) {
	if s.Cache == "" {
		return
	}
	b, err := os.ReadFile(s.Cache)
	if err != nil {
		return
	}
	if pks := ParseMembers(string(b)); len(pks) > 0 {
		a.Set(pks)
		log.Printf("members: %d from the last run, until the source answers", len(pks))
	}
}

func (s MemberSource) saveCache(pks []string) {
	if s.Cache == "" {
		return
	}
	tmp := s.Cache + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(pks, "\n")+"\n"), 0o600); err != nil {
		log.Printf("members cache: %s", err)
		return
	}
	if err := os.Rename(tmp, s.Cache); err != nil {
		log.Printf("members cache: %s", err)
	}
}

func (s MemberSource) Configured() bool { return s.File != "" || s.Command != "" }

func (s MemberSource) Load(ctx context.Context) ([]string, error) {
	var text strings.Builder
	if s.File != "" {
		b, err := os.ReadFile(s.File)
		if err != nil {
			return nil, fmt.Errorf("members file: %w", err)
		}
		text.Write(b)
		text.WriteByte('\n')
	}
	if s.Command != "" {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-c", s.Command)
		// The timeout kills the whole command (sh and what it started,
		// where process groups exist), and WaitDelay stops waiting for a
		// child that still holds stdout.
		ownProcessGroup(cmd)
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("members command: %w", err)
		}
		text.Write(out)
	}
	return ParseMembers(text.String()), nil
}

// Update loads the members into a. A failed or empty load keeps the
// previous list: a hiccup in noscat must not lock the mesh out (or, worse,
// open the relay to nobody's list).
func (s MemberSource) Update(ctx context.Context, a *Allowlist) bool {
	pks, err := s.Load(ctx)
	switch {
	case err != nil:
		log.Printf("members: %s; keeping %d", err, a.Len())
	case len(pks) == 0:
		log.Printf("members: source listed nobody; keeping %d", a.Len())
	default:
		if before := a.Len(); before != len(pks) {
			log.Printf("members: %d (was %d)", len(pks), before)
		}
		if !a.Same(pks) {
			a.Set(pks)
			s.saveCache(pks)
		}
		return true
	}
	return false
}

// firstLoadRetry is how soon a failed first load is retried, doubling up
// to the refresh interval: at boot noscat may still be starting, and until
// a load succeeds the relay lets nobody in.
var firstLoadRetry = 2 * time.Second

// Refresh loads the members now, retrying soon until that succeeds, and
// then every interval.
func (s MemberSource) Refresh(ctx context.Context, a *Allowlist, every time.Duration) {
	for wait := firstLoadRetry; !s.Update(ctx, a); wait = min(wait*2, every) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Update(ctx, a)
		}
	}
}

// Reloader reloads the member list on demand, at most once per interval:
// a device that joined (or a mesh made private) moments ago is let in at
// once instead of at the next scheduled refresh. Callers wait for a reload
// in progress (at most reloadWait), so they see its result; one slow
// command does not hold every miss for its whole timeout.
type Reloader struct {
	Every time.Duration
	Load  func()

	mu      sync.Mutex
	last    time.Time
	running chan struct{} // closed when the reload in progress ends
}

// reloadWait is how long a miss waits for someone else's reload.
const reloadWait = 5 * time.Second

func (r *Reloader) Reload() {
	r.mu.Lock()
	if ch := r.running; ch != nil {
		r.mu.Unlock()
		select {
		case <-ch:
		case <-time.After(reloadWait):
		}
		return
	}
	if time.Since(r.last) < r.Every {
		r.mu.Unlock()
		return
	}
	// Counted from the start: a slow command (up to its timeout) does not
	// let every miss meanwhile start another one when it ends.
	r.last = time.Now()
	ch := make(chan struct{})
	r.running = ch
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.running = nil
		r.mu.Unlock()
		close(ch)
	}()
	r.Load()
}
