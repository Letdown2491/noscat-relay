package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// keyLimiter holds token-bucket state for a single key with its own lock.
type keyLimiter struct {
	mu       sync.Mutex
	tokens   float64
	last     time.Time
	lastUsed atomic.Int64 // Unix timestamp for cleanup decisions
}

// RateLimiter is a per-key token-bucket limiter. Each key refills at
// limit/window tokens per second up to a burst of `limit`, so checking a
// request is O(1) in time and memory (no per-request slice scan).
// sync.Map allows concurrent access to different keys without contention.
type RateLimiter struct {
	keys   sync.Map // map[string]*keyLimiter
	burst  float64
	refill float64 // tokens per second
	window time.Duration
	// maxKeys bounds the keys tracked at once (0: no bound). When full, a
	// new key takes the place of the least recently used of a few sampled
	// ones: keys can be made up (spoofed UDP sources, fresh nostr keys),
	// memory cannot, and refusing every new key would let a flood of made
	// up ones lock out real newcomers.
	maxKeys int64
	size    atomic.Int64
	stop    chan struct{}
	once    sync.Once
}

// evictSample is how many keys a full limiter looks at to pick one to
// drop: sync.Map ranges in no fixed order, so it is a random sample.
const evictSample = 16

// NewRateLimiter creates a new rate limiter.
// limit: max requests per window (also the burst size)
// window: time window duration
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return NewBoundedRateLimiter(limit, window, 0)
}

// NewBoundedRateLimiter is NewRateLimiter tracking at most maxKeys keys.
func NewBoundedRateLimiter(limit int, window time.Duration, maxKeys int64) *RateLimiter {
	rl := &RateLimiter{
		burst:   float64(limit),
		refill:  float64(limit) / window.Seconds(),
		window:  window,
		maxKeys: maxKeys,
		stop:    make(chan struct{}),
	}

	// Start cleanup goroutine
	go rl.cleanup()

	return rl
}

// Allow checks if a request from the given key should be allowed.
// Uses per-key locking so different keys don't block each other.
func (rl *RateLimiter) Allow(key string) bool {
	now := time.Now()

	// Avoid allocating a new limiter for keys that already exist (the hot path).
	val, ok := rl.keys.Load(key)
	if !ok {
		if rl.maxKeys > 0 && rl.size.Load() >= rl.maxKeys {
			rl.evictOne()
		}
		var loaded bool
		val, loaded = rl.keys.LoadOrStore(key, &keyLimiter{tokens: rl.burst, last: now})
		if !loaded {
			rl.size.Add(1)
		}
	}
	kl := val.(*keyLimiter)

	// Update last used timestamp (atomic, no lock needed)
	kl.lastUsed.Store(now.Unix())

	// Lock only this key's limiter
	kl.mu.Lock()
	defer kl.mu.Unlock()

	// Refill tokens based on elapsed time, capped at the burst size.
	if elapsed := now.Sub(kl.last).Seconds(); elapsed > 0 {
		kl.tokens += elapsed * rl.refill
		if kl.tokens > rl.burst {
			kl.tokens = rl.burst
		}
		kl.last = now
	}

	if kl.tokens < 1 {
		return false
	}
	kl.tokens--
	return true
}

// evictOne drops the least recently used of a sample of keys.
func (rl *RateLimiter) evictOne() {
	var oldest any
	oldestUsed := int64(0)
	seen := 0
	rl.keys.Range(func(key, val any) bool {
		used := val.(*keyLimiter).lastUsed.Load()
		if oldest == nil || used < oldestUsed {
			oldest, oldestUsed = key, used
		}
		seen++
		return seen < evictSample
	})
	if oldest != nil {
		if _, loaded := rl.keys.LoadAndDelete(oldest); loaded {
			rl.size.Add(-1)
		}
	}
}

// Stop ends the cleanup goroutine.
func (rl *RateLimiter) Stop() {
	rl.once.Do(func() { close(rl.stop) })
}

// cleanup periodically removes stale keys to prevent memory leaks
// Runs without blocking Allow() calls on active keys
func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-rl.stop:
			return
		case <-ticker.C:
		}
		now := time.Now()
		staleThreshold := now.Add(-rl.window * 2).Unix()

		// Collect stale keys first (no locks held during iteration)
		var staleKeys []string
		rl.keys.Range(func(key, val any) bool {
			kl := val.(*keyLimiter)
			if kl.lastUsed.Load() < staleThreshold {
				staleKeys = append(staleKeys, key.(string))
			}
			return true
		})

		// Delete stale keys
		for _, key := range staleKeys {
			if _, loaded := rl.keys.LoadAndDelete(key); loaded {
				rl.size.Add(-1)
			}
		}
	}
}

// ipKey is the rate limit key for a client address: the address for IPv4,
// its /64 for IPv6 (one host commonly holds a whole /64, so per-address
// keys would let it rotate past any limit).
func ipKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if v6 := ip.To16(); v6 != nil {
		return v6.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return ip.String()
}

// ipKeyString is ipKey for an address in text ("" stays "").
func ipKeyString(addr string) string {
	if ip := net.ParseIP(addr); ip != nil {
		return ipKey(ip)
	}
	return addr
}

// trustedProxies are the proxies besides loopback whose X-Forwarded-For
// counts (TRUSTED_PROXIES), set once at start.
var trustedProxies []*net.IPNet

// parseTrustedProxies reads TRUSTED_PROXIES entries: IPs or CIDRs.
func parseTrustedProxies(entries []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !strings.Contains(e, "/") {
			ip := net.ParseIP(e)
			if ip == nil {
				return nil, fmt.Errorf("TRUSTED_PROXIES: %q is not an address", e)
			}
			bits := 128
			if ip.To4() != nil {
				ip, bits = ip.To4(), 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(e)
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXIES: %w", err)
		}
		out = append(out, n)
	}
	return out, nil
}

func trustedProxy(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	for _, n := range trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP is the address a connection's limits count against. Behind a
// reverse proxy (on loopback, RELAY_PORT's default with Caddy in front, or
// at an address in TRUSTED_PROXIES) it is the last X-Forwarded-For entry,
// the one the proxy appended; earlier entries are whatever the client
// sent. A connection from anywhere else is its own address, whatever its
// headers say.
// (khatru's GetIP takes the first public entry, which a client can forge
// to dodge the per-IP join limit.)
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote := net.ParseIP(host)
	if remote == nil || !trustedProxy(remote) {
		return host
	}
	xff := r.Header.Values("X-Forwarded-For")
	if len(xff) == 0 {
		return host
	}
	parts := strings.Split(xff[len(xff)-1], ",")
	if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
		return ip.String()
	}
	return host
}
