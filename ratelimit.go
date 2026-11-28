package main

import (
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
	// MaxKeys bounds the keys tracked at once (0: no bound). When full, a
	// new key is refused rather than tracked: keys can be made up (spoofed
	// UDP sources, fresh nostr keys), memory cannot.
	MaxKeys int64
	size    atomic.Int64
}

// NewRateLimiter creates a new rate limiter.
// limit: max requests per window (also the burst size)
// window: time window duration
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		burst:  float64(limit),
		refill: float64(limit) / window.Seconds(),
		window: window,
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
		if rl.MaxKeys > 0 && rl.size.Load() >= rl.MaxKeys {
			return false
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

// cleanup periodically removes stale keys to prevent memory leaks
// Runs without blocking Allow() calls on active keys
func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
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

// clientIP is the address a connection's limits count against. Behind a
// reverse proxy on the same host (RELAY_PORT is loopback by default, with
// Caddy in front) it is the last X-Forwarded-For entry, the one the proxy
// appended; earlier entries are whatever the client sent. A connection
// from anywhere else is its own address, whatever its headers say.
// (khatru's GetIP takes the first public entry, which a client can forge
// to dodge the per-IP join limit.)
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote := net.ParseIP(host)
	if remote == nil || !remote.IsLoopback() {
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
