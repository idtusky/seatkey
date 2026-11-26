package web

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// rateLimiter is a token bucket keyed by an arbitrary string (an IP address
// for now). Buckets are lazily pruned on access; the structure is safe for
// concurrent use. It is not a substitute for a WAF or a reverse proxy's
// limits, but it raises the cost of key enumeration and password
// brute-force on a single instance.
type rateLimiter struct {
	mu      sync.Mutex
	rate    float64 // tokens refilled per second
	burst   float64 // bucket capacity (also how many tokens a fresh client gets)
	ops     uint64  // buckets-seen counter, drives periodic pruning
	buckets map[string]*rateBucket
}

// pruneEvery allows bounds the map's size without a dedicated goroutine:
// every 2^pruneEveryShift ops we walk and drop idle buckets.
const pruneEvery = 1 << 10

// pruneIdle drops buckets untouched longer than this.
const pruneIdle = 10 * time.Minute

type rateBucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(rate, burst float64) *rateLimiter {
	return &rateLimiter{
		rate:    rate,
		burst:   burst,
		buckets: make(map[string]*rateBucket),
	}
}

// allow reports whether one token is available for key now, consuming it if
// so. A missing bucket starts full (burst tokens).
func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		b = &rateBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	l.ops++
	if l.ops%pruneEvery == 0 {
		l.pruneLocked(now, pruneIdle)
	}
	return allowed
}

// pruneLocked forgets buckets idle for longer than idleFor; caller holds the
// lock.
func (l *rateLimiter) pruneLocked(now time.Time, idleFor time.Duration) {
	for k, b := range l.buckets {
		if now.Sub(b.last) > idleFor {
			delete(l.buckets, k)
		}
	}
}

// clientIP returns the remote address without its port. When the server sits
// behind a reverse proxy that sets X-Forwarded-For and TrustProxy is on, the
// first value of that header is used instead, so all clients don't share the
// proxy's address.
func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if xff := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0]); xff != "" {
			return xff
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limited wraps h with a rate limiter; on refusal it writes a 429 with a
// Retry-After header and does not call h.
func (s *Server) limited(l *rateLimiter, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(s.clientIP(r), time.Now()) {
			w.Header().Set("Retry-After", "10")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		h(w, r)
	}
}
