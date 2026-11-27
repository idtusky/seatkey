package web

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Login failure lockout, handled in the product itself — not "leave it to a
// WAF". maxFailedLogins wrong passwords from one client within a
// lockoutDuration window lock that client out for lockoutDuration, during
// which even the correct password is rejected. This stops password guessing
// even when the login rate limiter is bypassed (a botnet, or spoofed
// X-Forwarded-For values where TrustProxy is on).
//
// Counts are per client and live in memory: a restart resets them and the
// window is short, so there is nothing to persist.
const (
	maxFailedLogins = 5
	lockoutDuration = 15 * time.Minute
	// lockoutsPruneEvery bounds the byKey map: every N operations stale
	// entries are dropped, mirroring rateLimiter's approach (no goroutine).
	lockoutsPruneEvery = 1 << 10
	// lockoutStaleAfter is how long an idle entry may stay before pruning
	// drops it: the lockout window plus headroom for resumed attempts.
	lockoutStaleAfter = 2 * lockoutDuration
)

// lockoutEntry is one client's failure state.
type lockoutEntry struct {
	failures    int       // consecutive failures inside the sliding window
	lockedUntil time.Time // zero while not locked out
	last        time.Time // last recorded failure
}

// lockoutStore tracks login failures per client key (the client IP).
type lockoutStore struct {
	mu    sync.Mutex
	ops   uint64
	byKey map[string]*lockoutEntry
}

func newLockoutStore() *lockoutStore {
	return &lockoutStore{byKey: make(map[string]*lockoutEntry)}
}

// locked reports whether the client is inside a lockout window. It neither
// consumes nor records anything.
func (l *lockoutStore) locked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.byKey[key]
	return ok && now.Before(e.lockedUntil)
}

// failed records one failed attempt from key and reports whether the client
// is locked out now — either it just crossed the threshold or it was already
// inside a window.
func (l *lockoutStore) failed(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ops++
	if l.ops%lockoutsPruneEvery == 0 {
		l.pruneLocked(now)
	}

	e, ok := l.byKey[key]
	if !ok {
		e = &lockoutEntry{}
		l.byKey[key] = e
	}
	if now.Before(e.lockedUntil) {
		return true
	}
	// Failures older than one window no longer count: a pause resets the
	// streak instead of letting it accumulate forever.
	if e.failures > 0 && now.Sub(e.last) > lockoutDuration {
		e.failures = 0
	}
	e.failures++
	e.last = now
	if e.failures >= maxFailedLogins {
		e.lockedUntil = now.Add(lockoutDuration)
		e.failures = 0
		return true
	}
	return false
}

// succeeded clears a client's failure state after a successful login.
func (l *lockoutStore) succeeded(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.byKey, key)
}

// pruneLocked drops entries idle past lockoutStaleAfter; caller holds the
// lock.
func (l *lockoutStore) pruneLocked(now time.Time) {
	for k, e := range l.byKey {
		if now.Sub(e.last) > lockoutStaleAfter {
			delete(l.byKey, k)
		}
	}
}

// writeLockout responds 429 with Retry-After for a client inside its lockout
// window. Whatever it sends — right or wrong password — the lockout stands
// until it expires.
func writeLockout(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(int(lockoutDuration.Seconds())))
	http.Error(w, "too many failed login attempts; try again later", http.StatusTooManyRequests)
}
