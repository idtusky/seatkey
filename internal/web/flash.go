package web

import (
	"sync"
	"time"
)

// flashItem is a short-lived message attached to a resource (e.g. the signed
// offline-activation envelope for a license) that is shown once on the next
// page load and then forgotten. It replaces passing JSON through a redirect's
// query string, which leaked into logs and browser history and was limited by
// URL length.
type flashItem struct {
	value string
	seen  time.Time
}

// flashStore holds one-shot messages keyed by resource, with a TTL.
type flashStore struct {
	mu    sync.Mutex
	ttl   time.Duration
	items map[string]flashItem
}

func newFlashStore() *flashStore {
	return &flashStore{ttl: 10 * time.Minute, items: make(map[string]flashItem)}
}

// set stores value under key for the store's TTL.
func (f *flashStore) set(key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Bound the map when it grows past maxFlashItems: drop expired flashes
	// before adding the new one (no goroutine, like the rate limiter).
	if len(f.items) >= maxFlashItems {
		f.pruneLocked(time.Now())
	}
	f.items[key] = flashItem{value: value, seen: time.Now()}
}

// take returns and removes the message stored under key, or ok=false when
// there is none or it is expired. Reading consumes the flash.
func (f *flashStore) take(key string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	it, ok := f.items[key]
	if !ok {
		return "", false
	}
	delete(f.items, key)
	if time.Since(it.seen) > f.ttl {
		return "", false
	}
	return it.value, true
}

// maxFlashItems bounds the number of unread flashes kept; set prunes expired
// entries above it.
const maxFlashItems = 256

// pruneLocked drops expired entries; caller holds the lock. now is injected
// so tests can pin the clock.
func (f *flashStore) pruneLocked(now time.Time) {
	for k, it := range f.items {
		if now.Sub(it.seen) > f.ttl {
			delete(f.items, k)
		}
	}
}
