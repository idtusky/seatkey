package web

import (
	"testing"
	"time"
)

func TestRateLimiterAllowsBurstThenRefills(t *testing.T) {
	l := newRateLimiter(0.5, 3)
	now := time.Unix(1_700_000_000, 0)

	for i := 0; i < 3; i++ {
		if !l.allow("ip-1", now) {
			t.Fatalf("burst request %d should be allowed", i+1)
		}
	}
	if l.allow("ip-1", now) {
		t.Fatal("fourth request in the same instant should be denied")
	}

	// Two seconds later, rate 0.5/s has refilled one token.
	if !l.allow("ip-1", now.Add(2*time.Second)) {
		t.Fatal("request after refill should be allowed")
	}
	if l.allow("ip-1", now.Add(2*time.Second)) {
		t.Fatal("second request after refill should be denied (only one token refilled)")
	}

	// A fresh client is not affected by another client's bucket.
	if !l.allow("ip-2", now) {
		t.Fatal("fresh client should start with a full bucket")
	}
}

func TestRateLimiterPruneDropsIdleBuckets(t *testing.T) {
	l := newRateLimiter(1, 5)
	now := time.Unix(1_700_000_000, 0)

	for i := 0; i < 5; i++ {
		l.allow("ip-1", now)
	}
	if len(l.buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(l.buckets))
	}

	l.pruneLocked(now.Add(pruneIdle+time.Second), pruneIdle)
	if len(l.buckets) != 0 {
		t.Fatalf("prune should drop idle bucket, %d remain", len(l.buckets))
	}

	// A bucket touched recently survives pruning.
	l.allow("ip-2", now)
	l.pruneLocked(now.Add(30*time.Second), pruneIdle)
	if len(l.buckets) != 1 {
		t.Fatalf("recent bucket should survive, got %d", len(l.buckets))
	}
}

func TestFlashSetTakeOnce(t *testing.T) {
	f := newFlashStore()
	if _, ok := f.take("k"); ok {
		t.Fatal("take on empty store should miss")
	}
	f.set("k", "v")
	if v, ok := f.take("k"); !ok || v != "v" {
		t.Fatalf("take after set = %q, %v; want \"v\", true", v, ok)
	}
	if _, ok := f.take("k"); ok {
		t.Fatal("second take must miss (flash is one-shot)")
	}
}

func TestFlashPruneExpires(t *testing.T) {
	f := newFlashStore()
	f.set("stale", "old")
	// set() stamps the real clock; prune with a now far enough in the future.
	f.pruneLocked(time.Now().Add(f.ttl + time.Second))
	if _, ok := f.take("stale"); ok {
		t.Fatal("expired flash should be gone")
	}
}
