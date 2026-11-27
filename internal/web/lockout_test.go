package web

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	skcrypto "github.com/Laaaaksh/seatkey/internal/crypto"
	"github.com/Laaaaksh/seatkey/internal/license"
	"github.com/Laaaaksh/seatkey/internal/store"
)

func TestLockoutThresholdAndWindow(t *testing.T) {
	l := newLockoutStore()
	now := time.Unix(1_700_000_000, 0)

	for i := 1; i < maxFailedLogins; i++ {
		if l.failed("ip-1", now) {
			t.Fatalf("failure %d must not lock yet", i)
		}
	}
	if !l.failed("ip-1", now) {
		t.Fatalf("failure %d must trigger the lockout", maxFailedLogins)
	}
	if !l.locked("ip-1", now) {
		t.Fatal("client should be locked right after the threshold")
	}

	// The lockout still stands halfway through the window...
	if l.locked("ip-1", now.Add(lockoutDuration/2)) {
		// fine, still locked
	} else {
		t.Fatal("expected lockout to still be active mid-window")
	}
	if !l.failed("ip-1", now.Add(lockoutDuration/2)) {
		t.Fatalf("attempts inside the window should report locked")
	}

	// ...and expires at the end of it, resetting the streak.
	if l.locked("ip-1", now.Add(lockoutDuration+time.Second)) {
		t.Fatal("lockout should expire after the window")
	}
	if l.failed("ip-1", now.Add(lockoutDuration+time.Second)) {
		t.Fatal("a fresh attempt after expiry must not immediately lock")
	}
}

func TestLockoutSucceededResetsStreak(t *testing.T) {
	l := newLockoutStore()
	now := time.Unix(1_700_000_000, 0)

	for i := 0; i < maxFailedLogins-1; i++ {
		l.failed("ip-1", now)
	}
	l.succeeded("ip-1")
	if l.locked("ip-1", now) {
		t.Fatal("locked flag must be cleared by a successful login")
	}

	// The next failure starts counting from scratch: it takes a full set
	// of failures to lock again.
	for i := 0; i < maxFailedLogins-1; i++ {
		if l.failed("ip-1", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("failure %d after reset must not lock yet", i+1)
		}
	}
	if !l.failed("ip-1", now.Add(time.Duration(maxFailedLogins)*time.Second)) {
		t.Fatal("threshold after reset must still lock")
	}
}

func TestLockoutStaleWindowResetsStreak(t *testing.T) {
	l := newLockoutStore()
	now := time.Unix(1_700_000_000, 0)

	// Two failures, then a long pause: the streak must not accumulate
	// forever, so one failure after the window is still below the limit.
	l.failed("ip-1", now)
	l.failed("ip-1", now.Add(2*time.Second))
	if l.failed("ip-1", now.Add(lockoutDuration+time.Second)) {
		t.Fatal("failure after a full quiet window must not lock (window reset)")
	}
}

func TestLockoutPruneDropsStaleEntries(t *testing.T) {
	l := newLockoutStore()
	now := time.Unix(1_700_000_000, 0)

	l.failed("stale", now)
	l.pruneLocked(now.Add(lockoutStaleAfter + time.Second))
	if l.locked("stale", now.Add(lockoutStaleAfter+time.Second)) {
		t.Fatal("pruned entry must be gone")
	}
	// succeeded() on a pruned entry is a no-op, not a panic.
	l.succeeded("stale")

	// A recently active entry survives pruning.
	l.failed("fresh", now)
	l.pruneLocked(now.Add(30 * time.Second))
	l.succeeded("fresh") // no panic means it still existed
}

// newLoginLockoutServer builds a server that already has an admin and whose
// lockout store has failedAttempts recorded for the test client (httptest
// always connects from 127.0.0.1). Seeding the store directly keeps this
// independent of the login rate limiter.
func newLoginLockoutServer(t *testing.T, failedAttempts int) *httptest.Server {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	seed, err := skcrypto.GenerateSeed()
	if err != nil {
		t.Fatalf("GenerateSeed: %v", err)
	}
	priv, pub, err := skcrypto.KeypairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeypairFromSeed: %v", err)
	}
	svc := license.NewService(s, priv, pub)

	srv, err := NewServer(s, svc, Config{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	hash, err := hashPassword("correct-horse-battery")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	if err := s.CreateAdmin(hash); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	for i := 0; i < failedAttempts; i++ {
		srv.lockouts.failed("127.0.0.1", time.Now())
	}

	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts
}

func TestLoginLockoutBlocksCorrectPassword(t *testing.T) {
	ts := newLoginLockoutServer(t, maxFailedLogins)

	// The threshold was reached: even the correct password is refused.
	resp, err := http.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}})
	if err != nil {
		t.Fatalf("login attempt: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		body, _ := readAll(resp)
		t.Fatalf("locked-out login status = %d, want 429 (body: %s)", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("locked-out response must carry Retry-After")
	}
}

func TestLoginLockoutBelowThresholdAllowsLogin(t *testing.T) {
	ts := newLoginLockoutServer(t, maxFailedLogins-1)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}})
	if err != nil {
		t.Fatalf("login attempt: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login below threshold: status=%d location=%q, want 303 /", resp.StatusCode, resp.Header.Get("Location"))
	}
}
