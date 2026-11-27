package license

import (
	"errors"
	"testing"
	"time"

	skcrypto "github.com/Laaaaksh/seatkey/internal/crypto"
	"github.com/Laaaaksh/seatkey/internal/store"
)

func revokeEnv(t *testing.T, svc *Service, revokeAt time.Time) *skcrypto.Envelope {
	t.Helper()
	if err := svc.store.AddRevocation("SEAT-AAAA-BBBB-CCCC-DDDD", "device-1", "seat_freed"); err != nil {
		t.Fatalf("AddRevocation: %v", err)
	}
	env, err := svc.IssueRevocationList()
	if err != nil {
		t.Fatalf("IssueRevocationList: %v", err)
	}
	return &env
}

func TestCheckRevocationsNoListIsFine(t *testing.T) {
	svc, _, _ := newTestService(t)
	tok := Token{LicenseKey: "SEAT-AAAA-BBBB-CCCC-DDDD", DeviceID: "device-1", IssuedAt: time.Now()}
	if err := CheckRevocations(svc.PublicKey(), nil, tok); err != nil {
		t.Fatalf("no revocation list must verify clean, got %v", err)
	}
}

func TestCheckRevocationsRejectsTamperedList(t *testing.T) {
	svc, _, _ := newTestService(t)
	env := revokeEnv(t, svc, time.Now())
	// Flip a byte of the payload so the signature check must fail.
	appended := *env
	appended.Payload += "AA=="
	tok := Token{LicenseKey: "SEAT-AAAA-BBBB-CCCC-DDDD", DeviceID: "device-1", IssuedAt: time.Now()}
	if err := CheckRevocations(svc.PublicKey(), &appended, tok); err == nil {
		t.Fatal("tampered revocation list must be rejected")
	}
}

func TestCheckRevocationsWholeLicenseRevocation(t *testing.T) {
	svc, _, _ := newTestService(t)
	now := time.Now()
	_ = svc.store.AddRevocation("SEAT-AAAA-BBBB-CCCC-DDDD", "*", "license_revoked")
	env, err := svc.IssueRevocationList()
	if err != nil {
		t.Fatalf("IssueRevocationList: %v", err)
	}

	// A token issued before the revoke is killed...
	tok := Token{LicenseKey: "SEAT-AAAA-BBBB-CCCC-DDDD", DeviceID: "any-device", IssuedAt: now.Add(-time.Hour)}
	if err := CheckRevocations(svc.PublicKey(), &env, tok); !errors.Is(err, ErrRevoked) {
		t.Fatalf("pre-revoke token must be revoked, got %v", err)
	}
	// ...but a token issued after the revoke survives (re-issued license).
	tok.IssuedAt = now.Add(time.Hour)
	if err := CheckRevocations(svc.PublicKey(), &env, tok); err != nil {
		t.Fatalf("post-revoke token must survive, got %v", err)
	}
}

func TestCheckRevocationsDeviceEntry(t *testing.T) {
	svc, _, _ := newTestService(t)
	now := time.Now()
	_ = svc.store.AddRevocation("SEAT-AAAA-BBBB-CCCC-DDDD", "device-1", "seat_freed")
	env, err := svc.IssueRevocationList()
	if err != nil {
		t.Fatalf("IssueRevocationList: %v", err)
	}

	// The exact device is revoked; a sibling device is not.
	bad := Token{LicenseKey: "SEAT-AAAA-BBBB-CCCC-DDDD", DeviceID: "device-1", IssuedAt: now.Add(-time.Hour)}
	if err := CheckRevocations(svc.PublicKey(), &env, bad); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked device must be refused, got %v", err)
	}
	good := Token{LicenseKey: "SEAT-AAAA-BBBB-CCCC-DDDD", DeviceID: "device-2", IssuedAt: now.Add(-time.Hour)}
	if err := CheckRevocations(svc.PublicKey(), &env, good); err != nil {
		t.Fatalf("sibling device must survive, got %v", err)
	}
	// Another license's revocation does not touch this token.
	other := Token{LicenseKey: "SEAT-XXXX-XXXX-XXXX-XXXX", DeviceID: "device-1", IssuedAt: now.Add(-time.Hour)}
	if err := CheckRevocations(svc.PublicKey(), &env, other); err != nil {
		t.Fatalf("unrelated license must survive, got %v", err)
	}
}

func TestCheckRevocationsReissuedTokenSurvives(t *testing.T) {
	svc, _, _ := newTestService(t)
	now := time.Now()
	// A device is freed, then re-activates: the new token (issued_at after
	// the revocation) must be accepted while the old one is not.
	_ = svc.store.AddRevocation("SEAT-AAAA-BBBB-CCCC-DDDD", "device-1", "seat_freed")
	env, err := svc.IssueRevocationList()
	if err != nil {
		t.Fatalf("IssueRevocationList: %v", err)
	}

	old := Token{LicenseKey: "SEAT-AAAA-BBBB-CCCC-DDDD", DeviceID: "device-1", IssuedAt: now.Add(-2 * time.Hour)}
	if err := CheckRevocations(svc.PublicKey(), &env, old); !errors.Is(err, ErrRevoked) {
		t.Fatalf("old token must be revoked, got %v", err)
	}
	reissued := Token{LicenseKey: "SEAT-AAAA-BBBB-CCCC-DDDD", DeviceID: "device-1", IssuedAt: now.Add(time.Hour)}
	if err := CheckRevocations(svc.PublicKey(), &env, reissued); err != nil {
		t.Fatalf("re-issued token must survive, got %v", err)
	}
}

func TestCheckRevocationsRejectsUnknownListType(t *testing.T) {
	svc, _, _ := newTestService(t)
	// A list with a future type must fail closed rather than be misread.
	list := RevocationList{Type: "seatkey.revocation_list.v9", GeneratedAt: time.Now()}
	env, err := skcrypto.Sign(svc.priv, list)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	tok := Token{LicenseKey: "SEAT-AAAA-BBBB-CCCC-DDDD", DeviceID: "device-1", IssuedAt: time.Now()}
	if err := CheckRevocations(svc.PublicKey(), &env, tok); err == nil {
		t.Fatal("unknown list type must be rejected")
	}
}

func TestIssueRevocationListRoundTrip(t *testing.T) {
	svc, s, _ := newTestService(t)
	lic := store.License{Key: "SEAT-AAAA-BBBB-CCCC-DDDD", ProductName: "Acme", MaxDevices: 2}
	if err := s.AddRevocation(lic.Key, "device-1", "seat_freed"); err != nil {
		t.Fatalf("AddRevocation: %v", err)
	}
	if err := s.AddRevocation(lic.Key, "*", "license_revoked"); err != nil {
		t.Fatalf("AddRevocation: %v", err)
	}

	env, err := svc.IssueRevocationList()
	if err != nil {
		t.Fatalf("IssueRevocationList: %v", err)
	}
	var list RevocationList
	if err := skcrypto.Verify(svc.PublicKey(), env, &list); err != nil {
		t.Fatalf("verify issued list: %v", err)
	}
	if list.Type != RevocationListType {
		t.Fatalf("type = %q, want %q", list.Type, RevocationListType)
	}
	if list.GeneratedAt.IsZero() {
		t.Fatal("generated_at must be set")
	}
	if len(list.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d: %+v", len(list.Entries), list.Entries)
	}

	// An empty list is still a valid, verifiable envelope.
	emptyEnv, err := svc.IssueRevocationList()
	if err != nil {
		t.Fatalf("empty IssueRevocationList: %v", err)
	}
	var empty RevocationList
	if err := skcrypto.Verify(svc.PublicKey(), emptyEnv, &empty); err != nil {
		t.Fatalf("verify empty list: %v", err)
	}
	if empty.Entries == nil || len(empty.Entries) != 2 {
		t.Fatalf("second issuance must still contain the two revocations, got %+v", empty.Entries)
	}
}
