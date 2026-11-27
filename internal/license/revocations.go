package license

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	skcrypto "github.com/Laaaaksh/seatkey/internal/crypto"
)

// ErrRevoked is returned by CheckRevocations when a token is on the signed
// revocation list.
var ErrRevoked = errors.New("license revoked")

// RevocationList is the signed payload Seatkey publishes so clients can deny
// offline activations that were revoked after being issued — the offline
// equivalent of a certificate revocation list. It is signed with the same
// Ed25519 key as activation envelopes, so a client needs nothing but the
// public key it already caches.
type RevocationList struct {
	Type        string            `json:"type"`
	GeneratedAt time.Time         `json:"generated_at"`
	Entries     []RevocationEntry `json:"entries"`
}

// RevocationEntry revokes a whole license (DeviceID "*") or one device of it.
type RevocationEntry struct {
	LicenseKey string    `json:"license_key"`
	DeviceID   string    `json:"device_id"`
	RevokedAt  time.Time `json:"revoked_at"`
	Reason     string    `json:"reason"`
}

// RevocationListType identifies the payload so future versions can be told
// apart without guessing.
const RevocationListType = "seatkey.revocation_list.v1"

// IssueRevocationList signs the current revocation list. Every client that
// fetches it — over the API or as a file the admin copies to an air-gapped
// machine — gets the same envelope.
func (s *Service) IssueRevocationList() (skcrypto.Envelope, error) {
	rs, err := s.store.ListRevocations()
	if err != nil {
		return skcrypto.Envelope{}, err
	}
	list := RevocationList{Type: RevocationListType, GeneratedAt: s.now().UTC()}
	for _, r := range rs {
		list.Entries = append(list.Entries, RevocationEntry{
			LicenseKey: r.LicenseKey,
			DeviceID:   r.DeviceID,
			RevokedAt:  r.RevokedAt.UTC(),
			Reason:     r.Reason,
		})
	}
	if list.Entries == nil {
		list.Entries = []RevocationEntry{}
	}
	return skcrypto.Sign(s.priv, list)
}

// CheckRevocations verifies a revocation-list envelope against pub and
// reports whether tok is revoked by it. This is the client's offline check:
// no network, only the cached public key and the signed list.
//
// Semantics (the "lenient" policy, for air-gapped kiosks): an entry only
// revokes a token when the entry was recorded strictly after the token was
// issued, so a device that is re-activated after a revocation gets a fresh
// token that survives, while the old offline file dies. A whole-license
// entry ("*") behaves the same way. A stale list is never a reason to fail:
// an offline machine may hold an old copy, and failing closed would brick
// kiosks — revocation lands when the admin ships a newer list.
//
// A nil env (no local list) verifies nothing and is not an error.
func CheckRevocations(pub ed25519.PublicKey, env *skcrypto.Envelope, tok Token) error {
	if env == nil {
		return nil
	}
	var list RevocationList
	if err := skcrypto.Verify(pub, *env, &list); err != nil {
		return fmt.Errorf("revocation list signature invalid: %w", err)
	}
	if list.Type != "" && list.Type != RevocationListType {
		return fmt.Errorf("revocation list type %q is not supported", list.Type)
	}
	for _, e := range list.Entries {
		if e.LicenseKey != tok.LicenseKey {
			continue
		}
		matches := e.DeviceID == "*" || e.DeviceID == tok.DeviceID
		if matches && e.RevokedAt.After(tok.IssuedAt) {
			return fmt.Errorf("%w: %s device %q revoked at %s",
				ErrRevoked, e.LicenseKey, e.DeviceID, e.RevokedAt.Format(time.RFC3339))
		}
	}
	return nil
}
