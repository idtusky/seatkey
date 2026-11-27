package store

import (
	"database/sql"
	"time"
)

// Revocation is one entry of the signed revocation list Seatkey publishes so
// clients can deny offline activations that were revoked after issuance.
type Revocation struct {
	LicenseKey string
	DeviceID   string // "*" means the whole license was revoked
	Reason     string
	RevokedAt  time.Time
}

// AddRevocation records that a license (deviceID "*") or one of its devices
// was revoked, idempotently. Revocation is irreversible, so re-revoking an
// existing (license_key, device_id) pair keeps the first timestamp: clients
// compare an entry's revoked_at against their token's issued_at, and a later
// timestamp would wrongly condemn a token re-issued after the first revoke.
func (s *Store) AddRevocation(licenseKey, deviceID, reason string) error {
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO revocations (license_key, device_id, reason, revoked_at)
		VALUES (?, ?, ?, ?)
	`, licenseKey, deviceID, reason, time.Now().UTC())
	return err
}

// addRevocation records a revocation for the license identified by
// licenseID, looked up by key inside the same statement. Nothing is written
// when the license does not exist — every caller has already loaded it.
func (s *Store) addRevocation(licenseID, deviceID, reason string) error {
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO revocations (license_key, device_id, reason, revoked_at)
		SELECT key, ?, ?, ? FROM licenses WHERE id = ?
	`, deviceID, reason, time.Now().UTC(), licenseID)
	return err
}

// addRevocationTx is addRevocation inside an already-open transaction.
func (s *Store) addRevocationTx(tx *sql.Tx, licenseID, deviceID, reason string) error {
	_, err := tx.Exec(`
		INSERT OR IGNORE INTO revocations (license_key, device_id, reason, revoked_at)
		SELECT key, ?, ?, ? FROM licenses WHERE id = ?
	`, deviceID, reason, time.Now().UTC(), licenseID)
	return err
}

// ListRevocations returns every recorded revocation, oldest first.
func (s *Store) ListRevocations() ([]Revocation, error) {
	rows, err := s.db.Query(`SELECT license_key, device_id, reason, revoked_at FROM revocations ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Revocation
	for rows.Next() {
		var r Revocation
		if err := rows.Scan(&r.LicenseKey, &r.DeviceID, &r.Reason, &r.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
