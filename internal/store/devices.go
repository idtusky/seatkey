package store

import (
	"database/sql"
	"errors"
	"time"
)

// ErrSeatLimit is returned when activating a new device would exceed the
// license's seat limit.
var ErrSeatLimit = errors.New("seat limit reached")

// ActiveDeviceCount returns how many devices currently hold a seat on licenseID.
func (s *Store) ActiveDeviceCount(licenseID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM devices WHERE license_id = ? AND deactivated_at IS NULL`,
		licenseID).Scan(&n)
	return n, err
}

// GetActiveDevice returns the device row for deviceID on this license if it
// is currently active (not deactivated). ErrNotFound otherwise.
func (s *Store) GetActiveDevice(licenseID, deviceID string) (Device, error) {
	var d Device
	err := s.db.QueryRow(`
		SELECT id, license_id, device_id, device_name, activated_at, last_seen_at, deactivated_at
		FROM devices WHERE license_id = ? AND device_id = ? AND deactivated_at IS NULL
	`, licenseID, deviceID).Scan(&d.ID, &d.LicenseID, &d.DeviceID, &d.DeviceName,
		&d.ActivatedAt, &d.LastSeenAt, &d.DeactivatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	return d, err
}

// ActivateDevice inserts a new active device row, or, if deviceID previously
// held and then freed a seat on this license, revives that row instead of
// inserting a duplicate — device_id is only unique per license, so a second
// activation attempt after deactivation must reuse the row rather than
// violate the UNIQUE(license_id, device_id) constraint. Callers must first
// check ActiveDeviceCount against the license's MaxDevices themselves,
// inside the same logical operation, to enforce the seat limit.
func (s *Store) ActivateDevice(licenseID, deviceID, deviceName string) (Device, error) {
	now := time.Now().UTC()
	d := Device{
		LicenseID:   licenseID,
		DeviceID:    deviceID,
		DeviceName:  deviceName,
		ActivatedAt: now,
		LastSeenAt:  now,
	}
	err := s.db.QueryRow(`
		INSERT INTO devices (license_id, device_id, device_name, activated_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(license_id, device_id) DO UPDATE SET
			device_name = excluded.device_name,
			activated_at = excluded.activated_at,
			last_seen_at = excluded.last_seen_at,
			deactivated_at = NULL
		RETURNING id
	`, d.LicenseID, d.DeviceID, d.DeviceName, d.ActivatedAt, d.LastSeenAt).Scan(&d.ID)
	return d, err
}

// ActivateDeviceIfSeat atomically activates deviceID on licenseID while
// enforcing maxDevices: the active-seat count and the device insert run in
// one transaction, so concurrent activations cannot oversell the limit.
// Reactivating a device that already holds a seat is idempotent and does not
// consume a new seat. It returns ErrSeatLimit when the limit is reached.
func (s *Store) ActivateDeviceIfSeat(licenseID string, maxDevices int, deviceID, deviceName string) (Device, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Device{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// An already-active device holds a seat already: activating it again
	// must not trip the limit (and must not fail when the limit is full).
	var one int
	qerr := tx.QueryRow(`SELECT 1 FROM devices WHERE license_id = ? AND device_id = ? AND deactivated_at IS NULL`, licenseID, deviceID).Scan(&one)
	switch {
	case qerr == nil:
		// already active
	case errors.Is(qerr, sql.ErrNoRows):
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE license_id = ? AND deactivated_at IS NULL`, licenseID).Scan(&n); err != nil {
			return Device{}, err
		}
		if n >= maxDevices {
			return Device{}, ErrSeatLimit
		}
	default:
		return Device{}, qerr
	}

	now := time.Now().UTC()
	d := Device{
		LicenseID:   licenseID,
		DeviceID:    deviceID,
		DeviceName:  deviceName,
		ActivatedAt: now,
		LastSeenAt:  now,
	}
	err = tx.QueryRow(`
		INSERT INTO devices (license_id, device_id, device_name, activated_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(license_id, device_id) DO UPDATE SET
			device_name = excluded.device_name,
			activated_at = excluded.activated_at,
			last_seen_at = excluded.last_seen_at,
			deactivated_at = NULL
		RETURNING id
	`, licenseID, deviceID, deviceName, now, now).Scan(&d.ID)
	if err != nil {
		return Device{}, err
	}
	if err := tx.Commit(); err != nil {
		return Device{}, err
	}
	return d, nil
}

// TouchDevice updates a device's last-seen timestamp.
func (s *Store) TouchDevice(id int64) error {
	_, err := s.db.Exec(`UPDATE devices SET last_seen_at = ? WHERE id = ?`, time.Now().UTC(), id)
	return err
}

// DeactivateDevice frees the seat held by deviceID on licenseID.
func (s *Store) DeactivateDevice(licenseID, deviceID string) error {
	res, err := s.db.Exec(`
		UPDATE devices SET deactivated_at = ?
		WHERE license_id = ? AND device_id = ? AND deactivated_at IS NULL
	`, time.Now().UTC(), licenseID, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	// Freeing a seat must also kill the seat's old offline activations: the
	// signed revocation list is how an air-gapped client learns about it.
	return s.addRevocation(licenseID, deviceID, "seat_freed")
}

// ListDevices returns every device ever activated on licenseID, active or not.
func (s *Store) ListDevices(licenseID string) ([]Device, error) {
	rows, err := s.db.Query(`
		SELECT id, license_id, device_id, device_name, activated_at, last_seen_at, deactivated_at
		FROM devices WHERE license_id = ? ORDER BY activated_at DESC
	`, licenseID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var devices []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.LicenseID, &d.DeviceID, &d.DeviceName,
			&d.ActivatedAt, &d.LastSeenAt, &d.DeactivatedAt); err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	return devices, rows.Err()
}
