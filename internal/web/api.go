package web

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/Laaaaksh/seatkey/internal/crypto"
	"github.com/Laaaaksh/seatkey/internal/license"
)

// activateRequest is shared by /v1/activate and /v1/validate: both key off
// the license key plus a client-chosen device identifier (a machine
// fingerprint, hardware ID, or similar - Seatkey does not prescribe how it is
// derived, only that the same device produces the same ID on every call).
type activateRequest struct {
	LicenseKey string `json:"license_key"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
}

// maxAPIBody caps the size of a license-check request; the fields it carries
// are small.
const maxAPIBody = 1 << 20 // 1 MiB

// maxFieldLens caps user-supplied strings so a client can't grow the
// database without bound through the public API.
const (
	maxLicenseKeyLen = 64
	maxDeviceIDLen   = 128
	maxDeviceNameLen = 256
)

func decodeJSON[T any](w http.ResponseWriter, r *http.Request) (T, error) {
	var v T
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&v)
	return v, err
}

// validActivateRequest checks the shared required fields and their lengths.
func validActivateRequest(req activateRequest) (httpStatus int, code, message string) {
	switch {
	case req.LicenseKey == "":
		return http.StatusBadRequest, "invalid_request", "license_key is required"
	case len(req.LicenseKey) > maxLicenseKeyLen:
		return http.StatusBadRequest, "invalid_request", "license_key is too long"
	case req.DeviceID == "":
		return http.StatusBadRequest, "invalid_request", "device_id is required"
	case len(req.DeviceID) > maxDeviceIDLen:
		return http.StatusBadRequest, "invalid_request", "device_id is too long"
	case len(req.DeviceName) > maxDeviceNameLen:
		return http.StatusBadRequest, "invalid_request", "device_name is too long"
	}
	return 0, "", ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

// mapLicenseError translates internal/license sentinel errors to the
// (status, code, message) an API client should see.
func mapLicenseError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, license.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "license key or device not found")
	case errors.Is(err, license.ErrDeviceLimit):
		writeAPIError(w, http.StatusConflict, "device_limit_reached", "this license has reached its device limit")
	case errors.Is(err, license.ErrLicenseStatus):
		writeAPIError(w, http.StatusForbidden, "license_not_active", err.Error())
	default:
		log.Printf("api: unexpected error: %v", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "internal error")
	}
}

func (s *Server) handleAPIActivate(w http.ResponseWriter, r *http.Request) {
	req, err := decodeJSON[activateRequest](w, r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if status, code, msg := validActivateRequest(req); status != 0 {
		writeAPIError(w, status, code, msg)
		return
	}

	env, err := s.licenses.Activate(req.LicenseKey, req.DeviceID, req.DeviceName)
	if err != nil {
		mapLicenseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, env)
}

func (s *Server) handleAPIValidate(w http.ResponseWriter, r *http.Request) {
	req, err := decodeJSON[activateRequest](w, r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if status, code, msg := validActivateRequest(req); status != 0 {
		writeAPIError(w, status, code, msg)
		return
	}

	env, err := s.licenses.Validate(req.LicenseKey, req.DeviceID)
	if err != nil {
		mapLicenseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, env)
}

func (s *Server) handleAPIDeactivate(w http.ResponseWriter, r *http.Request) {
	req, err := decodeJSON[activateRequest](w, r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if status, code, msg := validActivateRequest(req); status != 0 {
		writeAPIError(w, status, code, msg)
		return
	}

	if err := s.licenses.Deactivate(req.LicenseKey, req.DeviceID); err != nil {
		mapLicenseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAPIPubkey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, http.StatusOK, map[string]string{
		"public_key": crypto.EncodePublicKey(s.licenses.PublicKey()),
		"algorithm":  "ed25519",
	})
}

// handleAPIRevocations serves the signed revocation list so online clients
// can pull it on startup (short-lived cache; the content changes whenever an
// admin revokes something).
func (s *Server) handleAPIRevocations(w http.ResponseWriter, r *http.Request) {
	if err := s.writeRevocationList(w, false); err != nil {
		s.serverError(w, err)
	}
}

// writeRevocationList writes the current signed revocation envelope.
// download toggles an attachment disposition for the admin's copy.
func (s *Server) writeRevocationList(w http.ResponseWriter, download bool) error {
	env, err := s.licenses.IssueRevocationList()
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	if download {
		w.Header().Set("Content-Disposition", `attachment; filename="revocations.json"`)
	}
	return json.NewEncoder(w).Encode(env)
}
