package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
)

// csrfFieldName is the hidden form field every state-changing admin form
// carries (see the templates), and csrfTokenParam the middleware reads.
const csrfFieldName = "csrf_token"

// newCSRFSecret generates the server-side key used to derive a session's
// CSRF token. It is persisted in the settings table so tokens stay valid
// across restarts.
func newCSRFSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

// csrfTokenFor derives the CSRF token for a session token: hex(HMAC-SHA256(
// csrfSecret, sessionToken))[:32]. The session cookie is HttpOnly, so a
// cross-site attacker cannot read it and therefore cannot compute the token.
func csrfTokenFor(secret, sessionToken string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(sessionToken))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// sessionTokenFrom returns the session cookie's value, if present.
func (s *Server) sessionToken(r *http.Request) string {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// csrfTokenForRequest returns the token the current request's session maps
// to, or "" when there is no session cookie.
func (s *Server) csrfTokenForRequest(r *http.Request) string {
	if s.csrfSecret == "" || s.sessionToken(r) == "" {
		return ""
	}
	return csrfTokenFor(s.csrfSecret, s.sessionToken(r))
}

// validCSRF reports whether form's csrf_token matches the session's token.
func (s *Server) validCSRF(r *http.Request, formToken string) bool {
	expected := s.csrfTokenForRequest(r)
	if expected == "" || formToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(formToken)) == 1
}

// requireCSRF protects state-changing dashboard routes whose forms carry a
// hidden csrf_token (see requireAuth-wrapped POSTs in routes). Login and
// setup are left to SameSite=Lax, which already defeats the practical
// cross-site POST forgery for an unauthenticated form.
func (s *Server) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.validCSRF(r, r.FormValue(csrfFieldName)) {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}
