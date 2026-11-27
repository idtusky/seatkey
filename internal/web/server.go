// Package web provides Seatkey's HTTP surface: the public license-check API
// under /v1 and the session-authenticated admin dashboard everything else.
package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"log"
	"net/http"

	"github.com/Laaaaksh/seatkey/internal/license"
	"github.com/Laaaaksh/seatkey/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

// Server is Seatkey's HTTP handler: the public /v1 API plus the
// session-authenticated admin dashboard.
type Server struct {
	store        *store.Store
	licenses     *license.Service
	mux          *http.ServeMux
	tmpl         *template.Template
	cookieSecure bool
	trustProxy   bool

	csrfSecret  string // persisted per-instance secret for CSRF token derivation
	apiLimiter  *rateLimiter
	authLimiter *rateLimiter
	lockouts    *lockoutStore
	flashes     *flashStore
}

// Config holds NewServer's runtime options.
type Config struct {
	// CookieSecure marks the session cookie Secure, so browsers only send it
	// over HTTPS. Leave false for plain-HTTP self-hosting (e.g. behind a
	// reverse proxy on a private network); set true when serving TLS directly.
	CookieSecure bool
	// TrustProxy makes rate limiting and client logging read X-Forwarded-For
	// instead of the socket address. Enable only when the server is only
	// reachable through a proxy you control; otherwise clients can spoof the
	// header to bypass their rate limit.
	TrustProxy bool
}

// NewServer builds a Server backed by s and licenses, applying cfg.
func NewServer(s *store.Store, licenses *license.Service, cfg Config) (*Server, error) {
	tmpl, err := template.New("").Funcs(templateFuncs).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}

	// The CSRF secret must stay stable across restarts so tokens issued
	// against one running instance are still accepted by the next.
	secret, ok, err := s.GetSetting("csrf_secret")
	if err != nil {
		return nil, fmt.Errorf("read csrf secret: %w", err)
	}
	if !ok {
		if secret, err = newCSRFSecret(); err != nil {
			return nil, fmt.Errorf("generate csrf secret: %w", err)
		}
		if err := s.SetSetting("csrf_secret", secret); err != nil {
			return nil, fmt.Errorf("persist csrf secret: %w", err)
		}
	}

	srv := &Server{
		store:        s,
		licenses:     licenses,
		mux:          http.NewServeMux(),
		tmpl:         tmpl,
		cookieSecure: cfg.CookieSecure,
		trustProxy:   cfg.TrustProxy,
		csrfSecret:   secret,
		// The public API gets 60 requests per minute per client (2/s, burst
		// 60). Login/setup get a token bucket too (0.25/s, burst 5); lockouts
		// add brute-force protection on top (see lockout.go).
		apiLimiter:  newRateLimiter(2, 60),
		authLimiter: newRateLimiter(0.25, 5),
		lockouts:    newLockoutStore(),
		flashes:     newFlashStore(),
	}
	srv.routes()
	return srv, nil
}

// ServeHTTP applies security headers, then serves the mux.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	s.mux.ServeHTTP(w, r)
}

// securityHeaders sets the defensive HTTP headers a self-hosted admin panel
// should carry: clickjacking and MIME-sniffing protection, a strict referrer
// policy, and a baseline CSP. Inline event handlers are banned; templates use
// data-confirm with static/confirm.js instead.
func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy",
		"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
}

func (s *Server) routes() {
	// Public license-check API (rate limited per client).
	s.mux.HandleFunc("POST /v1/activate", s.limited(s.apiLimiter, s.handleAPIActivate))
	s.mux.HandleFunc("POST /v1/validate", s.limited(s.apiLimiter, s.handleAPIValidate))
	s.mux.HandleFunc("POST /v1/deactivate", s.limited(s.apiLimiter, s.handleAPIDeactivate))
	s.mux.HandleFunc("GET /v1/pubkey", s.handleAPIPubkey)
	s.mux.HandleFunc("GET /v1/revocations", s.limited(s.apiLimiter, s.handleAPIRevocations))
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)

	// Auth (login/setup rate limited; SameSite=Lax covers cross-site POSTs).
	s.mux.HandleFunc("GET /setup", s.handleSetup)
	s.mux.HandleFunc("POST /setup", s.limited(s.authLimiter, s.handleSetup))
	s.mux.HandleFunc("GET /login", s.handleLogin)
	s.mux.HandleFunc("POST /login", s.limited(s.authLimiter, s.handleLogin))
	s.mux.HandleFunc("POST /logout", s.handleLogout)

	// Dashboard (session auth required; state-changing routes also need the
	// CSRF token their form carries).
	s.mux.HandleFunc("GET /{$}", s.requireAuth(s.handleHome))
	s.mux.HandleFunc("GET /products", s.requireAuth(s.handleProductsList))
	s.mux.HandleFunc("POST /products", s.requireAuth(s.requireCSRF(s.handleProductCreate)))
	s.mux.HandleFunc("GET /products/{id}", s.requireAuth(s.handleProductDetail))
	s.mux.HandleFunc("POST /products/{id}/licenses", s.requireAuth(s.requireCSRF(s.handleLicenseCreate)))
	s.mux.HandleFunc("GET /licenses/{id}", s.requireAuth(s.handleLicenseDetail))
	s.mux.HandleFunc("POST /licenses/{id}/revoke", s.requireAuth(s.requireCSRF(s.handleLicenseRevoke)))
	s.mux.HandleFunc("POST /licenses/{id}/offline-activate", s.requireAuth(s.requireCSRF(s.handleLicenseOfflineActivate)))
	s.mux.HandleFunc("POST /licenses/{id}/devices/{deviceID}/deactivate", s.requireAuth(s.requireCSRF(s.handleDeviceDeactivate)))
	s.mux.HandleFunc("GET /settings", s.requireAuth(s.handleSettings))
	s.mux.HandleFunc("GET /settings/revocations", s.requireAuth(s.handleSettingsRevocationsDownload))
	s.mux.HandleFunc("POST /settings/offline", s.requireAuth(s.requireCSRF(s.handleOfflineSettings)))
	s.mux.HandleFunc("POST /settings/webhook", s.requireAuth(s.requireCSRF(s.handleWebhookSettings)))
	s.mux.HandleFunc("POST /settings/password", s.requireAuth(s.requireCSRF(s.handleChangePassword)))

	s.mux.Handle("GET /static/", http.FileServerFS(staticFS))
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(); err != nil {
		log.Printf("healthz: database ping failed: %v", err)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/products", http.StatusSeeOther)
}

// pageMeta maps each content template's name to (Title, Authed) so callers
// only need to name the page; render wraps it in the shared layout.
var pageMeta = map[string]struct {
	title  string
	authed bool
}{
	"setup":    {"Setup", false},
	"login":    {"Log in", false},
	"products": {"Products", true},
	"product":  {"Product", true},
	"license":  {"License", true},
	"settings": {"Settings", true},
}

// render executes the named content template into a buffer, then wraps it in
// the shared layout. Content templates and layout.html are parsed together
// (see NewServer) but kept in separate files with distinct {{define}} names
// so they don't collide in html/template's single flat namespace. Authed
// pages get a CsrfToken for their forms; render is the single place that
// injects it, so every template uses {{.CsrfToken}}.
func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data any) {
	meta, ok := pageMeta[name]
	if !ok {
		s.serverError(w, fmt.Errorf("render: unknown page %q", name))
		return
	}

	if m, isMap := data.(map[string]any); isMap {
		if meta.authed {
			m["CsrfToken"] = s.csrfTokenForRequest(r)
		} else {
			m["CsrfToken"] = ""
		}
	}

	var body bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&body, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err := s.tmpl.ExecuteTemplate(w, "layout", map[string]any{
		"Title":     meta.title,
		"Authed":    meta.authed,
		"CsrfToken": s.csrfTokenForRequest(r),
		"Body":      template.HTML(body.String()), //nolint:gosec // body is our own rendered template output, not raw user input
	})
	if err != nil {
		log.Printf("render layout for %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func (s *Server) serverError(w http.ResponseWriter, err error) {
	log.Printf("server error: %v", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
