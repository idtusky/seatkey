package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Laaaaksh/seatkey/internal/license"
	"github.com/Laaaaksh/seatkey/internal/store"
)

func (s *Server) handleProductsList(w http.ResponseWriter, r *http.Request) {
	products, err := s.store.ListProducts()
	if err != nil {
		s.serverError(w, err)
		return
	}
	data := map[string]any{"Products": products}
	if msg, ok := s.flashes.take("products"); ok {
		data["Error"] = msg
	}
	s.render(w, r, "products", data)
}

func (s *Server) handleProductCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		http.Redirect(w, r, "/products", http.StatusSeeOther)
		return
	}
	if len(name) > maxProductNameLen {
		s.render(w, r, "products", map[string]any{"Error": "Product name is too long (max 100 characters)"})
		return
	}
	p, err := s.store.CreateProduct(name)
	if err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/products/"+p.ID, http.StatusSeeOther)
}

// Field length caps for admin input; the public API has its own in api.go.
const (
	maxProductNameLen   = 100
	maxCustomerNameLen  = 200
	maxEmailLen         = 254
	maxSeats            = 10_000
	maxRequestJSONLen   = 8 << 10
	maxWebhookURLLen    = 2048
	maxWebhookSecretLen = 512
	maxOfflineDays      = 3650
)

var errInvalidWebhookURL = errors.New("webhook URL must be a valid http(s) URL")

// licenseView is the dashboard's view of a license.
type licenseView struct {
	store.License
	StatusText  string
	DeviceCount int
	ExpiresText string
	CreatedText string
}

func (s *Server) toLicenseView(l store.License) (licenseView, error) {
	count, err := s.store.ActiveDeviceCount(l.ID)
	if err != nil {
		return licenseView{}, err
	}
	expires := "never"
	if l.ExpiresAt != nil {
		expires = l.ExpiresAt.Format("2006-01-02")
	}
	return licenseView{
		License:     l,
		StatusText:  l.Status(time.Now()),
		DeviceCount: count,
		ExpiresText: expires,
		CreatedText: l.CreatedAt.Format("2006-01-02"),
	}, nil
}

func (s *Server) handleProductDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	product, err := s.store.GetProduct(id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}

	licenses, err := s.store.ListLicenses(id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	var views []licenseView
	for _, l := range licenses {
		v, err := s.toLicenseView(l)
		if err != nil {
			s.serverError(w, err)
			return
		}
		views = append(views, v)
	}

	data := map[string]any{
		"Product":  product,
		"Licenses": views,
	}
	if msg, ok := s.flashes.take("product:" + product.ID); ok {
		data["Error"] = msg
	}
	s.render(w, r, "product", data)
}

func (s *Server) handleLicenseCreate(w http.ResponseWriter, r *http.Request) {
	productID := r.PathValue("id")
	if _, err := s.store.GetProduct(productID); errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}

	customerName := strings.TrimSpace(r.FormValue("customer_name"))
	customerEmail := strings.TrimSpace(r.FormValue("customer_email"))
	fail := func(msg string) {
		s.flashes.set("product:"+productID, msg)
		http.Redirect(w, r, "/products/"+productID, http.StatusSeeOther)
	}
	if customerName == "" {
		fail("Customer name is required")
		return
	}
	if len(customerName) > maxCustomerNameLen || len(customerEmail) > maxEmailLen {
		fail("Customer name or email is too long")
		return
	}

	maxDevices, err := strconv.Atoi(r.FormValue("max_devices"))
	if err != nil || maxDevices < 1 {
		maxDevices = 1
	}
	if maxDevices > maxSeats {
		maxDevices = maxSeats
	}

	var expiresAt *time.Time
	if raw := r.FormValue("expires_at"); raw != "" {
		if t, err := time.Parse("2006-01-02", raw); err == nil {
			end := t.Add(24 * time.Hour)
			expiresAt = &end
		}
	}

	l, err := s.store.CreateLicense(store.CreateLicenseParams{
		ProductID:     productID,
		CustomerName:  customerName,
		CustomerEmail: customerEmail,
		MaxDevices:    maxDevices,
		ExpiresAt:     expiresAt,
	})
	if err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/licenses/"+l.ID, http.StatusSeeOther)
}

func (s *Server) handleLicenseDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	l, err := s.store.GetLicense(id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}

	devices, err := s.store.ListDevices(id)
	if err != nil {
		s.serverError(w, err)
		return
	}

	view, err := s.toLicenseView(l)
	if err != nil {
		s.serverError(w, err)
		return
	}

	data := map[string]any{
		"License": view,
		"Devices": devices,
	}
	// The signed offline-activation envelope is passed through a flash, not
	// a redirect's query string: no leaking into logs or history, no URL
	// length limit (see flash.go).
	if raw, ok := s.flashes.take("offline:" + id); ok {
		data["OfflineResult"] = raw
	}
	s.render(w, r, "license", data)
}

func (s *Server) handleLicenseRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.RevokeLicense(id); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/licenses/"+id, http.StatusSeeOther)
}

func (s *Server) handleDeviceDeactivate(w http.ResponseWriter, r *http.Request) {
	licenseID := r.PathValue("id")
	deviceID := r.PathValue("deviceID")
	l, err := s.store.GetLicense(licenseID)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	if err := s.licenses.Deactivate(l.Key, deviceID); err != nil && !errors.Is(err, license.ErrNotFound) {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/licenses/"+licenseID, http.StatusSeeOther)
}

// handleLicenseOfflineActivate is the admin side of the offline-activation
// flow: a customer on an air-gapped machine runs the demo CLI's
// `offline-request` command and sends the admin the resulting JSON; the
// admin pastes it here and gets back a signed activation file to send back.
func (s *Server) handleLicenseOfflineActivate(w http.ResponseWriter, r *http.Request) {
	licenseID := r.PathValue("id")
	l, err := s.store.GetLicense(licenseID)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}

	flash := func(msg string) {
		s.flashes.set("offline:"+licenseID, msg)
		http.Redirect(w, r, "/licenses/"+licenseID, http.StatusSeeOther)
	}

	raw := strings.TrimSpace(r.FormValue("request_json"))
	if raw == "" || len(raw) > maxRequestJSONLen {
		flash("invalid request file: pasted JSON is empty or too large")
		return
	}
	var req struct {
		DeviceID   string `json:"device_id"`
		DeviceName string `json:"device_name"`
	}
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		flash("invalid request file: not valid JSON")
		return
	}
	if req.DeviceID == "" {
		flash("invalid request file: could not find a device_id field")
		return
	}
	if len(req.DeviceID) > maxDeviceIDLen || len(req.DeviceName) > maxDeviceNameLen {
		flash("invalid request file: device_id or device_name is too long")
		return
	}

	env, err := s.licenses.OfflineActivate(l.Key, req.DeviceID, req.DeviceName)
	if err != nil {
		msg := "could not issue offline activation"
		if errors.Is(err, license.ErrDeviceLimit) {
			msg = "device limit reached for this license"
		} else if errors.Is(err, license.ErrLicenseStatus) {
			msg = "license is not active"
		}
		flash(msg)
		return
	}

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		s.serverError(w, err)
		return
	}
	flash(string(out))
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	errMsg := ""
	if msg, ok := s.flashes.take("settings"); ok {
		errMsg = msg
	}
	s.renderSettings(w, r, errMsg)
}

// handleSettingsRevocationsDownload offers the signed revocation list as a
// file, for the admin to copy to air-gapped machines (the same way the
// offline activation file is carried over).
func (s *Server) handleSettingsRevocationsDownload(w http.ResponseWriter, r *http.Request) {
	if err := s.writeRevocationList(w, true); err != nil {
		s.serverError(w, err)
	}
}

// handleOfflineSettings stores the offline activation validity in days.
func (s *Server) handleOfflineSettings(w http.ResponseWriter, r *http.Request) {
	days, err := strconv.Atoi(strings.TrimSpace(r.FormValue("offline_token_days")))
	if err != nil || days < 1 || days > maxOfflineDays {
		s.flashes.set("settings", "Offline validity must be a number of days between 1 and 3650")
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	if err := s.store.SetSetting("offline_token_days", strconv.Itoa(days)); err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, errMsg string) {
	webhookURL, _, _ := s.store.GetSetting("webhook_url")
	webhookSecret, _, _ := s.store.GetSetting("webhook_secret")
	offlineDays, _, _ := s.store.GetSetting("offline_token_days")
	s.render(w, r, "settings", map[string]any{
		"WebhookURL":    webhookURL,
		"WebhookSecret": webhookSecret,
		"PublicKey":     encodedPublicKey(s.licenses),
		"OfflineDays":   offlineDays,
		"Error":         errMsg,
	})
}

func (s *Server) handleWebhookSettings(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string) {
		s.flashes.set("settings", msg)
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
	}

	webhookURL := strings.TrimSpace(r.FormValue("webhook_url"))
	if len(webhookURL) > maxWebhookURLLen {
		fail("Webhook URL is too long")
		return
	}
	if webhookURL != "" {
		u, err := url.Parse(webhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			fail(errInvalidWebhookURL.Error())
			return
		}
	}
	webhookSecret := r.FormValue("webhook_secret")
	if len(webhookSecret) > maxWebhookSecretLen {
		fail("Webhook secret is too long")
		return
	}

	if err := s.store.SetSetting("webhook_url", webhookURL); err != nil {
		s.serverError(w, err)
		return
	}
	if err := s.store.SetSetting("webhook_secret", webhookSecret); err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}
