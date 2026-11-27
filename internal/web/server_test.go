package web

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	skcrypto "github.com/Laaaaksh/seatkey/internal/crypto"
	"github.com/Laaaaksh/seatkey/internal/license"
	"github.com/Laaaaksh/seatkey/internal/store"
)

func newTestServer(t *testing.T) *httptest.Server {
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
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts
}

// newAuthedClient runs first-boot setup against ts and returns a client that
// carries the resulting session cookie on every subsequent request.
func newAuthedClient(t *testing.T, ts *httptest.Server) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return nil
		},
	}

	resp, err := client.PostForm(ts.URL+"/setup", url.Values{
		"password": {"correct-horse-battery"},
		"confirm":  {"correct-horse-battery"},
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	resp.Body.Close()
	return client
}

func TestSetupThenLoginFlow(t *testing.T) {
	ts := newTestServer(t)

	// Before setup, / redirects to /setup.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "/setup" {
		t.Fatalf("redirect before setup = %q, want /setup", loc)
	}

	authed := newAuthedClient(t, ts)

	// After setup, /setup itself redirects to /login (admin already exists).
	resp, err = authed.Get(ts.URL + "/setup")
	if err != nil {
		t.Fatalf("GET /setup after admin exists: %v", err)
	}
	resp.Body.Close()

	// The authed client's session cookie should now reach the dashboard.
	resp, err = authed.Get(ts.URL + "/products")
	if err != nil {
		t.Fatalf("GET /products: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /products status = %d, want 200", resp.StatusCode)
	}
}

func TestLoginRejectsWrongPassword(t *testing.T) {
	ts := newTestServer(t)
	_ = newAuthedClient(t, ts) // creates the admin account

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.PostForm(ts.URL+"/login", url.Values{"password": {"wrong"}})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	body, _ := readAll(resp)
	if !strings.Contains(body, "Incorrect password") {
		t.Fatalf("expected incorrect-password message in body, got: %s", body)
	}

	// No session cookie should have been set.
	resp2, err := client.Get(ts.URL + "/products")
	if err != nil {
		t.Fatalf("GET /products: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.Request.URL.Path != "/login" {
		t.Fatalf("expected redirect to /login without a session, ended at %s", resp2.Request.URL.Path)
	}
}

func TestUnauthenticatedDashboardRedirectsToLogin(t *testing.T) {
	ts := newTestServer(t)
	_ = newAuthedClient(t, ts) // ensures an admin exists so /products doesn't redirect to /setup instead

	client := &http.Client{}
	resp, err := client.Get(ts.URL + "/products")
	if err != nil {
		t.Fatalf("GET /products: %v", err)
	}
	defer resp.Body.Close()
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("expected redirect to /login, ended at %s", resp.Request.URL.Path)
	}
}

// csrfTokenFor fetches an authed page with the given path and returns the
// hidden csrf_token its forms carry. The session cookie the client jar has is
// what the token is bound to, so the token must come from the same client.
func dashboardCSRF(t *testing.T, ts *httptest.Server, client *http.Client, path string) string {
	t.Helper()
	// path may already be absolute (a redirect's final URL); don't prefix again.
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		path = ts.URL + path
	}
	resp, err := client.Get(path)
	if err != nil {
		t.Fatalf("GET %s for csrf token: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := readAll(resp)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	m := regexp.MustCompile(`name="csrf_token" value="([a-f0-9]{32})"`).FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("no csrf token found in %s", path)
	}
	return m[1]
}

// productAndLicense drives the dashboard through creating one product and
// one 2-seat license, returning the issued key.
func productAndLicense(t *testing.T, ts *httptest.Server, client *http.Client, maxDevices string) string {
	t.Helper()

	token := dashboardCSRF(t, ts, client, "/products")
	resp, err := client.PostForm(ts.URL+"/products", url.Values{"name": {"Acme CLI"}, "csrf_token": {token}})
	if err != nil {
		t.Fatalf("create product: %v", err)
	}
	resp.Body.Close()
	productURL := resp.Request.URL.String()

	token = dashboardCSRF(t, ts, client, productURL)
	resp, err = client.PostForm(productURL+"/licenses", url.Values{
		"customer_name": {"Ada Lovelace"},
		"max_devices":   {maxDevices},
		"csrf_token":    {token},
	})
	if err != nil {
		t.Fatalf("create license: %v", err)
	}
	defer resp.Body.Close()
	body, _ := readAll(resp)

	idx := strings.Index(body, "SEAT-")
	if idx == -1 {
		t.Fatalf("license key not found in license detail page: %s", body)
	}
	return body[idx : idx+24]
}

func TestDashboardIssuesLicenseAndAPIEnforcesSeatLimit(t *testing.T) {
	ts := newTestServer(t)
	client := newAuthedClient(t, ts)

	key := productAndLicense(t, ts, client, "2")

	activate := func(deviceID string) (int, map[string]any) {
		resp, err := http.Post(ts.URL+"/v1/activate", "application/json", jsonBody(map[string]string{
			"license_key": key, "device_id": deviceID,
		}))
		if err != nil {
			t.Fatalf("activate %s: %v", deviceID, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	if status, _ := activate("device-1"); status != http.StatusOK {
		t.Fatalf("activate device-1: status %d", status)
	}
	if status, _ := activate("device-2"); status != http.StatusOK {
		t.Fatalf("activate device-2: status %d", status)
	}
	status, out := activate("device-3")
	if status != http.StatusConflict {
		t.Fatalf("activate device-3 (should hit seat limit): status=%d body=%v", status, out)
	}
	if out["error"] != "device_limit_reached" {
		t.Fatalf("expected device_limit_reached error, got %v", out)
	}
}

func TestAPIActivateUnknownKeyReturns404(t *testing.T) {
	ts := newTestServer(t)
	resp, err := http.Post(ts.URL+"/v1/activate", "application/json", jsonBody(map[string]string{
		"license_key": "SEAT-0000-0000-0000-0000", "device_id": "d1",
	}))
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestAPIActivateMissingFieldsReturns400(t *testing.T) {
	ts := newTestServer(t)
	resp, err := http.Post(ts.URL+"/v1/activate", "application/json", jsonBody(map[string]string{}))
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestPubkeyEndpointMatchesActivationSignature(t *testing.T) {
	ts := newTestServer(t)
	client := newAuthedClient(t, ts)
	key := productAndLicense(t, ts, client, "1")

	resp, err := http.Post(ts.URL+"/v1/activate", "application/json", jsonBody(map[string]string{
		"license_key": key, "device_id": "device-1",
	}))
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	defer resp.Body.Close()
	var env skcrypto.Envelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}

	pkResp, err := http.Get(ts.URL + "/v1/pubkey")
	if err != nil {
		t.Fatalf("pubkey: %v", err)
	}
	defer pkResp.Body.Close()
	var pk struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(pkResp.Body).Decode(&pk); err != nil {
		t.Fatalf("decode pubkey: %v", err)
	}

	pub, err := skcrypto.DecodePublicKey(pk.PublicKey)
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}
	var tok license.Token
	if err := skcrypto.Verify(pub, env, &tok); err != nil {
		t.Fatalf("Verify with /v1/pubkey key: %v", err)
	}
	if tok.LicenseKey != key {
		t.Fatalf("tok.LicenseKey = %q, want %q", tok.LicenseKey, key)
	}
}

func TestDeviceDeactivateFreesSeatThroughDashboard(t *testing.T) {
	ts := newTestServer(t)
	client := newAuthedClient(t, ts)
	key := productAndLicense(t, ts, client, "1")

	resp, err := http.Post(ts.URL+"/v1/activate", "application/json", jsonBody(map[string]string{
		"license_key": key, "device_id": "device-1",
	}))
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	resp.Body.Close()

	// A second device should be rejected while device-1 holds the only seat.
	resp, err = http.Post(ts.URL+"/v1/activate", "application/json", jsonBody(map[string]string{
		"license_key": key, "device_id": "device-2",
	}))
	if err != nil {
		t.Fatalf("activate device-2: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("activate device-2 before freeing a seat: status = %d, want 409", resp.StatusCode)
	}

	licenseID := licenseIDFromKey(t, ts, client, key)
	token := dashboardCSRF(t, ts, client, "/licenses/"+licenseID)
	resp, err = client.PostForm(ts.URL+"/licenses/"+licenseID+"/devices/device-1/deactivate", url.Values{"csrf_token": {token}})
	if err != nil {
		t.Fatalf("deactivate via dashboard: %v", err)
	}
	resp.Body.Close()

	resp, err = http.Post(ts.URL+"/v1/activate", "application/json", jsonBody(map[string]string{
		"license_key": key, "device_id": "device-2",
	}))
	if err != nil {
		t.Fatalf("activate device-2 after freeing seat: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("activate device-2 after freeing seat: status = %d, want 200", resp.StatusCode)
	}
}

func TestDashboardOfflineActivateIssuesSignedEnvelope(t *testing.T) {
	ts := newTestServer(t)
	client := newAuthedClient(t, ts)
	key := productAndLicense(t, ts, client, "1")
	licenseID := licenseIDFromKey(t, ts, client, key)

	requestJSON, _ := json.Marshal(map[string]string{
		"license_key": key, "device_id": "airgapped-device", "device_name": "Air-gapped box",
	})
	token := dashboardCSRF(t, ts, client, "/licenses/"+licenseID)
	resp, err := client.PostForm(ts.URL+"/licenses/"+licenseID+"/offline-activate", url.Values{
		"request_json": {string(requestJSON)},
		"csrf_token":   {token},
	})
	if err != nil {
		t.Fatalf("offline-activate: %v", err)
	}
	defer resp.Body.Close()

	// The signed envelope is rendered on the license page (the redirect's
	// target), not carried in a query string.
	body, err := readAll(resp)
	if err != nil {
		t.Fatalf("read license page: %v", err)
	}
	const preTag = "<pre>"
	preIdx := strings.Index(body, preTag)
	if preIdx == -1 {
		t.Fatalf("no offline activation result on the license page: %s", body)
	}
	raw := html.UnescapeString(body[preIdx+len(preTag) : strings.Index(body[preIdx:], "</pre>")+preIdx])
	var env skcrypto.Envelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("decode offline_result envelope: %v (raw=%s)", err, raw)
	}
	if len(env.Payload) == 0 || len(env.Signature) == 0 {
		t.Fatalf("offline activation envelope missing payload/signature: %+v", env)
	}

	var tok license.Token
	pkResp, err := http.Get(ts.URL + "/v1/pubkey")
	if err != nil {
		t.Fatalf("pubkey: %v", err)
	}
	defer pkResp.Body.Close()
	var pk struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(pkResp.Body).Decode(&pk); err != nil {
		t.Fatalf("decode pubkey: %v", err)
	}
	pub, err := skcrypto.DecodePublicKey(pk.PublicKey)
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}
	if err := skcrypto.Verify(pub, env, &tok); err != nil {
		t.Fatalf("Verify offline activation envelope: %v", err)
	}
	if !tok.Offline {
		t.Fatal("token issued by offline-activate should be marked offline")
	}
	if tok.LicenseKey != key {
		t.Fatalf("tok.LicenseKey = %q, want %q", tok.LicenseKey, key)
	}
}

func licenseIDFromKey(t *testing.T, ts *httptest.Server, client *http.Client, key string) string {
	t.Helper()
	resp, err := client.Get(ts.URL + "/products")
	if err != nil {
		t.Fatalf("GET /products: %v", err)
	}
	defer resp.Body.Close()
	body, _ := readAll(resp)
	idx := strings.Index(body, "/products/")
	if idx == -1 {
		t.Fatalf("no product link found")
	}
	end := strings.Index(body[idx:], "\"")
	productURL := body[idx : idx+end]

	resp2, err := client.Get(ts.URL + productURL)
	if err != nil {
		t.Fatalf("GET product page: %v", err)
	}
	defer resp2.Body.Close()
	body2, _ := readAll(resp2)
	linkIdx := strings.Index(body2, "/licenses/")
	if linkIdx == -1 {
		t.Fatalf("no license link found in product page")
	}
	rest := body2[linkIdx+len("/licenses/"):]
	end2 := strings.IndexAny(rest, "\"?")
	return rest[:end2]
}

func readAll(resp *http.Response) (string, error) {
	data, err := io.ReadAll(resp.Body)
	return string(data), err
}

func jsonBody(v any) *strings.Reader {
	data, _ := json.Marshal(v)
	return strings.NewReader(string(data))
}

func TestDashboardPostRejectsMissingCSRFToken(t *testing.T) {
	ts := newTestServer(t)
	client := newAuthedClient(t, ts)

	resp, err := client.PostForm(ts.URL+"/products", url.Values{"name": {"No token"}})
	if err != nil {
		t.Fatalf("post without csrf: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestPasswordChangeInvalidatesSessions(t *testing.T) {
	ts := newTestServer(t)

	// clientA did the initial /setup (creating the admin); clientB signs in
	// through /login with the same password and gets its own session.
	clientA := newAuthedClient(t, ts)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	clientB := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return nil },
	}
	resp, err := clientB.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	resp.Body.Close()
	resp, err = clientB.Get(ts.URL + "/products")
	if err != nil {
		t.Fatalf("GET /products as B: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("B could not reach the dashboard before the change: %d", resp.StatusCode)
	}

	token := dashboardCSRF(t, ts, clientA, "/settings")
	resp, err = clientA.PostForm(ts.URL+"/settings/password", url.Values{
		"current_password": {"correct-horse-battery"},
		"new_password":     {"brand-new-password"},
		"confirm_password": {"brand-new-password"},
		"csrf_token":       {token},
	})
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	resp.Body.Close()

	// Both sessions were destroyed: B is sent to /login again.
	resp, err = clientB.Get(ts.URL + "/products")
	if err != nil {
		t.Fatalf("GET /products as B after change: %v", err)
	}
	resp.Body.Close()
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("B still reached %s after the password change, want /login", resp.Request.URL.Path)
	}
}

func TestRevocationsEndpointReflectsDashboardRevoke(t *testing.T) {
	ts := newTestServer(t)
	client := newAuthedClient(t, ts)
	key := productAndLicense(t, ts, client, "1")

	// Activate a device over the API, then free its seat from the dashboard.
	resp, err := http.Post(ts.URL+"/v1/activate", "application/json", jsonBody(map[string]string{
		"license_key": key, "device_id": "device-1",
	}))
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	resp.Body.Close()

	licenseID := licenseIDFromKey(t, ts, client, key)
	token := dashboardCSRF(t, ts, client, "/licenses/"+licenseID)
	resp, err = client.PostForm(ts.URL+"/licenses/"+licenseID+"/devices/device-1/deactivate", url.Values{"csrf_token": {token}})
	if err != nil {
		t.Fatalf("deactivate via dashboard: %v", err)
	}
	resp.Body.Close()

	// The public endpoint now serves a signed list with the seat_freed entry.
	revResp, err := http.Get(ts.URL + "/v1/revocations")
	if err != nil {
		t.Fatalf("GET /v1/revocations: %v", err)
	}
	defer revResp.Body.Close()
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", revResp.StatusCode)
	}
	var env skcrypto.Envelope
	if err := json.NewDecoder(revResp.Body).Decode(&env); err != nil {
		t.Fatalf("decode revocation envelope: %v", err)
	}

	pkResp, err := http.Get(ts.URL + "/v1/pubkey")
	if err != nil {
		t.Fatalf("pubkey: %v", err)
	}
	defer pkResp.Body.Close()
	var pk struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(pkResp.Body).Decode(&pk); err != nil {
		t.Fatalf("decode pubkey: %v", err)
	}
	pub, err := skcrypto.DecodePublicKey(pk.PublicKey)
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}

	var list license.RevocationList
	if err := skcrypto.Verify(pub, env, &list); err != nil {
		t.Fatalf("Verify revocation list: %v", err)
	}
	if list.Type != license.RevocationListType {
		t.Fatalf("type = %q, want %q", list.Type, license.RevocationListType)
	}
	found := false
	for _, e := range list.Entries {
		if e.LicenseKey == key && e.DeviceID == "device-1" && e.Reason == "seat_freed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("revocation list does not contain the freed device: %+v", list.Entries)
	}
}
