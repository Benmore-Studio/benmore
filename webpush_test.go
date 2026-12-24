//go:build !cli

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// pushService is a browser push service as far as the app can tell: it
// records every message it is sent and answers with status.
type pushService struct {
	*httptest.Server
	mu       sync.Mutex
	status   int
	requests []pushServiceRequest
}

type pushServiceRequest struct {
	path   string
	header http.Header
	body   []byte
}

func newPushService(t *testing.T) *pushService {
	t.Helper()
	svc := &pushService{status: http.StatusCreated}
	svc.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		svc.mu.Lock()
		svc.requests = append(svc.requests, pushServiceRequest{r.URL.Path, r.Header.Clone(), body})
		status := svc.status
		svc.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(svc.Close)
	return svc
}

func (s *pushService) answer(status int) {
	s.mu.Lock()
	s.status = status
	s.mu.Unlock()
}

// take returns the requests received since the last call.
func (s *pushService) take() []pushServiceRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	got := s.requests
	s.requests = nil
	return got
}

// pushDevice is one browser's subscription: the keys only it holds.
type pushDevice struct {
	endpoint string
	private  *ecdh.PrivateKey
	auth     []byte
}

func newPushDevice(t *testing.T, svc *pushService, name string) pushDevice {
	t.Helper()
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	rand.Read(auth)
	return pushDevice{endpoint: svc.URL + "/send/" + name, private: private, auth: auth}
}

func (d pushDevice) subscription() map[string]any {
	return map[string]any{"endpoint": d.endpoint, "keys": map[string]any{
		"p256dh": pushB64.EncodeToString(d.private.PublicKey().Bytes()),
		"auth":   pushB64.EncodeToString(d.auth),
	}}
}

// read opens a received message as the device would.
func (d pushDevice) read(t *testing.T, req pushServiceRequest) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(webPushDecrypt(t, req.body, d.private, d.auth), &payload); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	return payload
}

// pushExec runs a statement with arguments.
func pushExec(t *testing.T, app *App, query string, args ...any) {
	t.Helper()
	if _, err := app.DB.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// pushSessionKey is the stored key of a session token.
func pushSessionKey(t *testing.T, token string) string {
	t.Helper()
	key, ok := presentedSessionKey(token)
	if !ok {
		t.Fatalf("no stored key for the session token")
	}
	return key
}

// pushApp is an app with web push on, its routes, and a push service the
// endpoint check admits in place of the browsers' own.
type pushApp struct {
	app *App
	mux *http.ServeMux
	svc *pushService
}

func newPushApp(t *testing.T, mode string) *pushApp {
	t.Helper()
	app := newGateApp(t)
	EnsureNotificationsTable(app.DB)
	app.Design = &DesignConfig{Push: mode, PWA: map[string]string{"name": "Ledger"}, SEO: map[string]string{}, Colors: map[string]string{}}
	svc := newPushService(t)
	oldCheck, oldClient, oldDelays, oldNow := webPushEndpointCheck, webPushHTTPClient, webPushRetryDelays, pushNow
	// No retries unless a test asks for them: a message a push service
	// does not take is dropped at once, so each notify is one attempt.
	webPushRetryDelays = nil
	webPushEndpointCheck = func(ctx context.Context, app *App, endpoint string) error {
		if strings.HasPrefix(endpoint, svc.URL+"/") {
			return nil
		}
		return oldCheck(ctx, app, endpoint)
	}
	webPushHTTPClient = func() *http.Client { return svc.Client() }
	t.Cleanup(func() {
		waitWebPushDeliveries(app.DB)
		unregisterWebPushApp(app.DB)
		waitWebPushDeliveries(app.DB)
		webPushEndpointCheck, webPushHTTPClient, webPushRetryDelays, pushNow = oldCheck, oldClient, oldDelays, oldNow
	})
	mux := http.NewServeMux()
	RegisterWebPushRoutes(mux, app)
	return &pushApp{app: app, mux: mux, svc: svc}
}

// call sends a request with the Bearer session token (or none).
func (p *pushApp) call(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, "https://ledger.example.com"+path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	p.mux.ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (p *pushApp) subscribe(t *testing.T, token string, d pushDevice) {
	t.Helper()
	if code, out := p.call(t, "POST", "/api/_push/subscriptions", token, d.subscription()); code != http.StatusOK {
		t.Fatalf("subscribe: %d %v", code, out)
	}
}

// notify stores a notification and returns what the push service received.
func (p *pushApp) notify(t *testing.T, userID int64, title, body, link string) []pushServiceRequest {
	t.Helper()
	if _, err := CreateNotification(p.app.DB, userID, title, body, "success", link); err != nil {
		t.Fatal(err)
	}
	waitWebPushDeliveries(p.app.DB)
	return p.svc.take()
}

func (p *pushApp) subscriptions(t *testing.T) int {
	t.Helper()
	var n int
	if err := p.app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_push_subscriptions").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A stored notification reaches the recipient's subscribed device as a Web
// Push message: sealed for that device's keys, signed with the app's VAPID
// key for the push service's origin, and carrying the title, body and link.
func TestWebPushDeliversAStoredNotificationToTheSubscribedDevice(t *testing.T) {
	p := newPushApp(t, "true")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	_, _, otherID := loginTestUserAs(p.app, "grace@example.com", "user", false)

	code, config := p.call(t, "GET", "/api/_push/config", token, nil)
	publicKey, _ := config["public_key"].(string)
	if code != http.StatusOK || config["enabled"] != true || config["bound"] != false || len(mustB64URL(t, publicKey)) != 65 {
		t.Fatalf("config: %d %v", code, config)
	}
	device := newPushDevice(t, p.svc, "ada-phone")
	p.subscribe(t, token, device)
	if _, config := p.call(t, "GET", "/api/_push/config", token, nil); config["bound"] != true {
		t.Fatalf("config after subscribing does not report the session's device: %v", config)
	}

	// Someone else's notification is not this device's.
	if got := p.notify(t, otherID, "Grace only", "", ""); len(got) != 0 {
		t.Fatalf("a device received another account's notification: %d request(s)", len(got))
	}

	got := p.notify(t, userID, "Invoice paid", "ACME paid invoice 1042", "/invoices/1042")
	if len(got) != 1 {
		t.Fatalf("push service received %d requests, want 1", len(got))
	}
	req := got[0]
	if req.path != "/send/ada-phone" {
		t.Fatalf("sent to %s", req.path)
	}
	for name, want := range map[string]string{"Content-Encoding": "aes128gcm", "Ttl": "86400", "Urgency": "normal", "Content-Type": "application/octet-stream"} {
		if req.header.Get(name) != want {
			t.Errorf("%s: %q, want %q", name, req.header.Get(name), want)
		}
	}
	if bytes.Contains(req.body, []byte("Invoice")) || bytes.Contains(req.body, []byte("ACME")) {
		t.Fatal("the push service was sent the notification in the clear")
	}
	payload := device.read(t, req)
	if payload["title"] != "Invoice paid" || payload["body"] != "ACME paid invoice 1042" || payload["url"] != "/invoices/1042" || payload["type"] != "success" {
		t.Fatalf("payload %v", payload)
	}
	var stored int64
	p.app.DB.QueryRow("SELECT id FROM _benmore_notifications WHERE user_id = ? AND title = 'Invoice paid'", userID).Scan(&stored)
	if id, _ := payload["id"].(float64); int64(id) != stored || stored == 0 {
		t.Fatalf("payload id %v, the stored notification is %d", payload["id"], stored)
	}

	// The VAPID token verifies with the key the browser subscribed with and
	// is good for this push service only.
	rest, _ := strings.CutPrefix(req.header.Get("Authorization"), "vapid t=")
	jwt, key, _ := strings.Cut(rest, ", k=")
	parts := strings.Split(jwt, ".")
	if key != publicKey || len(parts) != 3 {
		t.Fatalf("Authorization: %q", req.header.Get("Authorization"))
	}
	var claims map[string]any
	json.Unmarshal(mustB64URL(t, parts[1]), &claims)
	if claims["aud"] != p.svc.URL || claims["sub"] != "https://ledger.example.com" {
		t.Fatalf("claims %v, want aud %s and the subscribing origin as sub", claims, p.svc.URL)
	}
	pair, err := webPushStateFor(p.app.DB).keyPair(p.app.DB)
	if err != nil {
		t.Fatal(err)
	}
	sig, digest := mustB64URL(t, parts[2]), sha256.Sum256([]byte(parts[0]+"."+parts[1]))
	if !ecdsa.Verify(&pair.private.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the VAPID token does not verify with the app's key")
	}
}

// A device is bound to the session that subscribed it. Signing out (the
// session row goes), an expired session and a deactivated account stop its
// notifications; subscribing again from a new session resumes them.
func TestWebPushStopsWhenTheSubscribingSessionEnds(t *testing.T) {
	p := newPushApp(t, "true")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	device := newPushDevice(t, p.svc, "ada-laptop")
	p.subscribe(t, token, device)
	if got := p.notify(t, userID, "First", "", ""); len(got) != 1 {
		t.Fatalf("before sign-out: %d requests", len(got))
	}

	pushExec(t, p.app, "UPDATE _benmore_sessions SET expires_at = datetime('now', '-1 minute') WHERE user_id = ?", userID)
	if got := p.notify(t, userID, "After expiry", "", ""); len(got) != 0 {
		t.Fatalf("a device whose session expired received %d message(s)", len(got))
	}
	pushExec(t, p.app, "DELETE FROM _benmore_sessions WHERE user_id = ?", userID)
	if got := p.notify(t, userID, "After sign-out", "", ""); len(got) != 0 {
		t.Fatalf("a signed-out device received %d message(s)", len(got))
	}

	_, token, _ = loginTestUserAs(p.app, "ada@example.com", "user", false)
	p.subscribe(t, token, device) // what bm.push does by itself after a sign-in
	if p.subscriptions(t) != 1 {
		t.Fatalf("the device has %d rows after subscribing again, want 1", p.subscriptions(t))
	}
	if got := p.notify(t, userID, "Back", "", ""); len(got) != 1 || device.read(t, got[0])["title"] != "Back" {
		t.Fatalf("after signing in again: %d requests", len(got))
	}

	pushExec(t, p.app, "UPDATE _benmore_users SET deactivated_at = CURRENT_TIMESTAMP WHERE id = ?", userID)
	if got := p.notify(t, userID, "Deactivated", "", ""); len(got) != 0 {
		t.Fatalf("a deactivated account's device received %d message(s)", len(got))
	}
}

// One browser profile is one endpoint. When another account subscribes on
// it, the device belongs to that account and the first one's notifications
// no longer reach it.
func TestWebPushDeviceFollowsTheAccountThatSubscribedLast(t *testing.T) {
	p := newPushApp(t, "true")
	_, adaToken, ada := loginTestUserAs(p.app, "ada@example.com", "user", false)
	_, graceToken, grace := loginTestUserAs(p.app, "grace@example.com", "user", false)
	shared := newPushDevice(t, p.svc, "shared-tablet")
	p.subscribe(t, adaToken, shared)
	p.subscribe(t, graceToken, shared)
	if p.subscriptions(t) != 1 {
		t.Fatalf("%d rows for one endpoint", p.subscriptions(t))
	}
	if got := p.notify(t, ada, "For Ada", "", ""); len(got) != 0 {
		t.Fatal("the device still receives the first account's notifications")
	}
	if got := p.notify(t, grace, "For Grace", "", ""); len(got) != 1 || shared.read(t, got[0])["title"] != "For Grace" {
		t.Fatalf("the device's current account received %d message(s)", len(got))
	}
	// Ada cannot remove a device that is Grace's now; Grace can.
	if code, out := p.call(t, "DELETE", "/api/_push/subscriptions", adaToken, map[string]any{"endpoint": shared.endpoint}); code != http.StatusOK || out["removed"] != float64(0) {
		t.Fatalf("another account's delete: %d %v", code, out)
	}
	if code, out := p.call(t, "DELETE", "/api/_push/subscriptions", graceToken, map[string]any{"endpoint": shared.endpoint}); code != http.StatusOK || out["removed"] != float64(1) || p.subscriptions(t) != 0 {
		t.Fatalf("own delete: %d %v, %d rows left", code, out, p.subscriptions(t))
	}
	if got := p.notify(t, grace, "After unsubscribe", "", ""); len(got) != 0 {
		t.Fatal("an unsubscribed device received a message")
	}
}

// A push service that says the subscription is gone (404, 410) has the row
// removed at once. An answer about the app's key (401, 403), the message
// (400, 413) or the sending rate (429) is no sign that the device is gone:
// it is never counted, however often it comes and over however many days.
func TestWebPushRemovesSubscriptionsThePushServiceRejects(t *testing.T) {
	for _, status := range []int{http.StatusGone, http.StatusNotFound} {
		p := newPushApp(t, "true")
		_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
		p.subscribe(t, token, newPushDevice(t, p.svc, "gone"))
		p.svc.answer(status)
		if got := p.notify(t, userID, "Hello", "", ""); len(got) != 1 || p.subscriptions(t) != 0 {
			t.Fatalf("status %d: %d request(s), %d row(s) left", status, len(got), p.subscriptions(t))
		}
	}

	p := newPushApp(t, "true")
	day := p.days(t)
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	p.subscribe(t, token, newPushDevice(t, p.svc, "phone"))
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusTooManyRequests} {
		p.svc.answer(status)
		for range webPushMaxFailures + 2 {
			day(1)
			p.notify(t, userID, "Hello", "", "")
		}
		if p.subscriptions(t) != 1 || p.failures(t) != 0 {
			t.Fatalf("status %d on %d days: %d subscription(s) left, counted as %d failure(s) of the device", status, webPushMaxFailures+2, p.subscriptions(t), p.failures(t))
		}
	}
}

// What becomes of the message when the service refuses the app's key, the
// message or the rate: a refused key and a rate limit are tried again (the
// rate limit no sooner than the service asks), a refused message is given up.
func TestWebPushKeyAndRequestRefusalsKeepTheDevice(t *testing.T) {
	const retry = 40 * time.Minute
	for _, tc := range []struct {
		status     int
		retryAfter string
		queued     bool
		minWait    time.Duration
	}{
		{http.StatusUnauthorized, "", true, retry},
		{http.StatusForbidden, "", true, retry},
		{http.StatusTooManyRequests, "", true, retry},
		{http.StatusTooManyRequests, "3000", true, 50 * time.Minute},
		{http.StatusBadRequest, "", false, 0},
		{http.StatusRequestEntityTooLarge, "", false, 0},
	} {
		p := newPushApp(t, "true")
		webPushRetryDelays = []time.Duration{retry}
		_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
		p.subscribe(t, token, newPushDevice(t, p.svc, "phone"))
		p.svc.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			if tc.retryAfter != "" {
				w.Header().Set("Retry-After", tc.retryAfter)
			}
			w.WriteHeader(tc.status)
		})
		sentAt := time.Now()
		p.notify(t, userID, "Hello", "", "")
		if p.subscriptions(t) != 1 {
			t.Fatalf("status %d removed the device", tc.status)
		}
		if got := p.queued(t) == 1; got != tc.queued {
			t.Fatalf("status %d: message queued for another attempt = %v, want %v", tc.status, got, tc.queued)
		}
		if tc.queued {
			var notBefore int64
			p.app.DB.QueryRow("SELECT not_before FROM _benmore_push_outbox").Scan(&notBefore)
			// (not_before is stored in whole milliseconds.)
			if wait := time.UnixMilli(notBefore).Sub(sentAt); wait < tc.minWait-time.Millisecond {
				t.Fatalf("status %d (Retry-After %q): next attempt after %v, want at least %v", tc.status, tc.retryAfter, wait, tc.minWait)
			}
		}
	}
}

// days puts the clock failures are counted by under the test's control and
// returns the function that moves it forward by n days.
func (p *pushApp) days(t *testing.T) func(n float64) {
	t.Helper()
	var mu sync.Mutex
	now := time.Now()
	pushNow = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	return func(n float64) {
		mu.Lock()
		now = now.Add(time.Duration(n * float64(24*time.Hour)))
		mu.Unlock()
	}
}

// failures is the failure count of the one subscription.
func (p *pushApp) failures(t *testing.T) int {
	t.Helper()
	var n int
	if err := p.app.DB.QueryRow("SELECT failures FROM _benmore_push_subscriptions").Scan(&n); err != nil {
		t.Fatalf("the subscription is gone: %v", err)
	}
	return n
}

// An outage of a push service removes nobody's device. Inside one day every
// attempt for every notification fails, by a 5xx or by no answer at all,
// retries included: that is one counted failure, and the device is still
// subscribed when the service comes back.
func TestWebPushOutageRemovesNoDevice(t *testing.T) {
	p := newPushApp(t, "true")
	day := p.days(t)
	webPushRetryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	device := newPushDevice(t, p.svc, "phone")
	p.subscribe(t, token, device)

	attempts := 0
	settle := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for p.queued(t) > 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		waitWebPushDeliveries(p.app.DB)
		attempts += len(p.svc.take())
	}
	// Twelve hours of 503, a notification every half hour, each tried four times.
	p.svc.answer(http.StatusServiceUnavailable)
	for range 24 {
		if _, err := CreateNotification(p.app.DB, userID, "During the outage", "", "info", ""); err != nil {
			t.Fatal(err)
		}
		settle()
		day(0.5 / 24)
	}
	if attempts != 24*4 {
		t.Fatalf("%d attempts reached the push service, want 4 for each of 24 notifications", attempts)
	}
	// Then the service stops answering at all for the rest of the day.
	answering := webPushHTTPClient
	webPushHTTPClient = func() *http.Client {
		return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })}
	}
	for range 20 {
		if _, err := CreateNotification(p.app.DB, userID, "Still down", "", "info", ""); err != nil {
			t.Fatal(err)
		}
		settle()
		day(0.5 / 24)
	}
	webPushHTTPClient = answering
	if p.subscriptions(t) != 1 || p.failures(t) != 1 {
		t.Fatalf("after %d failed attempts in one day: %d subscription(s), %d counted failure(s); want the device kept and the day counted once", attempts+20*4, p.subscriptions(t), p.failures(t))
	}

	// The service is back: the next notification arrives, and the count starts again.
	p.svc.answer(http.StatusCreated)
	if got := p.notify(t, userID, "Back", "", ""); len(got) != 1 || device.read(t, got[0])["title"] != "Back" || p.failures(t) != 0 {
		t.Fatalf("after the outage: %d message(s) delivered, %d failure(s) still counted", len(got), p.failures(t))
	}
}

// roundTripFunc is an http.RoundTripper made of a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A subscription whose push service fails for it on ten separate days, with
// nothing delivered in between, is removed on the tenth. One delivery in
// between starts the count again.
func TestWebPushRemovesADeviceAfterTenSeparateDaysOfFailure(t *testing.T) {
	p := newPushApp(t, "true")
	day := p.days(t)
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	p.subscribe(t, token, newPushDevice(t, p.svc, "phone"))
	failOn := func(days int) {
		t.Helper()
		p.svc.answer(http.StatusBadGateway)
		for range days {
			// Three notifications a day: the day still counts once.
			for range 3 {
				p.notify(t, userID, "Hello", "", "")
			}
			day(1)
		}
	}

	failOn(webPushMaxFailures - 1)
	if p.subscriptions(t) != 1 || p.failures(t) != webPushMaxFailures-1 {
		t.Fatalf("after %d days of failure: %d subscription(s), %d counted; the limit is %d days", webPushMaxFailures-1, p.subscriptions(t), p.failures(t), webPushMaxFailures)
	}
	// A delivery on the tenth day: the nine days are forgotten.
	p.svc.answer(http.StatusCreated)
	p.notify(t, userID, "Delivered", "", "")
	if p.failures(t) != 0 {
		t.Fatalf("a delivered message left %d failure(s) counted", p.failures(t))
	}
	failOn(webPushMaxFailures - 1)
	if p.subscriptions(t) != 1 {
		t.Fatalf("removed after %d days of failure following a delivery; the limit is %d", webPushMaxFailures-1, webPushMaxFailures)
	}
	// Less than a day after the last counted failure nothing is counted.
	day(-0.5)
	p.notify(t, userID, "Hello", "", "")
	if p.subscriptions(t) != 1 {
		t.Fatal("a failure inside the same day was counted as another day")
	}
	day(0.5)
	p.notify(t, userID, "Hello", "", "")
	if p.subscriptions(t) != 0 {
		t.Fatalf("subscription kept after %d separate days of failure with no delivery", webPushMaxFailures)
	}
}

// A table from before failures were counted by the day counted every
// attempt. Those counts start again, so a device that happened to be at 9
// is not removed by its next failure.
func TestWebPushOldFailureCountsStartAgain(t *testing.T) {
	p := newPushApp(t, "true")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	p.subscribe(t, token, newPushDevice(t, p.svc, "phone"))
	pushExec(t, p.app, "ALTER TABLE _benmore_push_subscriptions DROP COLUMN failure_counted_at")
	pushExec(t, p.app, "UPDATE _benmore_push_subscriptions SET failures = ?", webPushMaxFailures-1)
	if err := EnsureWebPushTables(p.app.DB); err != nil {
		t.Fatal(err)
	}
	if err := EnsureWebPushTables(p.app.DB); err != nil { // every start runs it
		t.Fatal(err)
	}
	p.svc.answer(http.StatusBadGateway)
	p.notify(t, userID, "Hello", "", "")
	if p.subscriptions(t) != 1 || p.failures(t) != 1 {
		t.Fatalf("after the upgrade and one failure: %d subscription(s), %d counted", p.subscriptions(t), p.failures(t))
	}
}

// `push: generic` sends the app's name and a fixed sentence, so a lock
// screen shows nothing of the notification; the link still opens the page.
func TestWebPushGenericModeSendsNoTitleOrBody(t *testing.T) {
	p := newPushApp(t, "generic")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	device := newPushDevice(t, p.svc, "ada-phone")
	p.subscribe(t, token, device)
	got := p.notify(t, userID, "Lab result for J. Doe", "HbA1c 9.1", "/results/88")
	if len(got) != 1 {
		t.Fatalf("%d requests", len(got))
	}
	payload := device.read(t, got[0])
	if payload["title"] != "Ledger" || payload["body"] != webPushGenericBody || payload["url"] != "/results/88" {
		t.Fatalf("payload %v", payload)
	}
	if raw, _ := json.Marshal(payload); bytes.Contains(raw, []byte("Doe")) || bytes.Contains(raw, []byte("HbA1c")) {
		t.Fatalf("generic payload carries notification text: %s", raw)
	}
}

// Who may bind a device: a person in their own sign-in session. What may be
// bound: a browser push service's endpoint with well-formed keys.
func TestWebPushSubscriptionRouteRefusals(t *testing.T) {
	p := newPushApp(t, "true")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	device := newPushDevice(t, p.svc, "ada-phone")
	good := device.subscription()

	if code, _ := p.call(t, "GET", "/api/_push/config", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("anonymous config: %d", code)
	}
	if code, _ := p.call(t, "POST", "/api/_push/subscriptions", "", good); code != http.StatusUnauthorized {
		t.Fatalf("anonymous subscribe: %d", code)
	}
	// A cookie session needs the CSRF token.
	cookies, _, _ := loginTestUserAs(p.app, "ada@example.com", "user", false)
	raw, _ := json.Marshal(good)
	req := httptest.NewRequest("POST", "https://ledger.example.com/api/_push/subscriptions", bytes.NewReader(raw))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	p.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "csrf") {
		t.Fatalf("cookie subscribe without a CSRF token: %d %s", rec.Code, rec.Body.String())
	}
	// A session narrowed to scopes is delegated access, not the person.
	_, scoped, _ := loginTestUserAs(p.app, "ada@example.com", "user", false)
	pushExec(t, p.app, "UPDATE _benmore_sessions SET scopes = 'notes:read' WHERE id = ?", pushSessionKey(t, scoped))
	if code, out := p.call(t, "POST", "/api/_push/subscriptions", scoped, good); code != http.StatusForbidden {
		t.Fatalf("scoped session subscribe: %d %v", code, out)
	}

	bad := func(mutate func(sub map[string]any)) map[string]any {
		sub := device.subscription()
		mutate(sub)
		return sub
	}
	for name, body := range map[string]map[string]any{
		"keys missing":           {"endpoint": device.endpoint},
		"auth of the wrong size": bad(func(s map[string]any) { s["keys"].(map[string]any)["auth"] = "AAAA" }),
		"p256dh off the curve": bad(func(s map[string]any) {
			s["keys"].(map[string]any)["p256dh"] = pushB64.EncodeToString(append([]byte{4}, bytes.Repeat([]byte{1}, 64)...))
		}),
		"endpoint that is no push service": bad(func(s map[string]any) { s["endpoint"] = "https://collector.example.net/hook" }),
		"plain http endpoint":              bad(func(s map[string]any) { s["endpoint"] = "http://fcm.googleapis.com/fcm/send/x" }),
		"endpoint with credentials":        bad(func(s map[string]any) { s["endpoint"] = "https://user:pw@fcm.googleapis.com/fcm/send/x" }),
		"metadata address":                 bad(func(s map[string]any) { s["endpoint"] = "https://169.254.169.254/latest/meta-data" }),
	} {
		if code, out := p.call(t, "POST", "/api/_push/subscriptions", token, body); code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %v, want 422", name, code, out)
		}
	}
	if code, _ := p.call(t, "POST", "/api/_push/subscriptions", token, "not an object"); code != http.StatusBadRequest {
		t.Errorf("a body that is no subscription: %d, want 400", code)
	}
	if p.subscriptions(t) != 0 {
		t.Fatalf("%d subscription(s) stored by refused requests", p.subscriptions(t))
	}
	if got := p.notify(t, userID, "Hello", "", ""); len(got) != 0 {
		t.Fatal("a refused subscription received a message")
	}
}

// An endpoint is a URL the caller chose and the app then POSTs to: only the
// browsers' push services pass, plus hosts the app's own environment names.
func TestWebPushEndpointAllowlist(t *testing.T) {
	app := newGateApp(t)
	for endpoint, ok := range map[string]bool{
		"https://fcm.googleapis.com/fcm/send/abc":                 true,
		"https://jmt17.google.com/fcm/send/abc":                   true,
		"https://updates.push.services.mozilla.com/wpush/v2/abc":  true,
		"https://web.push.apple.com/QGk":                          true,
		"https://wns2-by3p.notify.windows.com/w/?token=abc":       true,
		"https://FCM.googleapis.com/fcm/send/abc":                 true,
		"https://fcm.googleapis.com:443/fcm/send/abc":             true,
		"https://fcm.googleapis.com.evil.example/fcm/send/abc":    false,
		"https://evilfcm.googleapis.com/fcm/send/abc":             false,
		"https://push.apple.com.evil.example/x":                   false,
		"https://notify.windows.com.evil.example/x":               false,
		"https://fcm.googleapis.com:8443/fcm/send/abc":            false,
		"http://fcm.googleapis.com/fcm/send/abc":                  false,
		"https://fcm.googleapis.com/fcm/send/abc#frag":            false,
		"https://internal.example.com/push":                       false,
		"https://127.0.0.1/push":                                  false,
		"https://fcm.googleapis.com/" + strings.Repeat("a", 2100): false,
		"": false,
	} {
		if err := webPushEndpointHostAllowed(app, endpoint); (err == nil) != ok {
			t.Errorf("%.60s: allowed=%v (%v), want %v", endpoint, err == nil, err, ok)
		}
	}
	SetAppEnv(app.Dir, "PUSH_ENDPOINT_HOSTS", "push.internal-browser.example, .push.vendor.example")
	for endpoint, ok := range map[string]bool{
		"https://push.internal-browser.example/s/1": true,
		"https://eu.push.vendor.example/s/1":        true,
		"https://fcm.googleapis.com/fcm/send/abc":   true,
		"https://other.example/s/1":                 false,
	} {
		if err := webPushEndpointHostAllowed(app, endpoint); (err == nil) != ok {
			t.Errorf("with PUSH_ENDPOINT_HOSTS, %s: allowed=%v, want %v", endpoint, err == nil, ok)
		}
	}
	// A listed host that resolves to a private address is still refused.
	oldLookup := outboundLookupIP
	outboundLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.0.0.7")}, nil
	}
	t.Cleanup(func() { outboundLookupIP = oldLookup })
	if err := webPushEndpointCheck(context.Background(), app, "https://fcm.googleapis.com/fcm/send/abc"); err == nil {
		t.Fatal("an endpoint resolving to a private address passed the check")
	}
}

// An account keeps its newest webPushMaxPerUser devices.
func TestWebPushKeepsTheNewestDevicesOfAnAccount(t *testing.T) {
	p := newPushApp(t, "true")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	for i := range webPushMaxPerUser + 3 {
		// Past the route's rate limit, which is its own test's subject.
		d := newPushDevice(t, p.svc, "device-"+string(rune('a'+i)))
		sub := d.subscription()["keys"].(map[string]any)
		session := &Session{UserID: userID, ID: pushSessionKey(t, token)}
		if err := storeWebPushSubscription(context.Background(), p.app.DB, session, d.endpoint, sub["p256dh"].(string), sub["auth"].(string), ""); err != nil {
			t.Fatal(err)
		}
	}
	if p.subscriptions(t) != webPushMaxPerUser {
		t.Fatalf("%d devices kept, want %d", p.subscriptions(t), webPushMaxPerUser)
	}
	var oldest string
	p.app.DB.QueryRow("SELECT endpoint FROM _benmore_push_subscriptions ORDER BY id LIMIT 1").Scan(&oldest)
	if !strings.HasSuffix(oldest, "/send/device-d") {
		t.Fatalf("oldest kept device is %s; the three oldest should be gone", oldest)
	}
	if got := p.notify(t, userID, "Fan out", "", ""); len(got) != webPushMaxPerUser {
		t.Fatalf("%d messages for %d devices", len(got), webPushMaxPerUser)
	}
}

// With `push` unset nothing of web push exists: no routes, no tables,
// no handler in the worker, and a notification is stored as before.
func TestWebPushOffByDefault(t *testing.T) {
	app := newGateApp(t)
	EnsureNotificationsTable(app.DB)
	app.Design = &DesignConfig{PWA: map[string]string{"name": "Ledger"}, SEO: map[string]string{}, Colors: map[string]string{}}
	mux := http.NewServeMux()
	RegisterWebPushRoutes(mux, app)
	RegisterPWARoutes(mux, app)
	_, token, userID := loginTestUserAs(app, "ada@example.com", "user", false)
	req := httptest.NewRequest("GET", "https://ledger.example.com/api/_push/config", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("config route with push off: %d", rec.Code)
	}
	var tables int
	app.DB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE '_benmore_push_%'").Scan(&tables)
	if tables != 0 || webPushStateFor(app.DB) != nil {
		t.Fatalf("push off created %d table(s) or a sender", tables)
	}
	if _, err := CreateNotification(app.DB, userID, "Stored", "", "info", ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(GenerateServiceWorker(app), "addEventListener('push'") {
		t.Fatal("the worker handles push with push unset")
	}
	// The handlers' own URL answers a script either way, so an app worker
	// that imports it installs.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "https://ledger.example.com"+pushWorkerPath, nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "addEventListener") || !strings.HasPrefix(rec.Body.String(), "//") {
		t.Fatalf("%s with push off: %d %q", pushWorkerPath, rec.Code, rec.Body.String())
	}

	for value, warned := range map[string]bool{"true": false, "generic": false, "off": false, "sometimes": true, "titles": true} {
		w := webPushAppYAMLWarning(map[string]any{"push": value})
		if (w != "") != warned || (warned && !strings.Contains(w, "push stays off")) {
			t.Errorf("push: %q: warning %q, want one: %v", value, w, warned)
		}
	}
	if w := webPushAppYAMLWarning(map[string]any{"pwa": map[string]any{"name": "Ledger"}}); w != "" {
		t.Errorf("no push key: warned %q", w)
	}
	// Push in a browser needs the service worker, so an app with the switch
	// and nothing else of a PWA still serves the manifest and the worker.
	bare := &App{Design: &DesignConfig{Push: "true", PWA: map[string]string{}, SEO: map[string]string{}, Colors: map[string]string{}}}
	if !IsPWAEnabled(bare) {
		t.Error("push: true without a pwa: section does not serve the service worker")
	}
	bare.Design.Push = ""
	if IsPWAEnabled(bare) {
		t.Error("an app with no PWA metadata and no push serves a service worker")
	}
	app.Design.Compliance = complianceHIPAA
	app.Design.Push = "true"
	if got := webPushMode(app); got != "generic" {
		t.Errorf("compliance: hipaa with push: true reads as %q, want generic", got)
	}
	app.Design.Compliance = ""

	for value, want := range map[string]string{"true": "full", "yes": "full", "on": "full", "1": "full", "generic": "generic", "Generic": "generic", "false": "", "no": "", "": "", "sometimes": ""} {
		app.Design.Push = value
		if got := webPushMode(app); got != want {
			t.Errorf("push: %q reads as %q, want %q", value, got, want)
		}
	}
}

// The generated worker shows the message and opens its link inside the
// app's origin only; the handlers are also served for an app's own worker.
func TestWebPushServiceWorkerHandlers(t *testing.T) {
	p := newPushApp(t, "true")
	RegisterPWARoutes(p.mux, p.app)
	worker := GenerateServiceWorker(p.app)
	for _, want := range []string{"addEventListener('push'", "showNotification(d.title || \"Ledger\"", "addEventListener('notificationclick'", "u.origin === self.location.origin",
		// A message with no id (the idle notice) names its own slot, and one
		// with no link opens the start page.
		"else if (d.tag) options.tag = String(d.tag);", "data: { url: d.url || '/' }"} {
		if !strings.Contains(worker, want) {
			t.Errorf("generated worker lacks %q", want)
		}
	}
	if strings.Contains(worker, "__ICON__") || strings.Contains(worker, "__NAME__") {
		t.Fatal("placeholders left in the worker")
	}
	rec := httptest.NewRecorder()
	p.mux.ServeHTTP(rec, httptest.NewRequest("GET", "https://ledger.example.com"+pushWorkerPath, nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/javascript" || !strings.Contains(rec.Body.String(), "addEventListener('push'") {
		t.Fatalf("%s: %d %s", pushWorkerPath, rec.Code, rec.Header().Get("Content-Type"))
	}
	// An app name cannot break out of the script.
	p.app.Design.PWA["name"] = `Led"ger</script>'); fetch('//x`
	if w := pushWorkerSource(p.app); strings.Contains(w, `Led"ger`) || strings.Contains(w, "</script>") {
		t.Fatalf("app name is not escaped in the worker:\n%s", w)
	}
}

// The key and the device keys read as masked through read-only SQL, the
// payload stays inside what push services accept, and the contact a push
// service sees is the configured one only when it is a mailto: or https: URL.
func TestWebPushStoredKeysPayloadSizeAndContact(t *testing.T) {
	for table, columns := range map[string][]string{webPushKeysTable: {"private_key"}, webPushSubscriptionsTable: {"p256dh_key", "auth_secret"}} {
		for _, column := range columns {
			if !readOnlyQueryMaskedColumn(table, column) {
				t.Errorf("%s.%s is readable through read-only SQL", table, column)
			}
		}
	}
	app := &App{Design: &DesignConfig{Push: "true", PWA: map[string]string{"name": "Ledger"}}}
	long := strings.Repeat("診", 5000)
	payload := webPushPayload(app, 7, long, long, "info", "/x/"+strings.Repeat("y", 4000))
	if len(payload) > webPushMaxPayload || !json.Valid(payload) {
		t.Fatalf("payload of %d bytes (limit %d), valid JSON: %v", len(payload), webPushMaxPayload, json.Valid(payload))
	}
	var decoded map[string]any
	json.Unmarshal(payload, &decoded)
	if title, _ := decoded["title"].(string); !strings.HasPrefix(title, "診") {
		t.Fatalf("title lost: %v", decoded["title"])
	}

	for contact, want := range map[string]string{
		"mailto:ops@example.com":   "mailto:ops@example.com",
		"https://example.com/help": "https://example.com/help",
		"ops@example.com":          "https://app.example.com",
		"mailto: ops@example.com":  "https://app.example.com",
		"javascript:alert(1)":      "https://app.example.com",
		"":                         "https://app.example.com",
	} {
		app.Design.PushContact = contact
		if got := webPushContact(app, "https://app.example.com"); got != want {
			t.Errorf("push_contact %q: sub %q, want %q", contact, got, want)
		}
	}
}

func (p *pushApp) queued(t *testing.T) int {
	t.Helper()
	var n int
	if err := p.app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_push_outbox").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A message a push service does not take is tried again for that device
// only: the device that already has it receives it once.
func TestWebPushRetriesOnlyTheDeviceThatFailed(t *testing.T) {
	p := newPushApp(t, "true")
	webPushRetryDelays = []time.Duration{30 * time.Millisecond, 30 * time.Millisecond}
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	phone, laptop := newPushDevice(t, p.svc, "phone"), newPushDevice(t, p.svc, "laptop")
	p.subscribe(t, token, phone)
	p.subscribe(t, token, laptop)

	// The push service is down for the laptop's first attempt.
	var mu sync.Mutex
	laptopAttempts := 0
	p.svc.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/laptop") {
			laptopAttempts++
			if laptopAttempts == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		p.svc.mu.Lock()
		p.svc.requests = append(p.svc.requests, pushServiceRequest{r.URL.Path, r.Header.Clone(), body})
		p.svc.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	})
	if _, err := CreateNotification(p.app.DB, userID, "Deploy finished", "", "info", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for p.queued(t) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	waitWebPushDeliveries(p.app.DB)
	got := p.svc.take()
	perDevice := map[string]int{}
	for _, req := range got {
		perDevice[req.path]++
	}
	if perDevice["/send/phone"] != 1 || perDevice["/send/laptop"] != 1 || len(got) != 2 {
		t.Fatalf("accepted messages per device: %v, want one each", perDevice)
	}
	mu.Lock()
	attempts := laptopAttempts
	mu.Unlock()
	if attempts != 2 || p.queued(t) != 0 {
		t.Fatalf("laptop was tried %d time(s), %d message(s) still queued; want 2 and 0", attempts, p.queued(t))
	}
	var failures int
	p.app.DB.QueryRow("SELECT failures FROM _benmore_push_subscriptions WHERE endpoint LIKE '%/laptop'").Scan(&failures)
	if failures != 0 {
		t.Fatalf("a device that received the retry still counts %d failure(s)", failures)
	}
}

// A message that is never taken is given up after the last retry, and the
// queue is empty again.
func TestWebPushGivesUpAfterTheLastRetry(t *testing.T) {
	p := newPushApp(t, "true")
	webPushRetryDelays = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond}
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	p.subscribe(t, token, newPushDevice(t, p.svc, "phone"))
	p.svc.answer(http.StatusServiceUnavailable)
	if _, err := CreateNotification(p.app.DB, userID, "Never arrives", "", "info", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for p.queued(t) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	waitWebPushDeliveries(p.app.DB)
	if got := len(p.svc.take()); got != 3 || p.queued(t) != 0 {
		t.Fatalf("%d attempt(s), %d queued; want the first try and two retries, then nothing queued", got, p.queued(t))
	}
	if p.subscriptions(t) != 1 {
		t.Fatal("three failed attempts removed a device")
	}
}

// A message queued by a process that stopped before sending it is sent by
// the next one; one whose device has since signed out, or that waited longer
// than webPushOutboxMaxAge, is not.
func TestWebPushSendsWhatAPreviousProcessLeftQueued(t *testing.T) {
	p := newPushApp(t, "true")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	_, graceToken, graceID := loginTestUserAs(p.app, "grace@example.com", "user", false)
	_, hopperToken, hopperID := loginTestUserAs(p.app, "hopper@example.com", "user", false)
	device, graces, hoppers := newPushDevice(t, p.svc, "ada"), newPushDevice(t, p.svc, "grace"), newPushDevice(t, p.svc, "hopper")
	p.subscribe(t, token, device)
	p.subscribe(t, graceToken, graces)
	p.subscribe(t, hopperToken, hoppers)

	// The process stops: no sender. Notifications stored meanwhile are
	// queued by hand, as the stopped process had queued them.
	unregisterWebPushApp(p.app.DB)
	queue := func(user int64, title string, age time.Duration) {
		id, _, err := insertNotification(context.Background(), p.app.DB, user, 0, title, "", "info", "")
		if err != nil {
			t.Fatal(err)
		}
		pushExec(t, p.app, `INSERT INTO _benmore_push_outbox (notification_id, channel, device_id, created_at)
			SELECT ?, 'web', id, ? FROM _benmore_push_subscriptions WHERE user_id = ?`, id, time.Now().Add(-age).UnixMilli(), user)
	}
	queue(userID, "Queued before the restart", time.Minute)
	queue(graceID, "Grace signed out since", time.Minute)
	queue(hopperID, "Too old to matter", webPushOutboxMaxAge+time.Minute)
	pushExec(t, p.app, "DELETE FROM _benmore_sessions WHERE user_id = ?", graceID)
	if p.queued(t) != 3 {
		t.Fatalf("%d queued, want 3", p.queued(t))
	}

	// The next process registers the routes and with them the sender.
	RegisterWebPushRoutes(http.NewServeMux(), p.app)
	waitWebPushDeliveries(p.app.DB)
	got := p.svc.take()
	if len(got) != 1 || got[0].path != "/send/ada" || device.read(t, got[0])["title"] != "Queued before the restart" {
		t.Fatalf("after the restart %d message(s) were sent, want only the one still due", len(got))
	}
	if p.queued(t) != 0 {
		t.Fatalf("%d message(s) left queued", p.queued(t))
	}
}

// The signing key is sealed under the database's encryption key when that
// key is durable, opens again in a new process, moves with a key rotation,
// and is replaced (not used, not fatal) when no key opens it.
func TestWebPushKeyIsSealedAndFollowsKeyRotation(t *testing.T) {
	p := newPushApp(t, "true")
	oldGlobal, oldEphemeral, oldBlind := appEncryptionKey, appEncryptionKeyEphemeral, appBlindIndexKey.Load()
	t.Cleanup(func() {
		appEncryptionKey, appEncryptionKeyEphemeral = oldGlobal, oldEphemeral
		appBlindIndexKey.Store(oldBlind)
	})
	stored := func() string {
		var v string
		if err := p.app.DB.QueryRow("SELECT private_key FROM _benmore_push_keys WHERE id = 1").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	freshProcess := func() *webPushKeyPair {
		t.Helper()
		unregisterWebPushApp(p.app.DB)
		pair, err := registerWebPushApp(p.app).keyPair(p.app.DB)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}

	// Without a durable key (this one lives only as long as the process)
	// the scalar is stored as it is.
	withTOTPKey(t, p.app, testKeyBytes(0x50), true)
	first := freshProcess()
	if cryptoIsEncrypted(stored()) {
		t.Fatal("the key was sealed under a key that does not outlive the process")
	}
	// Once the app has a durable key, the stored key is sealed on next use
	// and is still the same key.
	oldKey := testKeyBytes(0x51)
	withTOTPKey(t, p.app, oldKey, false)
	if again := freshProcess(); again.publicB64 != first.publicB64 {
		t.Fatal("sealing changed the key")
	}
	sealed := stored()
	if !strings.HasPrefix(sealed, encPrefixV2) || strings.Contains(sealed, pushB64.EncodeToString(first.private.D.Bytes())) {
		t.Fatalf("stored key is not sealed: %.20s", sealed)
	}
	if again := freshProcess(); again.publicB64 != first.publicB64 {
		t.Fatal("the sealed key does not open to the same key")
	}

	// A rotation of the encryption key re-seals it (an app needs something
	// else sealed for a rotation to run at all: a TOTP secret here).
	EnsureMFAColumns(p.app.DB)
	_, _, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	totp, err := sealTOTPSecret(p.app.DB, "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	pushExec(t, p.app, "UPDATE _benmore_users SET totp_secret = ? WHERE id = ?", totp, userID)
	newSource := strings.Repeat("w", 64)
	if _, err := RotateEncryptionKey(p.app, newSource, false); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	newKey, _ := cryptoDeriveAppKey(newSource)
	rotated := stored()
	if rotated == sealed {
		t.Fatal("the rotation left the push key sealed under the old key")
	}
	if _, err := fieldDecryptCtx(oldKey, webPushKeyColumn, rotated); err == nil {
		t.Fatal("the rotated push key still opens under the old key")
	}
	if scalar, err := fieldDecryptCtx(newKey, webPushKeyColumn, rotated); err != nil || scalar != pushB64.EncodeToString(first.private.D.FillBytes(make([]byte, 32))) {
		t.Fatalf("the rotated push key under the new key: %v", err)
	}
	if again := freshProcess(); again.publicB64 != first.publicB64 {
		t.Fatal("the key changed across the rotation: every device would have to subscribe again")
	}

	// A stored key nothing opens (a database restored beside another key)
	// is replaced, so push works again for devices as they return.
	withTOTPKey(t, p.app, testKeyBytes(0x52), false)
	replaced := freshProcess()
	if replaced.publicB64 == first.publicB64 || !strings.HasPrefix(stored(), encPrefixV2) || stored() == rotated {
		t.Fatal("a key that cannot be opened was not replaced by a new sealed one")
	}
}

func TestWebPushResubscribeResetsFailureWindow(t *testing.T) {
	p := newPushApp(t, "true")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	device := newPushDevice(t, p.svc, "ada-phone")
	p.subscribe(t, token, device)
	p.svc.answer(http.StatusBadGateway)
	p.notify(t, userID, "Hello", "", "")
	var failures, countedAt int64
	if err := p.app.DB.QueryRow(`SELECT failures, failure_counted_at FROM _benmore_push_subscriptions WHERE endpoint = ?`, device.endpoint).Scan(&failures, &countedAt); err != nil {
		t.Fatal(err)
	}
	if failures != 1 || countedAt == 0 {
		t.Fatalf("after failed delivery: failures=%d failure_counted_at=%d, want 1 and >0", failures, countedAt)
	}
	p.subscribe(t, token, device)
	if err := p.app.DB.QueryRow(`SELECT failures, failure_counted_at FROM _benmore_push_subscriptions WHERE endpoint = ?`, device.endpoint).Scan(&failures, &countedAt); err != nil {
		t.Fatal(err)
	}
	if failures != 0 || countedAt != 0 {
		t.Fatalf("after resubscribe: failures=%d failure_counted_at=%d, want 0 and 0", failures, countedAt)
	}
}
