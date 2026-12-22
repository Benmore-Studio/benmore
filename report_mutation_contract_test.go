//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newReportFixture registers the routes that record visits and refresh or
// describe reports. notes_total counts every account's notes.
func newReportFixture(t *testing.T) *credentialFixture {
	t.Helper()
	f := newCredentialFixture(t)
	EnsureAnalyticsTables(f.app.DB)
	RegisterAnalyticsRoutes(f.mux, f.app)
	EnsureAggregatesTable(f.app.DB)
	writeTestFile(t, f.app.Dir, "app.yaml", "aggregates:\n  notes_total:\n    sql: SELECT count(*) FROM notes\n    refresh: 1h\n")
	RegisterAggregateRoutes(f.mux, f.app)
	return f
}

// Only a full admin changes what the app reports about everyone.
func TestReportRouteContracts(t *testing.T) {
	const state = `SELECT 'funnels:'||(SELECT IFNULL(group_concat(name),'') FROM _benmore_funnels)||
		' totals:'||(SELECT IFNULL(group_concat(name||'='||value),'') FROM _benmore_aggregates)`
	for _, tc := range []struct {
		name, method, path, body, fails string
		change                          [2]string
	}{
		{"add a funnel", "POST", "/api/_analytics/funnel", `{"name":"new","steps":["/","/buy"]}`, "INSERT ON _benmore_funnels", [2]string{"funnels:old", "funnels:old,new"}},
		{"remove a funnel", "DELETE", "/api/_analytics/funnel?id=1", "", "DELETE ON _benmore_funnels", [2]string{"funnels:old", "funnels:"}},
		{"refresh the totals", "POST", "/api/_aggregates/refresh", "{}", "", [2]string{"totals:", "totals:notes_total=1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReportFixture(t)
			mustExec(t, f.app.DB, `INSERT INTO _benmore_funnels (name,steps) VALUES ('old','["/","/a"]')`)
			mustExecArgs(t, f.app.DB, "INSERT INTO notes (user_id,title) VALUES (?,'theirs')", f.peerID)
			read := func() string { return gateScalar(t, f.app, state) }
			before := read()
			send := func(sid, bearer, csrf string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				if bearer != "" {
					r.Header.Set("Authorization", "Bearer "+bearer)
				} else {
					r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: sid})
					r.Header.Set("X-CSRF-Token", csrf)
				}
				w := httptest.NewRecorder()
				f.mux.ServeHTTP(w, r)
				return w
			}
			for why, w := range map[string]*httptest.ResponseRecorder{
				"no CSRF token":  send(f.sid, "", ""),
				"narrowed token": send("", f.readOnly, ""),
				"ordinary user":  send(f.peerSID, "", authMintCSRFToken(f.peerSID)),
			} {
				if w.Code != http.StatusForbidden || read() != before {
					t.Errorf("%s: %d %s, state %s", why, w.Code, w.Body.String(), read())
				}
			}
			if tc.fails != "" {
				mustExec(t, f.app.DB, "CREATE TRIGGER fail_write BEFORE "+tc.fails+" BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END")
				if w := send(f.sid, "", authMintCSRFToken(f.sid)); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"request_id"`) || strings.Contains(w.Body.String(), "fixture storage detail") || read() != before {
					t.Errorf("storage failure: %d %s, state %s", w.Code, w.Body.String(), read())
				}
				mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
			}
			want := strings.Replace(before, tc.change[0], tc.change[1], 1)
			if w := send(f.sid, "", authMintCSRFToken(f.sid)); w.Code != http.StatusOK || read() != want || want == before {
				t.Errorf("authorized: %d %s\n got %s\nwant %s", w.Code, w.Body.String(), read(), want)
			}
			f.silent(t, tc.name)
		})
	}
}

// A page on a sibling subdomain can send a visitor's cookie along. It does
// not record visits as that visitor.
func TestVisitReportContract(t *testing.T) {
	f := newReportFixture(t)
	visits := func() string {
		return gateScalar(t, f.app, "SELECT count(*)||' '||IFNULL(group_concat(user_id),'') FROM _benmore_visitors")
	}
	visit := func(origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/_analytics", strings.NewReader(`{"p":"/pricing"}`))
		r.Header.Set("Origin", origin)
		r.AddCookie(&http.Cookie{Name: "bm_cookie_consent", Value: "accepted"})
		r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: f.sid})
		w := httptest.NewRecorder()
		f.mux.ServeHTTP(w, r)
		return w
	}
	if w := visit("https://sibling.example.com"); w.Code != http.StatusForbidden || visits() != "0 " {
		t.Errorf("another site: %d %s, visitors %s", w.Code, w.Body.String(), visits())
	}
	mustExec(t, f.app.DB, "CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_analytics BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END")
	before := visits()
	if w := visit("http://example.com"); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "fixture storage detail") || visits() != before {
		t.Errorf("storage failure: %d %s, visitors %s", w.Code, w.Body.String(), visits())
	}
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
	if w := visit("http://example.com"); w.Code != http.StatusNoContent || !strings.HasSuffix(visits(), " "+itoa(int(f.uid))) {
		t.Errorf("own page: %d %s, visitors %s", w.Code, w.Body.String(), visits())
	}
	f.silent(t, "a visit")
}

// The billing portal opens the caller's own customer, and only Stripe writes
// what an account pays for.
func TestBillingRouteContracts(t *testing.T) {
	f := newCredentialFixture(t)
	f.app.Design = &DesignConfig{Auth: map[string]string{"billing_provider": "stripe"}}
	SetAppEnv(f.app.Dir, "STRIPE_SECRET_KEY", "fixture-key")
	SetAppEnv(f.app.Dir, "STRIPE_WEBHOOK_SECRET", "fixture-signer")
	RegisterBillingRoutes(f.mux, f.app)
	mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_subscriptions (user_id,stripe_customer_id,stripe_subscription_id,status) VALUES (?,'cus_theirs','sub_theirs','active'),(?,'cus_mine','sub_mine','active')", f.peerID, f.uid)
	capture := &captureRoundTripper{}
	old := http.DefaultTransport
	http.DefaultTransport = capture
	t.Cleanup(func() { http.DefaultTransport = old })

	if w := f.browse("POST", "/api/_billing/portal", "{}", "", nil); w.Code != http.StatusForbidden || capture.body != "" {
		t.Errorf("portal without a CSRF token: %d %s, sent %q", w.Code, w.Body.String(), capture.body)
	}
	f.browse("POST", "/api/_billing/portal", "{}", authMintCSRFToken(f.sid), nil)
	if !strings.Contains(capture.body, "cus_mine") || strings.Contains(capture.body, "cus_theirs") {
		t.Errorf("portal opened for %q", capture.body)
	}

	status := func() string {
		return gateScalar(t, f.app, "SELECT group_concat(stripe_subscription_id||'/'||status) FROM _benmore_subscriptions")
	}
	before := status()
	w := f.browse("POST", "/api/_billing/webhook", `{"id":"evt_forged","type":"customer.subscription.updated","created":1,"data":{"object":{"id":"sub_mine","customer":"cus_mine","status":"past_due"}}}`, authMintCSRFToken(f.sid), nil)
	if w.Code != http.StatusForbidden || status() != before {
		t.Errorf("unsigned event: %d %s, subscriptions %s", w.Code, w.Body.String(), status())
	}
	f.silent(t, "billing")
}

// A query is a POST that changes nothing: it returns the caller's own rows.
func TestQueryRouteContract(t *testing.T) {
	f := newReportFixture(t)
	RegisterQueryAPI(f.mux, f.app)
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='user' WHERE id=?", f.uid)
	mustExecArgs(t, f.app.DB, "INSERT INTO notes (user_id,title) VALUES (?,'theirs'),(?,'mine')", f.peerID, f.uid)
	query := func() *httptest.ResponseRecorder {
		return f.browse("POST", "/api/_query", `{"table":"notes"}`, "", nil)
	}
	if w := query(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "mine") || strings.Contains(w.Body.String(), "theirs") {
		t.Errorf("own rows: %d %s", w.Code, w.Body.String())
	}
	mustExec(t, f.app.DB, "ALTER TABLE notes RENAME TO notes_gone")
	if w := query(); w.Code < 500 || !strings.Contains(w.Body.String(), `"request_id"`) || strings.Contains(w.Body.String(), "no such") {
		t.Errorf("storage failure: %d %s", w.Code, w.Body.String())
	}
	f.silent(t, "a query")
}
