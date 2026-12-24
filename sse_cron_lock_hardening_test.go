//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSSEReEvaluatesNeedsAuthOnHotReload(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	// Start with no auth so NeedsAuth(app) is false at RegisterSSERoutes time.
	app.Design = &DesignConfig{}
	mux := http.NewServeMux()
	RegisterSSERoutes(mux, app)

	// Hot reload turns auth on without re-registering routes.
	app.Design.Auth = map[string]string{"identifier": "email"}
	if !NeedsAuth(app) {
		t.Fatal("fixture: NeedsAuth(app) should be true after hot reload")
	}

	req := httptest.NewRequest(http.MethodGet, "/sse/events", nil)
	req.Host = "app.example.test"
	req.Header.Set("Origin", "http://app.example.test")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /sse/events after enabling auth returned %d, want 401", rec.Code)
	}
}

func TestCronDueOncePerMinuteAt55To59Seconds(t *testing.T) {
	lastFire := time.Date(2026, 7, 15, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		schedule string
		now      time.Time
		want     bool
	}{
		{"0 9 * * *", lastFire.Add(58 * time.Second), false},
		{"* * * * *", lastFire.Add(58 * time.Second), false},
		{"every 30s", lastFire.Add(58 * time.Second), false},
		{"* * * * *", lastFire.Add(time.Minute), true},
		{"every 30s", lastFire.Add(time.Minute), true},
	} {
		if _, due := cronDue(CronJob{Schedule: c.schedule, Zone: time.UTC}, lastFire, lastFire.Add(-time.Minute), c.now); due != c.want {
			t.Errorf("%s at %s after a fire at 09:00:00: due %v, want %v", c.schedule, c.now.Format("15:04:05"), due, c.want)
		}
	}
}

func TestLockStatusHidesLockedByWhenMembershipControlDenied(t *testing.T) {
	// Leave company_members update mode undeclared so default group-membership
	// management protection (membershipManageGated) applies: company_admin can
	// edit/lock membership rows while a regular member cannot.
	app := newTenantRoleApp(t, "access:\n  company_members:\n    read: group\n")
	EnsureLocksTable(app.DB)
	mux := buildAppMux(app, true, "http://localhost")

	adminTok, _ := tenantMember(t, app, "admin@example.test", "user", 1, "company_admin")
	memberTok, _ := tenantMember(t, app, "member@example.test", "user", 1, "member")

	// Company admin locks their own membership row (id=1).
	lockReq := crudScopeRequest(t, mux, http.MethodPost, "/api/company_members/1/lock", adminTok, nil)
	if lockReq.Code != http.StatusOK {
		t.Fatalf("admin lock acquire returned %d: %s", lockReq.Code, lockReq.Body.String())
	}

	// Regular member in the same group must also be refused lock acquire (403)
	// and GET .../lock must NOT leak locked_by.
	memberLock := crudScopeRequest(t, mux, http.MethodPost, "/api/company_members/1/lock", memberTok, nil)
	if memberLock.Code != http.StatusForbidden {
		t.Fatalf("member lock acquire returned %d, want 403", memberLock.Code)
	}
	statusRec := crudScopeRequest(t, mux, http.MethodGet, "/api/company_members/1/lock", memberTok, nil)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("member lock status returned %d: %s", statusRec.Code, statusRec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(statusRec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["locked"] != true {
		t.Fatalf("locked = %v, want true", body["locked"])
	}
	if _, leaked := body["locked_by"]; leaked {
		t.Fatalf("lock status leaked locked_by=%v to member denied membership row control", body["locked_by"])
	}
}
