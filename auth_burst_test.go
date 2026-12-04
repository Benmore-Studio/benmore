//go:build !cli

package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// logLinesOf runs fn and returns the lines it logged, without the logger's
// date prefix. The tests that use it must not run in parallel: the logger is
// the process's.
func logLinesOf(t *testing.T, fn func()) []string {
	t.Helper()
	var buf bytes.Buffer
	out, flags := log.Writer(), log.Flags()
	restore := func() { log.SetOutput(out); log.SetFlags(flags) }
	t.Cleanup(restore)
	log.SetOutput(&buf)
	log.SetFlags(0)
	fn()
	restore()
	var lines []string
	for _, line := range strings.Split(buf.String(), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// burstLines keeps the burst lines and fails on one that does not have the
// shape a log monitor matches, or that could carry an address.
func burstLines(t *testing.T, lines []string) []string {
	t.Helper()
	var burst []string
	for _, line := range lines {
		if !strings.Contains(line, "burst") {
			continue
		}
		if !strings.HasPrefix(line, "SECURITY: ") {
			t.Errorf("a burst line does not start with %q: %s", "SECURITY: ", line)
		}
		if strings.Contains(line, "@") || strings.Contains(line, "example.com") || strings.Contains(line, "203.0.113.") {
			t.Errorf("a burst line names an address: %s", line)
		}
		burst = append(burst, line)
	}
	return burst
}

func lockOutTestAccount(db *sql.DB, account string) {
	for i := 0; i < accountLockoutFailures; i++ {
		recordLoginAttempt(db, account, false)
	}
}

// Many accounts locked out in the lockout window is one line for the
// operator: nothing below the threshold, one line when it is reached, nothing
// more while the burst goes on, and one more once an hour has passed.
func TestLockoutBurstIsLoggedOncePerHour(t *testing.T) {
	app := ipv6LockoutApp(t)
	clients := []string{"203.0.113.5", "203.0.113.6", "203.0.113.7"}

	lines := logLinesOf(t, func() {
		for i := 1; i < lockoutBurstAccounts; i++ {
			lockOutTestAccount(app.DB, fmt.Sprintf("person%d@example.com", i))
		}
		// Failed sign-ins that lock nobody.
		for i := 1; i < accountLockoutFailures; i++ {
			recordLoginAttempt(app.DB, "almost@example.com", false)
		}
		// The per-address counters are not accounts, however many fail.
		for _, ip := range clients {
			for i := 0; i < accountLockoutFailures+1; i++ {
				recordLoginAttempt(app.DB, authIPLockKey(ip), false)
			}
		}
	})
	if got := burstLines(t, lines); len(got) != 0 {
		t.Fatalf("%d locked accounts are below the threshold of %d, but a line was written: %q", lockoutBurstAccounts-1, lockoutBurstAccounts, got)
	}
	for i := 1; i < lockoutBurstAccounts; i++ {
		if !isAccountLocked(app.DB, fmt.Sprintf("person%d@example.com", i)) {
			t.Fatalf("person%d is not locked: the fixture does not lock accounts", i)
		}
	}

	lines = logLinesOf(t, func() {
		lockOutTestAccount(app.DB, fmt.Sprintf("person%d@example.com", lockoutBurstAccounts))
	})
	want := fmt.Sprintf("SECURITY: sign-in burst: %d accounts locked out in 15 minutes (%d client addresses)", lockoutBurstAccounts, len(clients))
	if got := burstLines(t, lines); len(got) != 1 || got[0] != want {
		t.Fatalf("reaching the threshold wrote %q, want exactly %q", got, want)
	}

	lines = logLinesOf(t, func() {
		lockOutTestAccount(app.DB, "person-six@example.com")
		lockOutTestAccount(app.DB, "person-seven@example.com")
	})
	if got := burstLines(t, lines); len(got) != 0 {
		t.Fatalf("the burst went on inside the hour and was logged again: %q", got)
	}

	// The same burst, still going an hour later.
	lines = logLinesOf(t, func() {
		noteLoginFailure(app.DB, "person-seven@example.com", time.Now().Add(authBurstLineEvery+time.Minute))
		noteLoginFailure(app.DB, "person-six@example.com", time.Now().Add(authBurstLineEvery+2*time.Minute))
	})
	want = fmt.Sprintf("SECURITY: sign-in burst: %d accounts locked out in 15 minutes (%d client addresses)", lockoutBurstAccounts+2, len(clients))
	if got := burstLines(t, lines); len(got) != 1 || got[0] != want {
		t.Fatalf("an hour later the burst wrote %q, want exactly %q", got, want)
	}
}

// The count is of accounts locked now, by the lockout's own rule: an account
// whose owner signed in after the failures is not locked and is not counted.
// A step that records no client address leaves that part out of the line.
func TestLockoutBurstCountsOnlyLockedAccounts(t *testing.T) {
	app := ipv6LockoutApp(t)
	lines := logLinesOf(t, func() {
		lockOutTestAccount(app.DB, "recovered@example.com")
		recordLoginAttempt(app.DB, "recovered@example.com", true)
		for i := 1; i < lockoutBurstAccounts; i++ {
			lockOutTestAccount(app.DB, fmt.Sprintf("otp:person%d@example.com", i))
		}
	})
	if isAccountLocked(app.DB, "recovered@example.com") {
		t.Fatal("the account that signed in is still locked")
	}
	if got := burstLines(t, lines); len(got) != 0 {
		t.Fatalf("an account that signed in again was counted as locked out: %q", got)
	}
	lines = logLinesOf(t, func() { lockOutTestAccount(app.DB, mfaLockKey(41)) })
	want := fmt.Sprintf("SECURITY: sign-in burst: %d accounts locked out in 15 minutes", lockoutBurstAccounts)
	if got := burstLines(t, lines); len(got) != 1 || got[0] != want {
		t.Fatalf("got %q, want exactly %q", got, want)
	}
}

// A reset burst needs both many requests and many addresses, is logged once
// an hour while it lasts, and is counted in a fixed amount of memory.
func TestResetBurstNeedsRequestsAndAddresses(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	address := func(i int) string { return fmt.Sprintf("person%d@example.com", i) }
	client := func(i int) string { return fmt.Sprintf("203.0.113.%d", 1+i%2) }

	t.Run("many requests for few addresses", func(t *testing.T) {
		db := ipv6LockoutApp(t).DB
		lines := logLinesOf(t, func() {
			for i := 0; i < 5*resetBurstRequests; i++ {
				noteResetRequest(db, address(i%(resetBurstAddresses-1)), client(i), start.Add(time.Duration(i)*time.Second))
			}
		})
		if got := burstLines(t, lines); len(got) != 0 {
			t.Fatalf("%d addresses are below the threshold of %d, but a line was written: %q", resetBurstAddresses-1, resetBurstAddresses, got)
		}
	})

	t.Run("one inbox under many tags is one address", func(t *testing.T) {
		db := ipv6LockoutApp(t).DB
		lines := logLinesOf(t, func() {
			for i := 0; i < 2*resetBurstRequests; i++ {
				noteResetRequest(db, fmt.Sprintf("person+%d@example.com", i), client(i), start.Add(time.Duration(i)*time.Second))
			}
		})
		if got := burstLines(t, lines); len(got) != 0 {
			t.Fatalf("tagged variants of one inbox were counted as different addresses: %q", got)
		}
	})

	t.Run("requests spread over hours", func(t *testing.T) {
		db := ipv6LockoutApp(t).DB
		lines := logLinesOf(t, func() {
			for i := 0; i < 10*resetBurstRequests; i++ {
				noteResetRequest(db, address(i), client(i), start.Add(time.Duration(i)*time.Minute))
			}
		})
		if got := burstLines(t, lines); len(got) != 0 {
			t.Fatalf("one request a minute never puts %d in a window, but a line was written: %q", resetBurstRequests, got)
		}
	})

	t.Run("a burst", func(t *testing.T) {
		db := ipv6LockoutApp(t).DB
		at := start
		request := func(i int) {
			at = at.Add(time.Second)
			noteResetRequest(db, address(i), client(i), at)
		}
		lines := logLinesOf(t, func() {
			for i := 1; i < resetBurstRequests; i++ {
				request(i)
			}
		})
		if got := burstLines(t, lines); len(got) != 0 {
			t.Fatalf("%d requests are below the threshold of %d, but a line was written: %q", resetBurstRequests-1, resetBurstRequests, got)
		}
		lines = logLinesOf(t, func() { request(resetBurstRequests) })
		want := fmt.Sprintf("SECURITY: password-reset burst: %d requests naming %d addresses in 15 minutes (2 client addresses)", resetBurstRequests, resetBurstRequests)
		if got := burstLines(t, lines); len(got) != 1 || got[0] != want {
			t.Fatalf("reaching the threshold wrote %q, want exactly %q", got, want)
		}
		lines = logLinesOf(t, func() {
			for i := 0; i < 10*resetBurstRequests; i++ {
				request(1000 + i)
			}
		})
		if got := burstLines(t, lines); len(got) != 0 {
			t.Fatalf("the burst went on inside the hour and was logged again: %q", got)
		}
		// An hour after the line the burst is still going.
		at = at.Add(authBurstLineEvery)
		lines = logLinesOf(t, func() {
			for i := 0; i < 2*resetBurstRequests; i++ {
				request(5000 + i)
			}
		})
		if got := burstLines(t, lines); len(got) != 1 {
			t.Fatalf("an hour later the burst wrote %d lines, want 1: %q", len(got), got)
		}
	})

	t.Run("memory is bounded", func(t *testing.T) {
		db := ipv6LockoutApp(t).DB
		lines := logLinesOf(t, func() {
			for i := 0; i < 20*resetBurstTracked; i++ {
				noteResetRequest(db, address(i), fmt.Sprintf("2001:db8:%x::1", i), start.Add(time.Duration(i)*time.Millisecond))
			}
		})
		w := &authBurstFor(db).resets
		w.mu.Lock()
		addresses, clients := len(w.addresses.seen), len(w.clients.seen)
		w.mu.Unlock()
		if addresses > resetBurstTracked || clients > resetBurstTracked {
			t.Fatalf("the window remembers %d addresses and %d clients, more than %d", addresses, clients, resetBurstTracked)
		}
		if got := burstLines(t, lines); len(got) != 1 {
			t.Fatalf("a flood of invented addresses wrote %d lines, want 1: %q", len(got), got)
		}
	})
}

// The reset form counts a request whether or not the address has an account:
// a list being walked is mostly addresses that do not. The answer the caller
// gets is the same as ever.
func TestForgotPasswordBurstCountsUnknownAddresses(t *testing.T) {
	app := recoveryHardeningApp(t)
	recoveryUser(t, app, "known@example.com", "Known!Pass11", 1)
	var sends int
	oldDispatch := dispatchAuthEmail
	dispatchAuthEmail = func(func()) { sends++ }
	defer func() { dispatchAuthEmail = oldDispatch }()
	forgot := func(email string) *httptest.ResponseRecorder {
		form := url.Values{"email": {email}, "_csrf": {authMintCSRFToken("")}}
		r := httptest.NewRequest(http.MethodPost, app.Paths.ForgotPassword, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "203.0.113.9:4000"
		w := httptest.NewRecorder()
		handleForgotPassword(w, r, app)
		return w
	}
	lines := logLinesOf(t, func() {
		forgot("known@example.com")
		for i := 2; i < resetBurstRequests; i++ {
			forgot(fmt.Sprintf("nobody%d@example.com", i))
		}
	})
	if got := burstLines(t, lines); len(got) != 0 {
		t.Fatalf("%d requests are below the threshold, but a line was written: %q", resetBurstRequests-1, got)
	}
	var last *httptest.ResponseRecorder
	lines = logLinesOf(t, func() { last = forgot("nobody-last@example.com") })
	want := fmt.Sprintf("SECURITY: password-reset burst: %d requests naming %d addresses in 15 minutes (1 client addresses)", resetBurstRequests, resetBurstRequests)
	if got := burstLines(t, lines); len(got) != 1 || got[0] != want {
		t.Fatalf("reaching the threshold with unknown addresses wrote %q, want exactly %q", got, want)
	}
	if last.Code != http.StatusSeeOther || !strings.Contains(last.Header().Get("Location"), "success=") {
		t.Fatalf("the request that completed the burst was answered differently: %d %q", last.Code, last.Header().Get("Location"))
	}
	if sends != 1 {
		t.Fatalf("mail dispatched %d times, want 1 (the one address with an account)", sends)
	}
	if n := recoveryCount(t, app.DB, "SELECT COUNT(*) FROM _benmore_password_resets"); n != 1 {
		t.Fatalf("%d reset links stored, want 1: an unknown address must not get one", n)
	}
}

// sprayLines keeps the spray lines and fails on one that does not have the
// shape a log monitor matches, or that could carry an address.
func sprayLines(t *testing.T, lines []string) []string {
	t.Helper()
	var spray []string
	for _, line := range lines {
		if !strings.Contains(line, "sign-in spray") {
			continue
		}
		if !strings.HasPrefix(line, "SECURITY: ") {
			t.Errorf("a spray line does not start with %q: %s", "SECURITY: ", line)
		}
		if strings.Contains(line, "@") || strings.Contains(line, "example.com") || strings.Contains(line, "203.0.113.") {
			t.Errorf("a spray line names an address: %s", line)
		}
		spray = append(spray, line)
	}
	return spray
}

// One failed sign-in for each of many names locks nobody, so the lockout
// burst says nothing. The spray line does: nothing below the threshold, one
// line when it is reached, nothing more inside the hour.
func TestSignInSprayIsLoggedOncePerHour(t *testing.T) {
	app := ipv6LockoutApp(t)
	fail := func(name, ip string) {
		recordLoginAttempt(app.DB, name, false)
		recordLoginAttempt(app.DB, authIPLockKey(ip), false)
	}

	lines := logLinesOf(t, func() {
		for i := 1; i < signInSprayAccounts; i++ {
			fail(fmt.Sprintf("Person%d@Example.com", i), fmt.Sprintf("203.0.113.%d", 1+i%2))
		}
		// Again for a name already counted, in another spelling: still one name.
		fail("person1@example.com ", "203.0.113.1")
		// Steps that do not take a guessable list of names are not names.
		for i := 0; i < 5; i++ {
			recordLoginAttempt(app.DB, mfaLockKey(int64(100+i)), false)
			recordLoginAttempt(app.DB, fmt.Sprintf("otp:code%d", i), false)
			recordLoginAttempt(app.DB, passwordProofKey(int64(200+i)), false)
		}
	})
	if got := sprayLines(t, lines); len(got) != 0 {
		t.Fatalf("%d names are below the threshold of %d, but a line was written: %q", signInSprayAccounts-1, signInSprayAccounts, got)
	}
	if got := burstLines(t, lines); len(got) != 0 {
		t.Fatalf("no account is locked, but a lockout burst was logged: %q", got)
	}

	lines = logLinesOf(t, func() { fail(fmt.Sprintf("person%d@example.com", signInSprayAccounts), "203.0.113.2") })
	want := fmt.Sprintf("SECURITY: sign-in spray: failed sign-ins for %d accounts in 15 minutes, none signed in since (2 client addresses)", signInSprayAccounts)
	if got := sprayLines(t, lines); len(got) != 1 || got[0] != want {
		t.Fatalf("reaching the threshold wrote %q, want exactly %q", got, want)
	}

	lines = logLinesOf(t, func() {
		for i := 0; i < 10; i++ {
			fail(fmt.Sprintf("later%d@example.com", i), "203.0.113.3")
		}
	})
	if got := sprayLines(t, lines); len(got) != 0 {
		t.Fatalf("the spray went on inside the hour and was logged again: %q", got)
	}

	// Still going an hour later: the names of the first window have left it.
	later := time.Now().Add(authBurstLineEvery + time.Minute)
	lines = logLinesOf(t, func() {
		for i := 0; i < signInSprayAccounts; i++ {
			noteLoginFailure(app.DB, fmt.Sprintf("second%d@example.com", i), later)
		}
	})
	want = fmt.Sprintf("SECURITY: sign-in spray: failed sign-ins for %d accounts in 15 minutes, none signed in since", signInSprayAccounts)
	if got := sprayLines(t, lines); len(got) != 1 || got[0] != want {
		t.Fatalf("an hour later the spray wrote %q, want exactly %q", got, want)
	}
}

// People who mistype and then sign in are not a spray, however many of them
// there are: a name that signed in leaves the count.
func TestSignInSprayForgetsNamesThatSignedIn(t *testing.T) {
	app := ipv6LockoutApp(t)
	lines := logLinesOf(t, func() {
		for i := 0; i < 3*signInSprayAccounts; i++ {
			name := fmt.Sprintf("person%d@example.com", i)
			recordLoginAttempt(app.DB, name, false)
			recordLoginAttempt(app.DB, name, true)
		}
		// A few who have not got in yet.
		for i := 0; i < signInSprayAccounts-1; i++ {
			recordLoginAttempt(app.DB, fmt.Sprintf("stuck%d@example.com", i), false)
		}
	})
	if got := sprayLines(t, lines); len(got) != 0 {
		t.Fatalf("names that signed in were counted as a spray: %q", got)
	}
	lines = logLinesOf(t, func() { recordLoginAttempt(app.DB, "stuck-last@example.com", false) })
	if got := sprayLines(t, lines); len(got) != 1 {
		t.Fatalf("the name that completes the count wrote %q, want one line", got)
	}
}

// A flood of invented names cannot grow the window, and the count in the
// line stops at what the window holds.
func TestSignInSprayWindowIsBounded(t *testing.T) {
	var w signInSprayWindow
	now := time.Now()
	lines := logLinesOf(t, func() {
		for i := 0; i < 20*resetBurstTracked; i++ {
			w.failed(fmt.Sprintf("invented%d@example.com", i), now)
			w.failed(fmt.Sprintf("ip:2001:db8:%x::", i), now)
		}
	})
	if len(w.accounts.seen) > resetBurstTracked || len(w.clients.seen) > resetBurstTracked {
		t.Fatalf("the window holds %d names and %d clients, limit %d", len(w.accounts.seen), len(w.clients.seen), resetBurstTracked)
	}
	if got := sprayLines(t, lines); len(got) != 1 {
		t.Fatalf("a flood wrote %d lines, want one: %q", len(got), got)
	}
}
