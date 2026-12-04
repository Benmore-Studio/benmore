//go:build !cli

package main

// Sign-in attack signals for whoever runs the app: one log line when many
// accounts are locked out, when failed sign-ins are spread over many accounts
// without locking any, or when many password resets are requested, in a short
// time.
//
// A line starts with "SECURITY: ", the prefix a log monitor can alert on, and
// holds counts only: never an address, an account, a token or a client IP.
// Nothing here changes a response or a lockout; it only reads and counts.

import (
	"database/sql"
	"hash/maphash"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// authBurstWindow is how far back both signals look. It is the lockout
	// window (isAccountLocked), so "locked out in the window" and "locked
	// now" name the same accounts. The lockout queries below spell it as
	// SQLite's '-15 minutes', like isAccountLocked does.
	authBurstWindow = 15 * time.Minute

	// lockoutBurstAccounts: this many different accounts locked out at once
	// is credential stuffing, not people mistyping. One person forgetting a
	// password locks one account; an office after a password policy change
	// locks two or three. Five in a quarter of an hour is past both.
	lockoutBurstAccounts = 5

	// signInSprayAccounts: this many different sign-in names with a failed
	// password attempt and no successful one since, inside the window, is a
	// password being tried across a list. One guess per account locks nobody,
	// so the lockout burst never sees it. People who mistype sign in on the
	// next try and are taken out of the count again, which is what keeps a
	// busy app's ordinary mistakes below this number.
	signInSprayAccounts = 20

	// resetBurstRequests and resetBurstAddresses: a reset burst is at least
	// this many requests naming at least this many different addresses.
	// Both are needed. Many requests for one or two addresses is a person
	// who cannot find the mail (and the per-mailbox limit already holds
	// them); ten different addresses in a quarter of an hour is somebody
	// walking a list, to learn which exist or to send mail to all of them.
	resetBurstRequests  = 20
	resetBurstAddresses = 10

	// authBurstLineEvery: at most one line of each kind per app in this
	// time, so an attack that lasts hours is a handful of lines, not one per
	// request.
	authBurstLineEvery = time.Hour

	// resetBurstTracked bounds what the reset window and the spray window
	// each remember: this many addresses and this many client addresses,
	// each as an 8-byte hash and a time. A request naming one more replaces
	// the one seen longest ago, so a flood of invented addresses cannot grow
	// a window, and the counts in a line stop at this number.
	resetBurstTracked = 256
)

// authBurstState is one app's burst bookkeeping.
type authBurstState struct {
	lockoutLine burstLine
	resets      resetBurstWindow
	spray       signInSprayWindow
}

// authBurstStates holds the state per app database, like loginAttemptSweeps:
// the lockout code is handed the database, not the app.
var authBurstStates sync.Map // *sql.DB -> *authBurstState

func authBurstFor(db *sql.DB) *authBurstState {
	if st, ok := authBurstStates.Load(db); ok {
		return st.(*authBurstState)
	}
	st, _ := authBurstStates.LoadOrStore(db, &authBurstState{})
	return st.(*authBurstState)
}

// burstLine rations one kind of line to one per authBurstLineEvery.
type burstLine struct {
	last atomic.Int64 // when the last line was written, Unix nanoseconds; 0 is never
}

// due reports whether a line could be written at now.
func (l *burstLine) due(now time.Time) bool {
	last := l.last.Load()
	return last == 0 || now.UnixNano()-last >= int64(authBurstLineEvery)
}

// claim reports whether the caller may write the line at now, and records
// that it did. Of callers racing for one line, one gets true.
func (l *burstLine) claim(now time.Time) bool {
	last := l.last.Load()
	if last != 0 && now.UnixNano()-last < int64(authBurstLineEvery) {
		return false
	}
	return l.last.CompareAndSwap(last, now.UnixNano())
}

// lockedAccountsSQL counts the account keys locked right now: the rule of
// isAccountLocked, applied to every key that failed inside the window. The
// per-address counters (authIPLockKey) are not accounts. Its parameter is
// accountLockoutFailures.
//
// INDEXED BY keeps the read to the window's rows (idx_login_attempts_time,
// EnsureLoginAttemptsTable). Left to itself SQLite walks the (email, time)
// index instead, which is every row the sweep has not removed yet.
const lockedAccountsSQL = `SELECT COUNT(*) FROM (
	SELECT a.email FROM _benmore_login_attempts AS a INDEXED BY idx_login_attempts_time
	 WHERE a.attempted_at > datetime('now', '-15 minutes') AND a.success = 0
	   AND substr(a.email, 1, 3) <> 'ip:'
	   AND a.attempted_at > COALESCE(
		(SELECT MAX(s.attempted_at) FROM _benmore_login_attempts AS s WHERE s.email = a.email AND s.success = 1),
		'1970-01-01')
	 GROUP BY a.email HAVING COUNT(*) >= ?)`

// lockoutClientsSQL counts the client addresses (an IPv6 client by its /64)
// with a failed sign-in inside the window. It runs only when a line is
// written.
const lockoutClientsSQL = `SELECT COUNT(DISTINCT email) FROM _benmore_login_attempts INDEXED BY idx_login_attempts_time
	 WHERE attempted_at > datetime('now', '-15 minutes') AND success = 0 AND substr(email, 1, 3) = 'ip:'`

// noteLoginFailure runs after a failed attempt for key was recorded
// (recordLoginAttempt). It counts the failure for the spray line
// (signInSprayWindow) and writes the lockout-burst line when that failure
// locked the lockoutBurstAccounts-th account of the window.
//
// What it costs a failed sign-in: nothing while a line was written in the
// last hour, which is the whole of an attack after its first minutes;
// otherwise the one indexed read isAccountLocked makes. The count over the
// window runs only for the failure that locks an account, which every caller
// allows once per account per window (they refuse a locked account before
// they verify, so they record nothing more for it).
//
// now is the clock of the hourly ration and of the spray window. The table
// is read on the database's clock, like every other lockout query.
func noteLoginFailure(db *sql.DB, key string, now time.Time) {
	if db == nil {
		return
	}
	st := authBurstFor(db)
	st.spray.failed(key, now)
	if strings.HasPrefix(key, "ip:") {
		return
	}
	if !st.lockoutLine.due(now) || !isAccountLocked(db, key) {
		return
	}
	var accounts int
	if err := db.QueryRow(lockedAccountsSQL, accountLockoutFailures).Scan(&accounts); err != nil {
		log.Printf("auth: counting locked accounts failed, so a burst of lockouts would not be reported: %v", err)
		return
	}
	if accounts < lockoutBurstAccounts {
		return
	}
	var clients int
	if err := db.QueryRow(lockoutClientsSQL).Scan(&clients); err != nil {
		clients = 0
	}
	if !st.lockoutLine.claim(now) {
		return
	}
	// Not every sign-in step records the client address (a one-time code or
	// a second factor is counted per account only), so there may be none.
	if clients > 0 {
		log.Printf("SECURITY: sign-in burst: %d accounts locked out in 15 minutes (%d client addresses)", accounts, clients)
		return
	}
	log.Printf("SECURITY: sign-in burst: %d accounts locked out in 15 minutes", accounts)
}

// noteLoginSuccess runs after a successful attempt for key was recorded: a
// name whose owner got in is not one a spray is still guessing at.
func noteLoginSuccess(db *sql.DB, key string) {
	if db == nil {
		return
	}
	authBurstFor(db).spray.succeeded(key)
}

// signInSprayWindow is what one app remembers about recent failed password
// sign-ins: the names that failed and have not succeeded since, and the
// client addresses that failed. The attempts table could answer this only
// with a scan of the window on every failed sign-in, so it is kept in
// memory, in a fixed amount of it. A restart forgets it, which costs at most
// one window of an attack in progress.
type signInSprayWindow struct {
	mu       sync.Mutex
	accounts recentValues
	clients  recentValues
	line     burstLine
}

// signInNameKey reports whether a lockout key is a sign-in name given at the
// password step. The other steps key by something that is not a guessable
// list of names: a second factor and a password change by account id, a
// one-time code by its own key, a client by its address.
func signInNameKey(key string) bool {
	for _, prefix := range []string{"ip:", "mfa:", "otp:", "password-change:"} {
		if strings.HasPrefix(key, prefix) {
			return false
		}
	}
	return key != ""
}

// failed counts one failed attempt for key and writes the spray line when
// the window holds signInSprayAccounts names. It costs a failed sign-in two
// map operations; the count over the window (at most resetBurstTracked
// entries) runs only once that many names are remembered and a line is due.
func (w *signInSprayWindow) failed(key string, now time.Time) {
	isClient := strings.HasPrefix(key, "ip:")
	if !isClient && !signInNameKey(key) {
		return
	}
	w.mu.Lock()
	if isClient {
		w.clients.note(key, now)
		w.mu.Unlock()
		return
	}
	w.accounts.note(key, now)
	var accounts, clients int
	write := false
	if len(w.accounts.seen) >= signInSprayAccounts && w.line.due(now) {
		accounts = w.accounts.count(now)
		clients = w.clients.count(now)
		write = accounts >= signInSprayAccounts && w.line.claim(now)
	}
	w.mu.Unlock()
	if !write {
		return
	}
	// The failure that completes the count is recorded before its own client
	// address is (every caller records the name first), and some callers
	// record no address at all.
	if clients > 0 {
		log.Printf("SECURITY: sign-in spray: failed sign-ins for %d accounts in 15 minutes, none signed in since (%d client addresses)", accounts, clients)
		return
	}
	log.Printf("SECURITY: sign-in spray: failed sign-ins for %d accounts in 15 minutes, none signed in since", accounts)
}

// succeeded forgets a name that signed in.
func (w *signInSprayWindow) succeeded(key string) {
	if !signInNameKey(key) {
		return
	}
	w.mu.Lock()
	w.accounts.forget(key)
	w.mu.Unlock()
}

// resetBurstWindow is what one app remembers about recent password-reset
// requests. The reset table cannot answer this: it holds a row only for an
// address that has an account, and a list being walked is mostly addresses
// that do not. So the window is kept in memory, in a fixed amount of it.
type resetBurstWindow struct {
	mu        sync.Mutex
	minutes   [resetBurstMinuteSlots]resetBurstMinute
	addresses recentValues
	clients   recentValues
	line      burstLine
}

// resetBurstMinuteSlots is one slot per minute of the window and one more, so
// a slot is reused only for a minute that has left the window.
const resetBurstMinuteSlots = int(authBurstWindow/time.Minute) + 1

// resetBurstMinute is the number of requests in one clock minute.
type resetBurstMinute struct {
	minute int64 // Unix time / 60
	n      int
}

// recentValues remembers when each of at most resetBurstTracked values was
// last seen, by a per-process salted hash, so no address is kept.
type recentValues struct {
	seen map[uint64]int64 // hash -> Unix second last seen
}

var authBurstSeed = maphash.MakeSeed()

// note records that value was seen at now. With the set full, a new value
// takes the place of entries that left the window, or of the one seen longest
// ago.
func (r *recentValues) note(value string, now time.Time) {
	if r.seen == nil {
		r.seen = make(map[uint64]int64)
	}
	h := maphash.String(authBurstSeed, value)
	if _, known := r.seen[h]; !known && len(r.seen) >= resetBurstTracked {
		cutoff := now.Add(-authBurstWindow).Unix()
		var oldest uint64
		oldestAt := now.Unix() + 1
		for k, at := range r.seen {
			if at < cutoff {
				delete(r.seen, k)
			} else if at < oldestAt {
				oldest, oldestAt = k, at
			}
		}
		if len(r.seen) >= resetBurstTracked {
			delete(r.seen, oldest)
		}
	}
	r.seen[h] = now.Unix()
}

// forget drops value.
func (r *recentValues) forget(value string) {
	delete(r.seen, maphash.String(authBurstSeed, value))
}

// count is how many values were seen inside the window that ends at now.
func (r *recentValues) count(now time.Time) int {
	cutoff := now.Add(-authBurstWindow).Unix()
	n := 0
	for _, at := range r.seen {
		if at >= cutoff {
			n++
		}
	}
	return n
}

// add records one request and returns the number of requests in the window.
func (w *resetBurstWindow) add(address, client string, now time.Time) int {
	minute := now.Unix() / 60
	slot := &w.minutes[int(minute%int64(resetBurstMinuteSlots))]
	if slot.minute != minute {
		*slot = resetBurstMinute{minute: minute}
	}
	slot.n++
	w.addresses.note(address, now)
	if client != "" {
		w.clients.note(client, now)
	}
	requests := 0
	for _, m := range w.minutes {
		if m.minute > minute-int64(authBurstWindow/time.Minute) && m.minute <= minute {
			requests += m.n
		}
	}
	return requests
}

// noteResetRequest counts one password-reset request naming email, from
// clientAddr, and writes the reset-burst line when the window holds a burst.
// handleForgotPassword calls it for every request that names an address,
// before it knows whether the address has an account and before the
// per-mailbox limit, so unknown and throttled addresses count too.
//
// Addresses are counted by mailbox (mailboxRateKey), so "+tag" variants of
// one inbox are one address; clients by clientRateBucket, like the rate
// limits.
func noteResetRequest(db *sql.DB, email, clientAddr string, now time.Time) {
	if db == nil {
		return
	}
	w := &authBurstFor(db).resets
	w.mu.Lock()
	requests := w.add(mailboxRateKey(email), clientRateBucket(strings.TrimSpace(clientAddr)), now)
	var addresses, clients int
	write := false
	if requests >= resetBurstRequests && w.line.due(now) {
		addresses = w.addresses.count(now)
		clients = w.clients.count(now)
		write = addresses >= resetBurstAddresses && w.line.claim(now)
	}
	w.mu.Unlock()
	if write {
		log.Printf("SECURITY: password-reset burst: %d requests naming %d addresses in 15 minutes (%d client addresses)", requests, addresses, clients)
	}
}
