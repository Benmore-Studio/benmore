//go:build !cli

package main

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"
)

func openTodayTestDB(t *testing.T, now time.Time) *sql.DB {
	t.Helper()
	name := fmt.Sprintf("sqlite3_benmore_today_%d", time.Now().UnixNano())
	sql.Register(name, &sqlite3.SQLiteDriver{ConnectHook: func(conn *sqlite3.SQLiteConn) error {
		return registerTimeZoneFunctions(conn, func() time.Time { return now })
	}})
	db, err := sql.Open(name, filepath.Join(t.TempDir(), "today.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func todayAt(t *testing.T, db *sql.DB, zone string) (string, error) {
	t.Helper()
	var date string
	err := db.QueryRow("SELECT benmore_today(?)", zone).Scan(&date)
	return date, err
}

func TestBenmoreTodayRegisteredOnFrameworkSQLiteDriver(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite3_benmore", filepath.Join(t.TempDir(), "today.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	want := time.Now().In(location).Format("2006-01-02")
	got, err := todayAt(t, db, "America/New_York")
	if err != nil {
		t.Fatalf("benmore_today not registered on framework driver: %v", err)
	}
	if got != want {
		t.Fatalf("benmore_today(New_York) = %s, want %s", got, want)
	}
}

func TestBenmoreTodayUsesIANAZoneAcrossUTCAndDSTBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, instant, want string
	}{
		{"UTC midnight is still prior New York day", "2026-10-15T03:59:00Z", "2026-10-14"},
		{"New York local midnight", "2026-10-15T04:00:00Z", "2026-10-15"},
		{"spring DST local midnight before", "2026-03-08T04:59:00Z", "2026-03-07"},
		{"spring DST local midnight after", "2026-03-08T05:00:00Z", "2026-03-08"},
		{"spring DST day after before local midnight", "2026-03-09T03:59:00Z", "2026-03-08"},
		{"spring DST day after local midnight", "2026-03-09T04:00:00Z", "2026-03-09"},
		{"fall DST local midnight before", "2026-11-01T03:59:00Z", "2026-10-31"},
		{"fall DST local midnight after", "2026-11-01T04:00:00Z", "2026-11-01"},
		{"fall DST day after before local midnight", "2026-11-02T04:59:00Z", "2026-11-01"},
		{"fall DST day after local midnight", "2026-11-02T05:00:00Z", "2026-11-02"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			instant, err := time.Parse(time.RFC3339, tc.instant)
			if err != nil {
				t.Fatal(err)
			}
			db := openTodayTestDB(t, instant)
			got, err := todayAt(t, db, "America/New_York")
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("benmore_today at %s = %s, want %s", tc.instant, got, tc.want)
			}
		})
	}
}

func TestBenmoreTodayRejectsMissingAndInvalidZones(t *testing.T) {
	t.Parallel()
	db := openTodayTestDB(t, time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC))
	for _, zone := range []string{"", "   ", "Local", "Mars/Olympus_Mons"} {
		t.Run(fmt.Sprintf("%q", zone), func(t *testing.T) {
			if _, err := todayAt(t, db, zone); err == nil {
				t.Fatalf("benmore_today(%q) unexpectedly succeeded", zone)
			}
		})
	}
}

func TestBenmoreTodayRejectsNullZone(t *testing.T) {
	t.Parallel()
	db := openTodayTestDB(t, time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC))
	var date string
	if err := db.QueryRow("SELECT benmore_today(NULL)").Scan(&date); err == nil {
		t.Fatal("benmore_today(NULL) unexpectedly succeeded")
	}
}

func TestBenmoreLocalGivesTheZonesTimeOfDay(t *testing.T) {
	t.Parallel()
	db := openTodayTestDB(t, time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC))
	for _, tc := range []struct{ timestamp, want any }{
		{"2026-01-15 03:30:00", "2026-01-14 22:30:00"},
		{"2026-07-15 03:30:00", "2026-07-14 23:30:00"},
		{"2026-07-15T03:30:00.25Z", "2026-07-14 23:30:00"},
		{"2026-07-15T03:30:00+02:00", "2026-07-14 21:30:00"},
		{"2026-03-08 07:00:00", "2026-03-08 03:00:00"}, // the hour DST skips
		{"2026-01-15", "2026-01-14 19:00:00"},
		{"now", "2026-10-15 08:00:00"},
		{nil, nil}, {"someday", nil}, {"", nil}, {int64(1700000000), nil},
	} {
		var got any
		if err := db.QueryRow("SELECT benmore_local(?, 'America/New_York')", tc.timestamp).Scan(&got); err != nil || got != tc.want {
			t.Errorf("benmore_local(%v) = %v (%v), want %v", tc.timestamp, got, err, tc.want)
		}
	}
	for _, zone := range []any{"", "Local", "Mars/Olympus_Mons", nil} {
		var got any
		if err := db.QueryRow("SELECT benmore_local('2026-01-15', ?)", zone).Scan(&got); err == nil {
			t.Errorf("zone %v was accepted: %v", zone, got)
		}
	}
}

// Both framework drivers carry the functions: the one that serves an app and
// the one the checks compile app SQL on.
func TestAppSQLHasMathAndTimeZoneFunctions(t *testing.T) {
	t.Parallel()
	for _, driver := range []string{"sqlite3_benmore", sqliteMaintenanceDriver} {
		db, err := sql.Open(driver, ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		for expr, want := range map[string]any{
			"round(6371 * acos(sin(radians(52.52)) * sin(radians(48.86)) + cos(radians(52.52)) * cos(radians(48.86)) * cos(radians(2.35 - 13.4))))": 877.0,
			"sqrt(16)": 4.0, "sqrt('9')": 3.0, "sqrt(' 2.25 ')": 1.5, "pow(2, 10)": 1024.0, "power(2, -1)": 0.5,
			"degrees(pi())": 180.0, "round(degrees(asin(1)))": 90.0, "round(degrees(atan2(1, 1)))": 45.0, "atan(0)": 0.0, "tan(0)": 0.0,
			"sqrt(-1)": nil, "acos(2)": nil, "sqrt(NULL)": nil, "pow(2, NULL)": nil, "sqrt('abc')": nil, "sqrt('')": nil, "sqrt('0x10')": nil, "sqrt('inf')": nil, "sqrt(x'39')": nil,
			"benmore_local('2026-01-15 12:00:00', 'Asia/Tokyo')": "2026-01-15 21:00:00",
		} {
			var got any
			if err := db.QueryRow("SELECT " + expr).Scan(&got); err != nil || got != want {
				t.Errorf("%s: %s = %v (%v), want %v", driver, expr, got, err, want)
			}
		}
	}
}

func TestBenmoreUTCReadsTheZonesClock(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite3_benmore", filepath.Join(t.TempDir(), "zones.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const fails = "error"
	for _, tc := range []struct{ call, want string }{
		{"benmore_utc('2026-07-01T08:00', 'America/New_York')", "2026-07-01T12:00:00Z"},
		{"benmore_utc('2026-07-01', 'America/New_York')", "2026-07-01T04:00:00Z"},
		{"benmore_utc('2026-11-01 01:30:00', 'America/New_York')", "2026-11-01T05:30:00Z"}, // shown twice: the first
		{"benmore_utc('2026-03-08 02:30:00', 'America/New_York')", fails},                  // skipped by the clocks
		{"coalesce(benmore_utc(NULL, 'America/New_York'), 'null')", "null"},
		{"benmore_utc(benmore_local('2026-07-01T12:00:00Z', 'Asia/Kolkata'), 'Asia/Kolkata')", "2026-07-01T12:00:00Z"},
		{"benmore_utc('2026-07-01 08:00', 'Mars/Olympus_Mons')", fails},
		{"benmore_utc('2026-07-01T08:00:00Z', 'America/New_York')", fails}, // already an instant
	} {
		var got string
		if err := db.QueryRow("SELECT " + tc.call).Scan(&got); err != nil {
			got = fails
		}
		if got != tc.want {
			t.Errorf("%s = %s, want %s", tc.call, got, tc.want)
		}
	}
}
