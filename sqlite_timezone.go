//go:build !cli

package main

import (
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"

	sqlite3 "github.com/mattn/go-sqlite3"
)

// registerTimeZoneFunctions gives app SQL the calendar of an explicitly
// selected IANA time zone: benmore_today(zone), the server's current date
// there, benmore_local(timestamp, zone), a stored instant's local date and time,
// and benmore_utc(local, zone), the way back. None is registered as
// deterministic: a time zone's rules change with the zone data, so SQLite must
// not keep a result in an index.
func registerTimeZoneFunctions(conn *sqlite3.SQLiteConn, now func() time.Time) error {
	if err := conn.RegisterFunc("benmore_today", func(timezone string) (string, error) {
		location, err := sqlTimeZone("benmore_today", timezone)
		if err != nil {
			return "", err
		}
		return now().In(location).Format("2006-01-02"), nil
	}, false); err != nil {
		return err
	}
	if err := conn.RegisterFunc("benmore_local", func(timestamp any, timezone string) (any, error) {
		location, err := sqlTimeZone("benmore_local", timezone)
		if err != nil {
			return nil, err
		}
		text, _ := timestamp.(string)
		instant, ok := now(), strings.EqualFold(text, "now")
		if !ok {
			// A text without a zone is UTC, as SQLite stores it.
			instant, ok = parseUpdateTimestamp(text)
		}
		if !ok {
			return nil, nil // no date, no local time: what datetime() answers
		}
		return instant.In(location).Format("2006-01-02 15:04:05"), nil
	}, false); err != nil {
		return err
	}
	return conn.RegisterFunc("benmore_utc", func(local any, timezone string) (any, error) {
		location, err := sqlTimeZone("benmore_utc", timezone)
		if err != nil {
			return nil, err
		}
		text, ok := local.(string)
		if !ok {
			return nil, nil
		}
		utc, err := sqlUTCTime(strings.TrimSpace(text), location)
		if err != nil {
			return nil, fmt.Errorf("benmore_utc: %w", err)
		}
		return utc, nil
	}, false)
}

func sqlTimeZone(function, name string) (*time.Location, error) {
	zone := strings.TrimSpace(name)
	if zone == "" || zone == "Local" {
		return nil, fmt.Errorf("%s requires an IANA time zone", function)
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		return nil, fmt.Errorf("%s invalid time zone %q", function, zone)
	}
	return location, nil
}

// wallClockLayouts are the local times benmore_utc reads; Go
// accepts a fraction of a second after any of them.
var wallClockLayouts = []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"}

func parseWallClock(text string, location *time.Location) (time.Time, bool) {
	for _, layout := range wallClockLayouts {
		if t, err := time.ParseInLocation(layout, text, location); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// sqlUTCTime is the instant at which the zone's clocks show a time. A time the
// clocks skip is an error; one they show twice is the first of the two.
func sqlUTCTime(text string, location *time.Location) (string, error) {
	const clock = "2006-01-02T15:04:05"
	written, ok := parseWallClock(text, time.UTC)
	if !ok {
		return "", fmt.Errorf("%q is not a local time (YYYY-MM-DD HH:MM:SS, with no Z or offset)", text)
	}
	t, _ := parseWallClock(text, location)
	if t.Format(clock) != written.Format(clock) {
		return "", fmt.Errorf("%s does not exist in %s: the clocks skip it", text, location)
	}
	if start, _ := t.ZoneBounds(); !start.IsZero() {
		_, before := start.Add(-time.Second).Zone()
		if first := written.Add(-time.Duration(before) * time.Second).In(location); first.Before(t) && first.Format(clock) == written.Format(clock) {
			t = first
		}
	}
	return t.UTC().Format(time.RFC3339), nil
}
