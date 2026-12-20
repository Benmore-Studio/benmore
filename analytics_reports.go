//go:build !cli

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

type analyticsTotals struct {
	views, visitors, sessions, bounces int64
}

func (a analyticsTotals) bounceRate() float64 {
	if a.sessions == 0 {
		return 0
	}
	return 100 * float64(a.bounces) / float64(a.sessions)
}

// Older writers marked the last page of every session as a bounce.
// Check the session index across the full retained history, including
// sessions that started just before the report window.
func readAnalyticsTotals(ctx context.Context, db *sql.DB, days int) (analyticsTotals, error) {
	var a analyticsTotals
	err := db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT visitor_id), COUNT(DISTINCT session_id),
 COUNT(DISTINCT CASE WHEN is_bounce=1 AND NOT EXISTS (
 SELECT 1 FROM _benmore_analytics other WHERE other.session_id=a.session_id AND other.id<>a.id
 ) THEN session_id END)
 FROM _benmore_analytics a WHERE created_at>=datetime('now',?)`, fmt.Sprintf("-%d days", days)).Scan(&a.views, &a.visitors, &a.sessions, &a.bounces)
	return a, err
}

func analyticsVisitorCounts(ctx context.Context, db *sql.DB, days int) (int64, int64, error) {
	var first, returning int64
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE session_count=1),COUNT(*) FILTER (WHERE session_count>1)
 FROM _benmore_visitors WHERE last_seen>=datetime('now',?)`, fmt.Sprintf("-%d days", days)).Scan(&first, &returning)
	return first, returning, err
}

// Finish reading definitions before evaluating them. The app can have
// only one available database connection.
func readAnalyticsFunnels(ctx context.Context, db *sql.DB, days int) ([]map[string]any, error) {
	rows, err := db.QueryContext(ctx, "SELECT id, name, steps FROM _benmore_funnels ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	funnels := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var name, raw string
		if err := rows.Scan(&id, &name, &raw); err != nil {
			return nil, err
		}
		var steps []string
		if err := json.Unmarshal([]byte(raw), &steps); err != nil || len(steps) < 2 {
			return nil, fmt.Errorf("invalid steps for funnel %d", id)
		}
		funnels = append(funnels, map[string]any{"id": id, "name": name, "steps": steps})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, f := range funnels {
		steps, err := evaluateFunnelContext(ctx, db, f["steps"].([]string), days)
		if err != nil {
			return nil, err
		}
		f["steps"] = steps
	}
	return funnels, nil
}

// One query per funnel. Within a session the pages may be visited in any
// order, but a step counts only if every preceding page was also visited
// during the window. The per-session set keeps memory bounded.
func evaluateFunnelContext(ctx context.Context, db *sql.DB, steps []string, days int) ([]map[string]any, error) {
	paths, err := json.Marshal(steps)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT session_id,path FROM _benmore_analytics
 WHERE created_at >= datetime('now',?) AND path IN (SELECT value FROM json_each(?))
 GROUP BY session_id,path ORDER BY session_id`, fmt.Sprintf("-%d days", days), string(paths))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make([]int, len(steps))
	seen := make(map[string]bool)
	finish := func() {
		for i, path := range steps {
			if !seen[path] {
				break
			}
			counts[i]++
		}
		clear(seen)
	}
	var session string
	for rows.Next() {
		var sid, path string
		if err := rows.Scan(&sid, &path); err != nil {
			return nil, err
		}
		if sid != session {
			finish()
			session = sid
		}
		seen[path] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	finish()
	results := make([]map[string]any, len(steps))
	for i, n := range counts {
		var conversion, dropoff float64
		if counts[0] > 0 {
			conversion = 100 * float64(n) / float64(counts[0])
		}
		if i > 0 && counts[i-1] > 0 {
			dropoff = 100 * float64(counts[i-1]-n) / float64(counts[i-1])
		}
		results[i] = map[string]any{"path": steps[i], "visitors": n, "conversion": conversion, "dropoff": dropoff}
	}
	return results, nil
}
