//go:build !cli

package main

import (
	"context"
	"database/sql"
	"net/http"
)

// Session lookups for a request run under that request's context.
//
// Cancellation stops the database query and the wait for a connection.
// This keeps abandoned requests from consuming the pool under load.
//
// A lookup whose context ended answers "no session", never a partial one: the
// loader folds a failed role or admin-grant read into "no such role", so a
// session read half way through a cancellation would carry less authority
// than the account holds. A request whose context has ended is answered by
// nobody, so refusing it costs nothing.

// ctxQuerier runs db's reads and writes under ctx. It satisfies
// mutationQuerier, rowQuerier and sqlExecutor. Reads go to db's read pool
// (db_read_pool.go), so a session lookup never waits for a connection behind
// writers queued for the write lock; writes go to db.
type ctxQuerier struct {
	ctx  context.Context
	db   *sql.DB
	read *sql.DB
}

func newCtxQuerier(ctx context.Context, db *sql.DB) ctxQuerier {
	return ctxQuerier{ctx: ctx, db: db, read: readPoolFor(db)}
}

func (q ctxQuerier) Query(query string, args ...any) (*sql.Rows, error) {
	return q.read.QueryContext(q.ctx, query, args...)
}

func (q ctxQuerier) QueryRow(query string, args ...any) *sql.Row {
	return q.read.QueryRowContext(q.ctx, query, args...)
}

func (q ctxQuerier) Exec(query string, args ...any) (sql.Result, error) {
	return q.db.ExecContext(q.ctx, query, args...)
}

// sessionLookupEnded answers no session for a request whose context ended
// during its session lookup, and records why in the request's log row
// (noteServerError: a cancelled request is no server fault and gets no
// journal line), so the row does not read as an ordinary 401.
func sessionLookupEnded(r *http.Request) *Session {
	if err := r.Context().Err(); err != nil {
		noteServerError(r, "session", err)
	}
	return nil
}

// sessionTenantUndecided answers no session for a request whose tenant reads
// failed: the membership behind the session's tenant could be neither
// confirmed nor ruled out. Nothing is written on that path. A request that
// ended is recorded like any other ended lookup; any other failure (a busy
// or closing database) is a server error with a journal line.
func sessionTenantUndecided(r *http.Request, err error) *Session {
	if r.Context().Err() != nil {
		return sessionLookupEnded(r)
	}
	noteServerError(r, "session tenant", err)
	return nil
}

// requestContext is r's context, or the background context for no request.
func requestContext(r *http.Request) context.Context {
	if r == nil {
		return context.Background()
	}
	return r.Context()
}
