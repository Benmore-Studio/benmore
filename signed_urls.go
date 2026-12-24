//go:build !cli

package main

import (
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// cryptoRandRead is a thin shim so the lazy fallback path in
// csrfKeyBytes can fill a buffer with crypto/rand without dragging the
// rest of the file's imports around.
func cryptoRandRead(b []byte) { _, _ = cryptorand.Read(b) }

// Signed file URLs: time-limited access to private uploaded files.
// The developer marks files as private by storing them in uploads/private/.
// The runtime serves them only via signed URLs with HMAC + expiry.
//
// Generate: GET /api/_signed_url?path=private/file.pdf&expires_in=3600
// Access:   GET /uploads/private/file.pdf?expires=TIMESTAMP&sig=HMAC
//
// Uses the same HMAC key as CSRF tokens - no extra config needed.

// signedURLKey is the HMAC key for URL signing. Lazily derived from
// serverSecret on first use so callers that fire before
// RegisterSignedURLRoutes still get a secret-keyed MAC, never a key a
// reader of the source could know.
var (
	signedURLKey   []byte
	signedURLKeyMu sync.Mutex
)

// oauthMaxSignedURLTTL is the hard ceiling on how long any minted signed URL
// (local-disk HMAC or CloudFront RSA-SHA1) stays valid. Signed URLs are bearer
// links with no per-request authz, so the TTL is the replay window if the link
// leaks - kept deliberately short.
const oauthMaxSignedURLTTL = 6 * time.Hour

// GenerateSignedURL creates a time-limited signed URL for a file path.
func GenerateSignedURL(host, filePath string, expiresIn time.Duration) string {
	expires := time.Now().Add(expiresIn).Unix()
	sig := computeURLSignature(host, filePath, expires)
	u := &url.URL{Path: "/uploads/" + filePath}
	return fmt.Sprintf("%s?expires=%d&sig=%s", u.EscapedPath(), expires, sig)
}

func computeURLSignature(host, path string, expires int64) string {
	mac := hmac.New(sha256.New, csrfKeyBytes())
	mac.Write([]byte(fmt.Sprintf("upload:v2:%s\n%s\n%d", strings.ToLower(host), path, expires)))
	return hex.EncodeToString(mac.Sum(nil))
}

// csrfKeyBytes returns the HMAC key used for signed URLs. It must be
// unguessable to attackers, so we derive it from serverSecret rather than
// ever returning a static literal.
func csrfKeyBytes() []byte {
	signedURLKeyMu.Lock()
	defer signedURLKeyMu.Unlock()
	if signedURLKey != nil {
		return signedURLKey
	}
	if serverSecret == "" {
		// serverSecret isn't initialized yet. Return an ephemeral key but DO
		// NOT cache it: a later call (once serverSecret is set) must derive and
		// cache the REAL key. A cached ephemeral key would keep signing apart
		// from the real secret for the life of the process, so signed URLs
		// would not validate across instances or after a restart. Anything
		// signed in this pre-init window won't validate later - by design
		// (don't sign here).
		b := make([]byte, 32)
		cryptoRandRead(b)
		return b
	}
	h := hmac.New(sha256.New, []byte(serverSecret))
	h.Write([]byte("signed-url-key"))
	signedURLKey = h.Sum(nil)
	return signedURLKey
}

// ValidateSignedURL checks the HMAC signature and expiry on a file request.
func ValidateSignedURL(path string, r *http.Request) bool {
	expiresStr := r.URL.Query().Get("expires")
	sig := r.URL.Query().Get("sig")

	if expiresStr == "" || sig == "" {
		return false
	}

	expires, err := strconv.ParseInt(expiresStr, 10, 64)
	if err != nil {
		return false
	}

	// Check expiry
	if time.Now().Unix() > expires {
		return false
	}

	// Check signature
	expected := computeURLSignature(r.Host, path, expires)
	return hmac.Equal([]byte(sig), []byte(expected))
}

// RegisterSignedURLRoutes adds the signed URL generation endpoint
// and protects /uploads/private/ with signature verification.
func RegisterSignedURLRoutes(mux appRouteRegistrar, app *App) {
	// Derive signing key from the per-process server secret.
	// NOT from app.Dir (predictable) or a static string. csrfKeyBytes
	// also lazily derives this on first call, so we're idempotent
	// regardless of route registration order.
	if serverSecret != "" {
		h := hmac.New(sha256.New, []byte(serverSecret))
		h.Write([]byte("signed-url-key"))
		signedURLKeyMu.Lock()
		signedURLKey = h.Sum(nil)
		signedURLKeyMu.Unlock()
	}

	registerSignedURLRoutes(mux, app)
}

func registerSignedURLRoutes(mux appRouteRegistrar, app *App) {
	// GET /api/_signed_url - generate a signed URL for a private file
	mux.HandleFunc("GET /api/_signed_url", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}

		path := r.URL.Query().Get("path")
		if path == "" {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "path required"})
			return
		}
		// Connector artifacts have no generic bearer link: their own route
		// rechecks the owner, tenant, role and scopes on every read.
		if appMCPArtifactStorageReference(path) {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "connector artifacts are only downloadable from /api/_mcp/artifacts/{id}"})
			return
		}

		// Default 1 hour, or mediaPlaybackSignTTL for audio/video so a
		// <video src> keeps playing past the hour (signedLinkTTL). The
		// default is for a request that names no lifetime. One that names a
		// lifetime gets that lifetime (capped below) or a refusal, never the
		// default: `expires_in=30s` read as "no value" would mint a link
		// that lives 120 times longer than asked.
		var requested time.Duration
		if ei := r.URL.Query().Get("expires_in"); ei != "" {
			d, err := requestedSignedLinkLifetime(ei)
			if err != nil {
				httpJSON(w, http.StatusBadRequest, withRefusalDocs(map[string]any{
					"error": "expires_in must be " + signedLinkLifetimeForms + "; leave it out for the default lifetime",
					"code":  "invalid_expires_in",
				}, "invalid_expires_in"))
				return
			}
			requested = d
		}
		expiresIn := signedLinkTTL(path, requested, time.Hour)

		// Clamp the lifetime to the ceiling. A signed URL is a BEARER
		// credential: once minted it grants access to the private object for its
		// whole TTL to anyone who holds the link (it lands in logs, referrers,
		// browser history, shared screenshots). The CloudFront variant is a
		// canned-policy signature (media_cdn.go signCloudFrontURL): it carries
		// an expiry and no other condition, so the lifetime is what bounds a
		// link. 6h keeps legitimate share/download flows working. Callers that
		// need shorter pass expires_in; nothing can exceed this cap.
		if expiresIn > oauthMaxSignedURLTTL {
			expiresIn = oauthMaxSignedURLTTL
		}

		// CDN-aware: when the platform media CDN is configured and `path`
		// resolves to a CDN object, return a CloudFront URL directly - SIGNED
		// for private files, plain for public. The APP-HOST
		// `/uploads/private/...` HMAC URL below is validated by
		// SignedUploadMiddleware for LOCAL-disk files only, so this branch is
		// what makes bm.signedUrl work for CDN-hosted private uploads.
		// cdnURLForServe clamps the key's <vis>/<app>/ prefix to THIS app, so
		// one app can't sign another's file. Mirrors execStepServeFile.
		if cfg := getPlatformMedia(); cfg != nil {
			if cdnURL, isPrivate, ok := cdnURLForServe(app, path, cfg); ok {
				if !isPrivate {
					// Public CDN file - no signature needed, no authorization
					// beyond the session check above.
					httpJSON(w, http.StatusOK, map[string]any{"url": cdnURL, "path": cdnURL, "expires_in": 0})
					return
				}
				// PRIVATE file: minting a signed URL is an AUTHORIZATION
				// decision, and a bare session is not enough - that would let
				// any authed user sign any private file in the app. The caller
				// must name the RECORD that owns the file; we then run the FULL
				// read-authorization for that record (access mode incl.
				// role:/perm:, RBAC scope union, group + owner + ACL + tenant-
				// scoped grants, admin bypass) - identical to GET /api/<t>/<id>
				// - and confirm the record actually references this file. So a
				// signed URL is issued only to someone who could read the row
				// the file belongs to, honoring the whole RBAC model.
				if why := privateMediaRecordRefusal(r, app, session, path, cfg); why != "" {
					httpJSON(w, http.StatusForbidden, map[string]any{"error": why})
					return
				}
				signed, err := signPrivateMediaURL(app, cfg, cdnURL, expiresIn)
				if err != nil {
					serverErrorJSON(w, r, app, "_signed_url", err, "media signing unavailable")
					return
				}
				httpJSON(w, http.StatusOK, map[string]any{"url": signed, "path": signed, "expires_in": int(expiresIn.Seconds())})
				return
			}
		}

		// Local-disk fallback: HMAC-signed app-host URL (SignedUploadMiddleware
		// validates it). Used off-platform / for files still on local disk.
		//
		// Normalize `path` to the logical form UNDER uploads/ ("private/x.pdf")
		// ONCE, up front. The same file is spelled three ways by callers -
		// "private/x.pdf" (the canonical form GenerateSignedURL re-prefixes with
		// /uploads/), "/uploads/private/x.pdf" (exactly what /api/_upload returns
		// and bm.signedUrl forwards as file_url), and "uploads/private/x.pdf" -
		// and all three must (a) hit the private-file authorization gate and
		// (b) mint a URL that actually validates at serve time. The gate
		// (isPrivateUploadPath) matches the "uploads/private/…" form and
		// GenerateSignedURL adds "/uploads/" itself, so neither reads the RAW
		// query value: both work from the normalized form, and every spelling
		// mints a valid, authorized URL.
		localRel := uploadRelPath(path)
		if localRel == "" || !filepath.IsLocal(localRel) || filepath.ToSlash(filepath.Clean(localRel)) != localRel || strings.ContainsAny(localRel, "\\\x00") {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid upload path"})
			return
		}
		// An alias must never obtain a less restrictive signature than its
		// resolved source. Local signed paths are canonical, without symlinks.
		// Nor is another spelling of a stored name: a disk that folds letter
		// case resolves it to the same file, past the private folder's name
		// and the uploader record, which are matched on the spelling given.
		if !localUploadStoredAs(app.Dir, "uploads/"+localRel) {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "use the canonical upload path"})
			return
		}
		root := filepath.Join(app.Dir, "uploads")
		if resolved, ok := resolveServableFile(root, filepath.Join(root, localRel)); ok {
			realRoot, err := filepath.EvalSymlinks(root)
			if err != nil {
				httpJSON(w, 400, map[string]any{"error": "invalid upload path"})
				return
			}
			realRoot, err = filepath.Abs(realRoot)
			if err != nil || filepath.Join(realRoot, localRel) != resolved {
				httpJSON(w, http.StatusBadRequest, map[string]any{"error": "use the canonical upload path"})
				return
			}
		}
		if isPrivateUploadPath("uploads/" + localRel) {
			rt := strings.TrimSpace(r.URL.Query().Get("record_table"))
			rid := strings.TrimSpace(r.URL.Query().Get("record_id"))
			if rt == "" || rid == "" {
				httpJSON(w, http.StatusForbidden, map[string]any{
					"error": "signing a private file requires its owning record: pass record_table + record_id (bm.signedUrl(path, {record:{table,id}})). The signature is authorized against that record's access policy.",
				})
				return
			}
			if !authorizeRecordReadForSigning(r, app, rt, rid) {
				httpJSON(w, http.StatusForbidden, map[string]any{"error": "not authorized to read the record that owns this file"})
				return
			}
			if !recordReferencesLocalFile(app, rt, rid, localRel) {
				httpJSON(w, http.StatusForbidden, map[string]any{"error": "record_table/record_id does not reference this file"})
				return
			}
			if !privateUploadVouched(app, session, rt, rid, localRel) {
				httpJSON(w, http.StatusForbidden, map[string]any{"error": "this record does not own the file: it was uploaded by someone the record doesn't belong to"})
				return
			}
		}
		signedURL := GenerateSignedURL(r.Host, localRel, expiresIn)
		fullURL := fmt.Sprintf("%s://%s%s", protoOf(r), r.Host, signedURL)

		httpJSON(w, http.StatusOK, map[string]any{
			"url":        fullURL,
			"path":       signedURL,
			"expires_in": int(expiresIn.Seconds()),
		})
	})
}

// privateMediaRecordRefusal is the authorization of a request for a private
// media-CDN file: record_table and record_id name a row the caller may read,
// that row references the file, and it vouches for the uploader. It returns
// "" when the file may be read, else why not.
func privateMediaRecordRefusal(r *http.Request, app *App, session *Session, path string, cfg *PlatformMediaConfig) string {
	rt := strings.TrimSpace(r.URL.Query().Get("record_table"))
	rid := strings.TrimSpace(r.URL.Query().Get("record_id"))
	if rt == "" || rid == "" {
		return "signing a private file requires its owning record: pass record_table + record_id (bm.signedUrl(path, {record:{table,id}})). The signature is authorized against that record's access policy - roles, perms, scopes, group/owner/ACL - not just a logged-in session."
	}
	if !authorizeRecordReadForSigning(r, app, rt, rid) {
		return "not authorized to read the record that owns this file"
	}
	if !recordReferencesFile(app, rt, rid, path, cfg) {
		return "record_table/record_id does not reference this file"
	}
	if !privateUploadVouched(app, session, rt, rid, privateUploadKey(app, path)) {
		return "this record does not own the file: it was uploaded by someone the record doesn't belong to"
	}
	return ""
}

// authorizeRecordReadForSigning reports whether the request's session may READ
// table/id under the FULL access model - the same decision GET /api/<table>/<id>
// makes: access mode (anon / authed / role:a,b / perm:res.act / admin / group /
// owner), RBAC scope union (checkScope), and per-row group/owner/ACL visibility
// (canAccessRow, admin bypass). No HTTP writes. Used to gate private-file
// signing so the signature inherits the owning record's access policy.
func authorizeRecordReadForSigning(r *http.Request, app *App, table, id string) bool {
	if app == nil || !safeIdent(table) || !appHasTable(app, table) {
		return false
	}
	hasUID := hasColumn(app, table, "user_id")
	hasGroupKey := app.Group != nil && app.Group.Key != "" && hasColumn(app, table, app.Group.Key)
	mode := app.Access.ModeFor(table, OpRead, hasUID, hasGroupKey)
	if mode == "off" {
		return false
	}
	session := getSession(app, r)
	if mode != "anon" && session == nil {
		return false
	}
	// Access-mode gate (role:/perm:/admin/group/owner/authed/everyone).
	if !tableModeAllowed(app, table, OpRead, mode, session, 0) {
		return false
	}
	// RBAC scope union (role → scopes, inheritance).
	if session != nil {
		if err := checkScope(session, table, "read"); err != nil {
			return false
		}
	}
	// Broadly-readable modes: the row is in scope by policy, as long as it
	// is a live row. A soft-deleted record is hidden from every read, so it
	// can't authorize its files either (canAccessRow checks the same below).
	if mode == "anon" || mode == "everyone" {
		q := "SELECT 1 FROM " + quoteIdent(table) + " WHERE id = ?"
		if hasColumn(app, table, "deleted_at") {
			q += " AND deleted_at IS NULL"
		}
		var live int
		return app.DB.QueryRow(q, id).Scan(&live) == nil
	}
	// Per-row: group / owner / explicit ACL grant / admin bypass.
	return canAccessRow(app, table, id, session)
}

// recordReferencesFile confirms the named row actually references `path` in one
// of its columns - so a caller can't pair a record they CAN read with another
// file's path. Compares canonical CDN forms (handles both the full CDN URL and
// the logical /uploads/... path). The read here is post-authorization, so an
// unscoped SELECT of the already-authorized row is fine.
func recordReferencesFile(app *App, table, id, path string, cfg *PlatformMediaConfig) bool {
	wantURL, _, ok := cdnURLForServe(app, path, cfg)
	if !ok {
		return false
	}
	rows, err := queryNativeRowsWith(app.DB, app, table, "SELECT * FROM "+quoteIdent(table)+" WHERE id = ?", id)
	if err != nil || len(rows) == 0 {
		return false
	}
	for _, v := range rows[0] {
		for _, s := range storedFileReferences(v) {
			if gotURL, _, ok := cdnURLForServe(app, s, cfg); ok && gotURL == wantURL {
				return true
			}
		}
	}
	return false
}

// maxStoredFileReferences bounds the JSON list of references one column may
// hold; a longer list names no file.
const maxStoredFileReferences = 1000

// storedFileReferences lists the file references a column value holds: the
// whole text, and, when the text is a JSON array, each of its string
// elements. Every check that asks whether a row names a file reads the column
// through this, and compares each reference whole: a reference inside a longer
// text, a comma-separated list or a nested value names nothing. Whose file it
// is stays a separate question (uploadVouchedIn), so a list holding another
// user's reference vouches for nothing.
func storedFileReferences(v any) []string {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil
	}
	refs := []string{s}
	if text := strings.TrimSpace(s); strings.HasPrefix(text, "[") {
		var list []any
		if json.Unmarshal([]byte(text), &list) != nil || len(list) > maxStoredFileReferences {
			return refs
		}
		for _, item := range list {
			if ref, ok := item.(string); ok && ref != "" {
				refs = append(refs, ref)
			}
		}
	}
	return refs
}

// uploadRelPath normalizes a signed-URL `path` argument to the logical path
// UNDER uploads/ - stripping an optional leading "/" and a leading "uploads/"
// segment - so "private/x.pdf", "/uploads/private/x.pdf" and
// "uploads/private/x.pdf" all collapse to "private/x.pdf". Used so the
// private-file authorization gate (isPrivateUploadPath), the record-reference
// check, and the minted HMAC signature all agree regardless of how the caller
// spelled the path - see RegisterSignedURLRoutes' local-disk branch.
func uploadRelPath(p string) string {
	p = strings.TrimPrefix(p, "/")
	p = strings.TrimPrefix(p, "uploads/")
	return strings.TrimPrefix(p, "/")
}

// recordReferencesLocalFile is recordReferencesFile for local-disk paths:
// confirms the row references `path` in some column. Both the target and each
// stored column value are normalized via uploadRelPath so a record that stored
// the file as "/uploads/private/x.pdf" (what /api/_upload returns) still
// matches a caller-supplied "private/x.pdf" (and vice-versa) - the two spell
// the same logical file differently, and comparing them raw would fail a
// legitimate authorized sign.
func recordReferencesLocalFile(app *App, table, id, path string) bool {
	want := uploadRelPath(path)
	rows, err := queryNativeRowsWith(app.DB, app, table, "SELECT * FROM "+quoteIdent(table)+" WHERE id = ?", id)
	if err != nil || len(rows) == 0 {
		return false
	}
	for _, v := range rows[0] {
		for _, s := range storedFileReferences(v) {
			if uploadRelPath(s) == want {
				return true
			}
		}
	}
	return false
}

func appHasTable(app *App, name string) bool {
	for _, t := range app.Tables {
		if t.Name == name {
			return true
		}
	}
	return false
}
