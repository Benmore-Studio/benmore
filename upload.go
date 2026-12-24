//go:build !cli

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"mime/multipart"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxUploadSize = 50 << 20 // 50MB default max

// uploadBodyOverhead is headroom for multipart framing and small form fields
// (_csrf, kind) on top of the per-file cap, so a file of exactly
// maxUploadSize still fits.
const uploadBodyOverhead = 1 << 20

// limitUploadBody caps a single-file upload request body and parses it before
// any other form access. The CSRF check and FormValue parse the multipart
// body on first use, so a cap installed after them (as in HandleFileUpload)
// would never apply: file parts would spill to temporary disk in full before
// the per-file size check runs. Writes 413 and returns false when the body is
// over the cap; a malformed body is left to the existing handling.
//
// The body can take minutes to arrive, so session (nil for an app without
// sign-in) is checked again once it has: a file is not stored for an account
// by a session that ended meanwhile.
//
// It also takes one of the process's upload slots, charged to the client
// (uploadClientKey; 503 + Retry-After when none frees up), and parses with a
// small in-memory threshold, so file parts spill to temporary files instead
// of RAM. The caller must call release when the request is done; release
// also removes the temporary files.
func limitUploadBody(w http.ResponseWriter, r *http.Request, app *App, session *Session) (release func(), ok bool) {
	releaseSlot, ok := acquireUploadSlot(w, r, uploadClientKey(app, r))
	if !ok {
		return nil, false
	}
	release = func() {
		removeMultipartTemp(r)
		releaseSlot()
	}
	// A 50 MB file does not arrive within the server's 15 s read deadline on
	// an ordinary connection. Extended only once the request holds a slot,
	// so slow bodies cannot outnumber the slots.
	extendBulkBodyDeadlines(w)
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize+uploadBodyOverhead)
	if err := r.ParseMultipartForm(uploadMemoryThreshold); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			release()
			httpJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": fmt.Sprintf("file too large (max %dMB)", maxUploadSize/(1<<20))})
			return nil, false
		}
		if answerUploadSpillFailure(w, r, app, err) {
			release()
			return nil, false
		}
	}
	if session != nil && refuseEndedCredential(w, r, app, app.DB, session) {
		release()
		return nil, false
	}
	return release, true
}

// answerUploadSpillFailure answers a multipart body the server could not
// write to its temporary files, and reports whether it did. That is the
// server's fault, not a malformed body, so a client may send it again.
func answerUploadSpillFailure(w http.ResponseWriter, r *http.Request, app *App, err error) bool {
	var disk *fs.PathError
	if !errors.As(err, &disk) {
		return false
	}
	serverErrorJSON(w, r, app, "upload", err, "could not receive the file")
	return true
}

// StorageBackend is the interface for file storage.
// Default: local disk. Apps can configure S3-compatible storage via env vars.
type StorageBackend interface {
	Save(path string, data io.Reader) (publicURL string, err error)
	Delete(path string) error
}

// metaSaver is implemented by backends that can store Content-Type +
// Content-Disposition object metadata (S3 / CDN). HandleFileUpload prefers it.
type metaSaver interface {
	SaveWithMeta(path string, data io.Reader, contentType, disposition string) (publicURL string, err error)
}

// storageBackend is the active storage backend, set on startup.
var storageBackend StorageBackend

// InitStorage sets up the storage backend based on env vars.
// If S3_BUCKET is set, uses S3-compatible storage. Otherwise local disk.
func InitStorage(appDir string) {
	bucket := GetEnv(appDir, "S3_BUCKET")
	if bucket != "" {
		storageBackend = &S3Storage{
			Bucket:   bucket,
			Region:   GetEnv(appDir, "S3_REGION"),
			Endpoint: GetEnv(appDir, "S3_ENDPOINT"),
			Key:      GetEnv(appDir, "S3_KEY"),
			Secret:   GetEnv(appDir, "S3_SECRET"),
		}
	} else {
		storageBackend = &LocalStorage{Dir: appDir}
	}
}

// LocalStorage saves files to the app's uploads/ directory.
type LocalStorage struct {
	Dir string
}

func (ls *LocalStorage) Save(path string, data io.Reader) (string, error) {
	fullPath := filepath.Join(ls.Dir, path)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
		return "", err
	}
	f, err := openNoFollow(fullPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return "", err
	}
	if _, err := io.Copy(f, data); err != nil {
		return "", err
	}
	return "/" + path, nil
}

func (ls *LocalStorage) Delete(path string) error {
	base, err := filepath.Abs(ls.Dir)
	if err != nil {
		return err
	}
	full, err := filepath.Abs(filepath.Join(base, path))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(base, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("delete upload: path escapes storage root")
	}
	current := base
	for _, part := range strings.Split(filepath.Dir(rel), string(os.PathSeparator)) {
		if part == "." || part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if os.IsNotExist(statErr) {
			return nil
		}
		if statErr != nil {
			return statErr
		}
		if !info.IsDir() {
			return fmt.Errorf("delete upload: storage path has non-directory parent")
		}
	}
	err = os.Remove(full)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// S3Storage saves files to an S3-compatible bucket (AWS, Cloudflare R2, MinIO, etc.).
type S3Storage struct {
	Bucket   string
	Region   string
	Endpoint string // custom endpoint for R2/MinIO
	Key      string
	Secret   string
	// Token is the session token of temporary credentials (an STS session
	// scoped to one prefix, for example); empty for a long-lived key.
	Token string
}

func (s3 *S3Storage) objectURL(path string) string {
	endpoint := s3.Endpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://s3.%s.amazonaws.com", s3.Region)
	}
	return fmt.Sprintf("%s/%s/%s", endpoint, s3.Bucket, path)
}

func (s3 *S3Storage) Save(path string, data io.Reader) (string, error) {
	return s3.SaveWithMeta(path, data, "", "")
}

// SaveWithMeta PUTs to an explicit object key with optional Content-Type and
// Content-Disposition (stored as object metadata; S3 honors standard headers
// even when unsigned). contentType "" → application/octet-stream;
// disposition "" → omitted (inline).
func (s3 *S3Storage) SaveWithMeta(path string, data io.Reader, contentType, disposition string) (string, error) {
	if privateBucketUpload(path) {
		return "", errPrivateBucketUpload
	}
	size, openBody, err := uploadBodyWithSize(data)
	if err != nil {
		return "", err
	}
	// A caller may already be past EOF: the upload is then an empty body,
	// sent without rewinding it. The broker's shared reader factory stays
	// as it is.
	size = max(size, 0)
	var hashBody io.Reader
	if _, ok := data.(interface {
		io.ReaderAt
		io.Seeker
	}); ok {
		// Consume the original cursor as io.ReadAll would, even when HTTP later
		// fails. Transmission/replay uses independent readers over exactly
		// the same range, and never closes the caller's file.
		hashBody = io.LimitReader(data, size)
	} else if hashBody, err = openBody(); err != nil {
		return "", err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, hashBody)
	if err != nil {
		return "", err
	}
	if n != size {
		return "", io.ErrUnexpectedEOF
	}
	payloadHash := hex.EncodeToString(hash.Sum(nil))

	awsNative := s3.Endpoint == "" || strings.Contains(s3.Endpoint, "amazonaws.com")
	url := s3.objectURL(path)

	req, err := http.NewRequest("PUT", url, http.NoBody)
	if err != nil {
		return "", err
	}
	if size > 0 {
		req.GetBody = func() (io.ReadCloser, error) {
			body, err := openBody()
			if err != nil {
				return nil, err
			}
			return io.NopCloser(body), nil
		}
		if req.Body, err = req.GetBody(); err != nil {
			return "", err
		}
		req.ContentLength = size
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	req.Header.Set("Content-Type", contentType)
	if disposition != "" {
		req.Header.Set("Content-Disposition", disposition)
	}
	// Cache-Control as S3 object metadata, scoped to the CDN media key
	// convention (public/… vs private/…). Public media is content-hash-named
	// → immutable, cache forever (kills the revalidation / cold-origin-fetch
	// latency). Private → no-store (never cache a signed object). Other keys
	// (e.g. backups) are left untouched. Sent unsigned like Content-Type/
	// Disposition above - S3 stores standard metadata headers without them
	// being in the sigv4 SignedHeaders set.
	if strings.HasPrefix(path, "public/") {
		req.Header.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else if strings.HasPrefix(path, "private/") {
		req.Header.Set("Cache-Control", "no-store")
	}
	key, secret, token := s3.resolveCreds()
	if key != "" {
		if awsNative {
			if token != "" {
				req.Header.Set("X-Amz-Security-Token", token)
			}
			signAWSv4PayloadHash(req, payloadHash, key, secret, s3.Region, "s3")
		} else {
			// DO Spaces / R2 / MinIO accept basic auth as a fallback
			// (temporary credentials still carry their session token).
			if token != "" {
				req.Header.Set("X-Amz-Security-Token", token)
			}
			req.SetBasicAuth(key, secret)
		}
	}

	client := s3HTTPClient(30 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("S3 upload failed: %d: %s", resp.StatusCode, string(respBody))
	}

	return url, nil
}

// signAWSv4 adds AWS Signature V4 headers to an outbound request.
// Stdlib-only - no AWS SDK. Standard recipe from the AWS docs:
// https://docs.aws.amazon.com/general/latest/gr/sigv4_signing.html
func signAWSv4(req *http.Request, body []byte, key, secret, region, service string) {
	signAWSv4PayloadHash(req, sha256Hex(body), key, secret, region, service)
}

// signAWSv4PayloadHash also supports file uploads without materializing the
// payload in memory. The digest is computed over the exact transmitted range.
func signAWSv4PayloadHash(req *http.Request, payloadHash, key, secret, region, service string) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("Host", req.URL.Host)

	// Canonical headers (sorted, lowercased). When the caller supplied
	// an X-Amz-Security-Token (i.e. we're using temporary IMDS-fetched
	// credentials) include it in the signed set - otherwise AWS rejects
	// the request with a "SignatureDoesNotMatch" since the token would
	// be present but unsigned.
	securityToken := req.Header.Get("X-Amz-Security-Token")
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		req.URL.Host, payloadHash, amzDate)
	if securityToken != "" {
		signedHeaders += ";x-amz-security-token"
		canonicalHeaders += "x-amz-security-token:" + securityToken + "\n"
	}

	canonicalRequest := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		key, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", auth)
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func (s3 *S3Storage) Delete(path string) error {
	awsNative := s3.Endpoint == "" || strings.Contains(s3.Endpoint, "amazonaws.com")
	url := s3.objectURL(path)

	req, err := http.NewRequest("DELETE", url, nil)
	if err != nil {
		return err
	}
	key, secret, token := s3.resolveCreds()
	if key != "" {
		if awsNative {
			if token != "" {
				req.Header.Set("X-Amz-Security-Token", token)
			}
			signAWSv4(req, nil, key, secret, s3.Region, "s3")
		} else {
			if token != "" {
				req.Header.Set("X-Amz-Security-Token", token)
			}
			req.SetBasicAuth(key, secret)
		}
	}

	client := s3HTTPClient(10 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if (resp.StatusCode >= 200 && resp.StatusCode < 300) || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("S3 delete failed: %d: %s", resp.StatusCode, string(body))
}

// S3Object is one entry returned by S3Storage.List.
type S3Object struct {
	Key          string
	Size         int64
	LastModified string
}

// Fetch GETs an object and returns the live response for streaming. Caller
// MUST close resp.Body. Used by the backups download proxy.
func (s3 *S3Storage) Fetch(path string) (*http.Response, error) {
	return s3.FetchContext(context.Background(), path)
}

// FetchContext reads one object from the configured S3-compatible backend.
// Redirects are refused so private object reads cannot leave the configured
// endpoint or forward an authenticated request to another origin.
func (s3 *S3Storage) FetchContext(ctx context.Context, path string) (*http.Response, error) {
	if ctx == nil || path == "" || strings.ContainsAny(path, "\\\x00?#%") {
		return nil, errors.New("S3 fetch path is invalid")
	}
	endpoint := s3.Endpoint
	awsNative := endpoint == "" || strings.Contains(endpoint, "amazonaws.com")
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://s3.%s.amazonaws.com", s3.Region)
	}
	reqURL := fmt.Sprintf("%s/%s/%s", endpoint, s3.Bucket, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	key, secret, token := s3.resolveCreds()
	if key != "" {
		if awsNative {
			if token != "" {
				req.Header.Set("X-Amz-Security-Token", token)
			}
			signAWSv4(req, nil, key, secret, s3.Region, "s3")
		} else {
			if token != "" {
				req.Header.Set("X-Amz-Security-Token", token)
			}
			req.SetBasicAuth(key, secret)
		}
	}
	client := s3HTTPClient(60 * time.Second)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("S3 fetch failed: 404: %w", os.ErrNotExist)
		}
		return nil, fmt.Errorf("S3 fetch failed: %d: %s", resp.StatusCode, string(b))
	}
	return resp, nil
}

// storageBackendForApp is the single backend precedence used by upload and
// delete: explicit per-app S3, managed CDN, then local disk. Nil preserves the
// global single-app fallback used by legacy callers.
func storageBackendForApp(app *App) StorageBackend {
	if app == nil {
		return storageBackend
	}
	if bucket := GetEnv(app.Dir, "S3_BUCKET"); bucket != "" {
		return &S3Storage{
			Bucket:   bucket,
			Region:   GetEnv(app.Dir, "S3_REGION"),
			Endpoint: GetEnv(app.Dir, "S3_ENDPOINT"),
			Key:      GetEnv(app.Dir, "S3_KEY"),
			Secret:   GetEnv(app.Dir, "S3_SECRET"),
		}
	}
	if cdn := newCDNStorage(app); cdn != nil {
		return cdn
	}
	return &LocalStorage{Dir: app.Dir}
}

func privateLogicalUploadPath(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, "\\\x00?#%") {
		return "", fmt.Errorf("delete upload: invalid private upload reference")
	}
	if strings.HasPrefix(raw, "/") {
		raw = raw[1:]
	}
	if !strings.HasPrefix(raw, "uploads/private/") {
		return "", fmt.Errorf("delete upload: only uploads/private files may be deleted")
	}
	parts := strings.Split(strings.TrimPrefix(raw, "uploads/private/"), "/")
	if len(parts) == 0 {
		return "", fmt.Errorf("delete upload: empty private upload path")
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("delete upload: invalid private upload path")
		}
	}
	return raw, nil
}

// privateUploadPath proves a stored reference belongs to the selected backend
// and returns the logical uploads/private/... key passed to StorageBackend.
func privateUploadPath(app *App, backend StorageBackend, raw string) (string, error) {
	logical, logicalErr := privateLogicalUploadPath(raw)
	if logicalErr == nil {
		return logical, nil
	}
	if !strings.Contains(raw, "://") {
		return "", logicalErr
	}
	if strings.ContainsAny(raw, "\\\x00?#%") {
		return "", fmt.Errorf("delete upload: invalid private upload URL")
	}
	switch store := backend.(type) {
	case *CDNStorage:
		u, err := neturl.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host != store.CDNDomain || u.User != nil {
			return "", fmt.Errorf("delete upload: URL is not this app's configured CDN")
		}
		// Compared on the raw text, not the parsed URL: url.Parse lowercases
		// the scheme, and the stored spelling is the only accepted one.
		prefix := "https://" + store.CDNDomain + "/private/" + appMediaPrefix(app) + "/"
		key, ok := strings.CutPrefix(raw, prefix)
		if !ok {
			return "", fmt.Errorf("delete upload: CDN URL is outside this app's private prefix")
		}
		return privateUploadKeyAfterPrefix(key)
	case *S3Storage:
		key, ok := strings.CutPrefix(raw, store.objectURL(""))
		if !ok {
			return "", fmt.Errorf("delete upload: URL is not this app's configured S3 bucket")
		}
		return privateUploadKeyAfterPrefix(key)
	default:
		return "", fmt.Errorf("delete upload: URL references are unsupported by the selected backend")
	}
}

// privateUploadReadPath is privateUploadPath for a read (serve_file). On the
// media CDN it also accepts the other prefixes appMediaReadPrefixes lists
// for the instance, so a CDN URL in a row copied from another instance of
// the same app resolves too. Writes and deletes keep privateUploadPath, which
// accepts the instance's own prefix only.
func privateUploadReadPath(app *App, backend StorageBackend, raw string) (string, error) {
	logical, err := privateUploadPath(app, backend, raw)
	store, isCDN := backend.(*CDNStorage)
	if err == nil || !isCDN || strings.ContainsAny(raw, "\\\x00?#%") {
		return logical, err
	}
	for _, p := range appMediaReadPrefixes(app)[1:] {
		if key, ok := strings.CutPrefix(raw, "https://"+store.CDNDomain+"/private/"+p+"/"); ok {
			return privateUploadKeyAfterPrefix(key)
		}
	}
	return logical, err
}

// privateUploadKeyAfterPrefix checks the key part of a stored URL. The prefix
// already ends in a slash, so a key starting with another one is a doubled
// slash: privateLogicalUploadPath would take it for the one leading slash of a
// served path and return the same object as the stored URL.
func privateUploadKeyAfterPrefix(key string) (string, error) {
	if strings.HasPrefix(key, "/") {
		return "", fmt.Errorf("delete upload: invalid private upload URL")
	}
	return privateLogicalUploadPath(key)
}

// publicLogicalUploadPath accepts a public upload's logical path in its one
// canonical form: uploads/<segments>, at most one leading slash, no empty,
// dot or dot-dot segment, no backslash, NUL, query, fragment or
// percent-encoding (the form the presign broker's delete takes,
// brokerPublicDeletePath), and no folder named private in any letter case: a
// case-insensitive disk opens uploads/PRIVATE/x as the private file
// uploads/private/x, which only the private rule may delete.
func publicLogicalUploadPath(raw string) (string, error) {
	logical, ok := brokerPublicDeletePath(raw)
	if !ok || isPrivateUploadPath(strings.ToLower(logical)) {
		return "", fmt.Errorf("delete upload: not a canonical reference to an upload of this app (uploads/<path>, or the URL the upload returned)")
	}
	return logical, nil
}

// publicUploadPath is privateUploadPath for the public tier: it proves a
// stored reference names a public file under this app's own prefix on the
// selected backend and returns the logical uploads/... key passed to
// StorageBackend. The URL forms are compared on the raw text, so the stored
// spelling is the only one accepted.
func publicUploadPath(app *App, backend StorageBackend, raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		return publicLogicalUploadPath(raw)
	}
	if strings.ContainsAny(raw, "\\\x00?#%") {
		return "", fmt.Errorf("delete upload: invalid upload URL")
	}
	var key string
	switch store := backend.(type) {
	case *CDNStorage:
		u, err := neturl.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host != store.CDNDomain || u.User != nil {
			return "", fmt.Errorf("delete upload: URL is not this app's configured CDN")
		}
		var ok bool
		if key, ok = strings.CutPrefix(raw, "https://"+store.CDNDomain+"/public/"+appMediaPrefix(app)+"/"); !ok {
			return "", fmt.Errorf("delete upload: CDN URL is outside this app's own prefix")
		}
	case *S3Storage:
		var ok bool
		if key, ok = strings.CutPrefix(raw, store.objectURL("")); !ok {
			return "", fmt.Errorf("delete upload: URL is not this app's configured S3 bucket")
		}
	default:
		return "", fmt.Errorf("delete upload: URL references are unsupported by the selected backend")
	}
	// The prefix ends in a slash: a key starting with another is a doubled
	// slash, a second spelling of the stored URL (privateUploadKeyAfterPrefix).
	if strings.HasPrefix(key, "/") {
		return "", fmt.Errorf("delete upload: invalid upload URL")
	}
	return publicLogicalUploadPath(key)
}

// localUploadStoredAs reports whether logical is the spelling under which the
// file is stored in dir, or names nothing at all (deleting a missing file
// succeeds). A case-insensitive disk opens uploads/Avatars/A.PNG as
// uploads/avatars/a.png, but the uploader record is keyed by the stored
// spelling, so another spelling would reach the file past its record. It is
// the delete and signing side of the rule reads apply in openStoredUpload:
// names are compared byte for byte, never lower-cased or normalized.
func localUploadStoredAs(dir, logical string) bool {
	current := dir
	for _, part := range strings.Split(logical, "/") {
		entries, err := os.ReadDir(current)
		if err != nil {
			return os.IsNotExist(err)
		}
		stored := false
		for _, entry := range entries {
			if entry.Name() == part {
				stored = true
				break
			}
		}
		current = filepath.Join(current, part)
		if !stored {
			_, err := os.Lstat(current)
			return os.IsNotExist(err)
		}
	}
	return true
}

func deletePrivateUpload(app *App, raw string) error {
	backend := storageBackendForApp(app)
	if backend == nil {
		return fmt.Errorf("delete upload: storage backend unavailable")
	}
	path, err := privateUploadPath(app, backend, raw)
	if err != nil {
		return err
	}
	if err := localUploadSpellingRefusal(backend, path); err != nil {
		return err
	}
	if err := backend.Delete(path); err != nil {
		return fmt.Errorf("delete upload %q: %w", path, err)
	}
	return nil
}

// localUploadSpellingRefusal refuses a delete on local disk through a
// reference that is not the stored spelling of an existing file, private or
// public (localUploadStoredAs). It runs before the uploader rule is asked: a
// respelled private reference finds no uploader record, and the uploader
// rule has nothing to check for a file without one.
func localUploadSpellingRefusal(backend StorageBackend, logical string) error {
	if local, ok := backend.(*LocalStorage); ok && !localUploadStoredAs(local.Dir, logical) {
		return fmt.Errorf("delete upload: the reference is not spelled as the file is stored")
	}
	return nil
}

// deleteUploadAuthorized deletes the upload raw names, private or public,
// once authorize accepts the backend, the logical path the reference resolved
// to and its tier; its error stops the delete before any storage I/O. A
// reference that is neither this app's private upload (privateUploadPath) nor
// its public one (publicUploadPath) is refused before authorize is asked.
func deleteUploadAuthorized(app *App, raw string, authorize func(backend StorageBackend, logical string, public bool) error) error {
	backend := storageBackendForApp(app)
	if backend == nil {
		return fmt.Errorf("delete upload: storage backend unavailable")
	}
	public := false
	path, err := privateUploadPath(app, backend, raw)
	if err != nil {
		publicPath, publicErr := publicUploadPath(app, backend, raw)
		switch {
		case publicErr == nil:
			path, public, err = publicPath, true, nil
		case !isPrivateUploadPath(strings.ToLower(raw)):
			// Not a private-tier reference: the public rule says why.
			err = publicErr
		}
	}
	if err != nil {
		return err
	}
	if err := localUploadSpellingRefusal(backend, path); err != nil {
		return err
	}
	if err := authorize(backend, path, public); err != nil {
		return err
	}
	if err := backend.Delete(path); err != nil {
		return fmt.Errorf("delete upload %q: %w", path, err)
	}
	return nil
}

// uploadsDisabledCode is the stable `error` value of a request refused
// because the app set features.uploads: false.
const uploadsDisabledCode = "uploads_disabled"

// errUploadsDisabled is what a path that would store an uploaded file
// returns while the app has features.uploads: false.
var errUploadsDisabled = errors.New("file uploads are turned off for this app (features.uploads: false in app.yaml)")

// uploadsAllowed is the one check behind features.uploads. Every path that
// stores a file a client or a connector source sent calls it before it
// reads or stores anything: handleFileUploadAt (multipart creates,
// POST /api/_upload, POST /api/_files) and the connector's file pull. A
// multipart POST /api/<table> is one of them: with the switch off it stores
// none of its file parts.
func uploadsAllowed(app *App) error {
	if app != nil && !app.FeatureEnabled("uploads") {
		return errUploadsDisabled
	}
	return nil
}

// uploadFilePart names a file part of a parsed multipart form (the first in
// name order), or "" when the form carries fields only.
func uploadFilePart(form *multipart.Form) string {
	if form == nil {
		return ""
	}
	name := ""
	for field, headers := range form.File {
		if len(headers) > 0 && (name == "" || field < name) {
			name = field
		}
	}
	return name
}

// writeUploadsDisabled answers a create that carries a file part while
// uploads are off: 403 with a stable code, in the shape of the create's
// other configuration refusal (field_owned_by_command). The two upload
// routes answer 404 instead, because the whole route is off.
func writeUploadsDisabled(w http.ResponseWriter, field string) {
	httpJSON(w, http.StatusForbidden, withRefusalDocs(map[string]any{
		"error":   uploadsDisabledCode,
		"field":   field,
		"message": errUploadsDisabled.Error() + ": the file was not accepted and nothing was saved; send the request without file parts",
	}, uploadsDisabledCode))
}

// maxFilesPerUpload bounds how many files one POST /api/_upload or /api/_files
// stores.
const maxFilesPerUpload = 20

// uploadedPart is one file an upload route stored: its reference and the part
// it came from.
type uploadedPart struct {
	url    string
	header *multipart.FileHeader
}

// ignoredUploadPart names a file part an upload route did not store, and why.
type ignoredUploadPart struct {
	Field    string `json:"field"`
	Filename string `json:"filename"`
	Error    string `json:"error"`
}

// storeFurtherUploads stores the `file` parts of an upload request after the
// first, which the caller has stored: each under the same folder, checks,
// owner record, storage allowance and request budget as a request of its own.
// The first file decides the request's status, so a later part that is
// refused undoes nothing: it is returned in ignored with its reason, like a
// file part under another field name, which these routes never store.
func storeFurtherUploads(app *App, r *http.Request, folder string) (stored []uploadedPart, ignored []ignoredUploadPart) {
	if r.MultipartForm == nil {
		return nil, nil
	}
	ignore := func(field string, header *multipart.FileHeader, why string) {
		ignored = append(ignored, ignoredUploadPart{Field: field, Filename: header.Filename, Error: why})
	}
	overBudget := false
	for i, header := range r.MultipartForm.File["file"] {
		if i == 0 {
			continue
		}
		if i >= maxFilesPerUpload {
			ignore("file", header, fmt.Sprintf("one request stores at most %d files; send the rest in another request", maxFilesPerUpload))
			continue
		}
		if overBudget = overBudget || !chargeRequestBudget(r); overBudget {
			ignore("file", header, "rate limit exceeded: each file counts as one request; send it again later")
			continue
		}
		file, err := header.Open()
		if err != nil {
			ignore("file", header, uploadPartRefusal(r, err))
			continue
		}
		url, _, err := storeUploadPart(app, r, file, header, folder, maxUploadSize, nil)
		file.Close()
		if err != nil {
			ignore("file", header, uploadPartRefusal(r, err))
			continue
		}
		stored = append(stored, uploadedPart{url: url, header: header})
	}
	for _, field := range slices.Sorted(maps.Keys(r.MultipartForm.File)) {
		if field == "file" {
			continue
		}
		for _, header := range r.MultipartForm.File[field] {
			ignore(field, header, "only file parts named `file` are stored here")
		}
	}
	return stored, ignored
}

// uploadPartRefusal is the reason a further part was not stored, in the words
// writeUploadRefusal answers for a file sent alone. A fault of the store is
// logged and named in general terms.
func uploadPartRefusal(r *http.Request, err error) string {
	var store *uploadStoreError
	var disk *fs.PathError
	if errors.As(err, &store) || errors.As(err, &disk) {
		noteServerError(r, "upload", err)
		return errUploadStoreFault.Error()
	}
	return err.Error()
}

// addFurtherUploads adds the rest of a request with several file parts to the
// answer out, which describes the first file: `files` lists every stored file
// (the first one included) as describe writes it, `ignored_files` the parts
// that were not stored. A request with one file part answers as is.
func addFurtherUploads(app *App, r *http.Request, folder string, out map[string]any, describe func(uploadedPart) map[string]any) {
	stored, ignored := storeFurtherUploads(app, r, folder)
	if len(stored) == 0 && len(ignored) == 0 {
		return
	}
	files := []map[string]any{maps.Clone(out)}
	for _, part := range stored {
		files = append(files, describe(part))
	}
	out["files"] = files
	if len(ignored) > 0 {
		out["ignored_files"] = ignored
	}
}

// HandleFileUpload processes file uploads from multipart forms.
// Returns the saved file path (relative to uploads/) or empty string.
// Accepts *App so storage resolves per-app in multi-tenant host mode
// (a process-global storageBackend would be the last-loaded app's).
func HandleFileUpload(app *App, r *http.Request, fieldName, folder string, maxSize int64, allowedTypes []string) (string, error) {
	url, _, err := handleFileUploadAt(app, r, fieldName, folder, maxSize, allowedTypes)
	return url, err
}

// handleFileUploadAt is HandleFileUpload that also returns the storage path
// it reserved (set as soon as the ownership row or any bytes may exist, even
// on error) so a caller whose enclosing operation is refused can remove them
// with discardStoredUpload.
func handleFileUploadAt(app *App, r *http.Request, fieldName, folder string, maxSize int64, allowedTypes []string) (url, destPath string, err error) {
	// features.uploads: false closes every caller, present and future,
	// before the part is read: no bytes, no ownership row.
	if err := uploadsAllowed(app); err != nil {
		return "", "", err
	}
	if maxSize == 0 {
		maxSize = maxUploadSize
	}

	r.Body = http.MaxBytesReader(nil, r.Body, maxSize)

	file, header, err := r.FormFile(fieldName)
	if err != nil {
		if err == http.ErrMissingFile {
			return "", "", nil // no file uploaded, not an error
		}
		return "", "", fmt.Errorf("upload: %w", err)
	}
	defer file.Close()
	return storeUploadPart(app, r, file, header, folder, maxSize, allowedTypes)
}

// storeUploadPart checks and stores one file part of a parsed multipart body
// (handleFileUploadAt without the lookup of the part). Every file a client
// sends is stored here, so each part of a request with several is held to the
// same size, type, ownership and storage rules.
func storeUploadPart(app *App, r *http.Request, file multipart.File, header *multipart.FileHeader, folder string, maxSize int64, allowedTypes []string) (url, destPath string, err error) {

	// Check file size
	if header.Size > maxSize {
		return "", "", fmt.Errorf("file too large (max %dMB)", maxSize/(1<<20))
	}

	// Check file type
	ext := strings.ToLower(filepath.Ext(header.Filename))
	ext = strings.TrimPrefix(ext, ".")
	// The extension becomes part of the storage key and the served URL.
	if !safeUploadExt(ext) {
		return "", "", fmt.Errorf("file extension not allowed (letters and digits only, at most 10)")
	}
	if len(allowedTypes) > 0 {
		allowed := false
		for _, t := range allowedTypes {
			if strings.TrimSpace(strings.ToLower(t)) == ext {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", "", fmt.Errorf("file type .%s not allowed (allowed: %s)", ext, strings.Join(allowedTypes, ", "))
		}
	}

	// Detect MIME type from content (don't trust extension alone)
	buf := make([]byte, 512)
	n, _ := file.Read(buf)
	mimeType := http.DetectContentType(buf[:n])
	file.Seek(0, io.SeekStart)

	// Block dangerous MIME types. SVG and XML are included because they
	// can carry inline <script>/external entities and, if ever served
	// inline in the app origin, become stored XSS. Match on both the
	// sniffed content type and the declared extension - http.DetectContentType
	// classifies SVG as "text/xml" or "text/plain", so the extension
	// check is the reliable gate for the SVG case.
	dangerousMimes := []string{
		"application/x-executable", "application/x-sharedlib",
		"text/html", "application/javascript",
		"image/svg+xml", "application/xml", "text/xml",
	}
	for _, d := range dangerousMimes {
		if strings.HasPrefix(mimeType, d) {
			return "", "", fmt.Errorf("file type not allowed: %s", mimeType)
		}
	}
	switch ext {
	case "svg", "svgz", "xml", "xhtml", "html", "htm", "js", "mjs":
		return "", "", fmt.Errorf("file type not allowed: .%s", ext)
	}

	// Generate safe filename: uuid.ext
	uuid := generateShortID()
	safeName := fmt.Sprintf("%s.%s", uuid, ext)

	if folder == "" {
		folder = "files"
	}
	// compliance: hipaa keeps every upload on the private (signed URL) tier:
	// the auto-CRUD table folder and /api/_files go under uploads/private/.
	if app.hipaa() && !isPrivateUploadPath("uploads/"+folder+"/") {
		folder = "private/" + folder
	}
	destPath = filepath.Join("uploads", folder, safeName)

	// Object metadata: a correct Content-Type so media renders, and
	// force-download for active/unknown content (belt on top of the MIME
	// block above + the CDN's script-killing CSP).
	contentType, disposition := uploadContentMeta(ext, mimeType, safeName)

	backend := storageBackendForApp(app)
	if _, ownBucket := backend.(*S3Storage); ownBucket && privateBucketUpload(destPath) {
		return "", "", errPrivateBucketUpload
	}
	// The platform's media store refuses some keys by their extension.
	// Refuse those here, before the ownership row is written and the store
	// is asked, with a message the client can act on.
	if err := platformMediaTypeRefusal(backend, destPath); err != nil {
		return "", "", err
	}
	// Record ownership before storing private bytes. A failed DB write must
	// not leave a new private file without its ownership row. If storage
	// fails later, retain this harmless reservation: a remote failure may
	// have persisted bytes even when it returned an error. A public file's
	// uploader is recorded too, best effort (recordUploadOwner).
	if err := recordUploadOwner(app, r, destPath, uploadFacts{size: header.Size, detectedType: mimeType}); err != nil {
		return "", "", &uploadStoreError{err: fmt.Errorf("record upload owner: %w", err), status: http.StatusInternalServerError}
	}

	if backend != nil {
		if ms, ok := backend.(metaSaver); ok {
			url, err = ms.SaveWithMeta(destPath, file, contentType, disposition)
			if err != nil {
				return "", destPath, uploadSaveError(backend, destPath, err)
			}
			return url, destPath, nil
		}
		url, err = backend.Save(destPath, file)
		if err != nil {
			return "", destPath, uploadSaveError(backend, destPath, err)
		}
		return url, destPath, nil
	}

	// Fallback: direct local save (if InitStorage wasn't called)
	os.MkdirAll(filepath.Dir(destPath), 0755)
	dest, err := os.Create(destPath)
	if err != nil {
		return "", destPath, &uploadStoreError{err: fmt.Errorf("save upload: %w", err), status: http.StatusInternalServerError}
	}
	defer dest.Close()
	if _, err := io.Copy(dest, file); err != nil {
		return "", destPath, &uploadStoreError{err: fmt.Errorf("write upload: %w", err), status: http.StatusInternalServerError}
	}
	return "/" + destPath, destPath, nil
}

// errUploadNeedsExtension refuses a file with no filename extension where
// the platform's media store holds the app's uploads.
var errUploadNeedsExtension = errors.New("file type not allowed: the file name has no extension, and on the hosted platform an upload needs one (for example .pdf or .txt); send the file under a name that has an extension")

// platformMediaTypeRefusal applies the platform media store's own file-type
// rule (brokerObjectMeta) in the app process, for an upload that would go
// to that store. The store decides an object's served type from the key's
// extension alone, so it refuses a key with none, and the active types.
// Refusing here comes before the ownership row is written and gives the
// client a message it can act on, where the store's own refusal names the
// store's components. Other backends (local disk, the app's own bucket, a
// process that holds the media key itself) have no such rule and accept a
// file with no extension.
func platformMediaTypeRefusal(backend StorageBackend, destPath string) error {
	cdn, ok := backend.(*CDNStorage)
	if !ok {
		return nil
	}
	if _, viaBroker := cdn.brokerSocket(); !viaBroker {
		return nil
	}
	if _, _, err := brokerObjectMeta(filepath.ToSlash(destPath)); err != nil {
		ext := strings.TrimPrefix(filepath.Ext(destPath), ".")
		if ext == "" {
			return errUploadNeedsExtension
		}
		return fmt.Errorf("file type not allowed: .%s", ext)
	}
	return nil
}

// errUploadStoreFault is what a client is told when the platform's media
// store did not take an upload for a reason that is not the client's.
var errUploadStoreFault = errors.New("save upload: the media store did not accept the file; try again, and see the app's log if it keeps failing")

// uploadSaveError is the error of an upload whose bytes the backend did not
// store. A fault of the platform's media store is logged and answered in
// general terms: its text names the platform's own components, never
// something the client can change. The account's media allowance, and the
// errors of local disk or the app's own bucket, pass through.
//
// Every one of them but the allowance is an *uploadStoreError: the request
// was fine and the store failed, so the answer is a 5xx (502 for a store
// reached over the network, 500 for local disk), never the 400 of a bad
// request.
func uploadSaveError(backend StorageBackend, destPath string, err error) error {
	var allowance *mediaAllowanceError
	if errors.As(err, &allowance) {
		return fmt.Errorf("save upload: %w", err)
	}
	if _, local := backend.(*LocalStorage); local {
		return &uploadStoreError{err: fmt.Errorf("save upload: %w", err), status: http.StatusInternalServerError}
	}
	if _, platform := backend.(*CDNStorage); !platform {
		return &uploadStoreError{err: fmt.Errorf("save upload: %w", err), status: http.StatusBadGateway}
	}
	log.Printf("upload %s: media store: %v", destPath, err)
	return &uploadStoreError{err: errUploadStoreFault, status: http.StatusBadGateway}
}

// uploadStoreError is an upload the server could not store for a reason that
// is not the client's: the storage backend or the ownership write failed.
// Its text is the cause, kept server-side; status is the 5xx.
type uploadStoreError struct {
	err    error
	status int
}

func (e *uploadStoreError) Error() string { return e.err.Error() }
func (e *uploadStoreError) Unwrap() error { return e.err }

// Names of the upload refusals in refusal_docs.go.
const (
	refusalUploadFileSize = "upload_file_too_large" // 413, one file over the per-file cap
	refusalUploadFileType = "upload_file_type"      // 415, a refused type or extension
)

// uploadRefusalStatus is the status of an upload handleFileUploadAt refused,
// the same on every path that stores a client's file (POST /api/_upload,
// POST /api/_files, a multipart create): 413 for a file over the per-file
// cap, 415 for a refused type or extension, 400 otherwise.
func uploadRefusalStatus(err error) int {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "too large"):
		return http.StatusRequestEntityTooLarge
	case strings.Contains(msg, "not allowed"):
		return http.StatusUnsupportedMediaType
	}
	return http.StatusBadRequest
}

// writeUploadRefusal answers an upload handleFileUploadAt refused. The three
// paths that store a client's file share it, so POST /api/_upload, POST
// /api/_files and a multipart create answer the documented 415 and 413 for
// the same file.
//
// A file the server could not store (*uploadStoreError) is no refusal: it
// answers its 5xx as a server error does (server_error.go): one general
// sentence and the request id, the cause in the journal and the request log.
// The cause is never the answer: for local disk it names the server's own
// directories. The ownership write meeting a busy database answers busy.
func writeUploadRefusal(w http.ResponseWriter, r *http.Request, app *App, err error) {
	// The owner account's media allowance, where a host sets one: 507 with
	// the usage and the way out, like the database limit.
	if respondMediaAllowance(w, err) {
		return
	}
	switch status := uploadRefusalStatus(err); status {
	case http.StatusRequestEntityTooLarge:
		httpRefusal(w, err.Error(), status, refusalUploadFileSize)
	case http.StatusUnsupportedMediaType:
		httpRefusal(w, err.Error(), status, refusalUploadFileType)
	default:
		var store *uploadStoreError
		if !errors.As(err, &store) {
			httpError(w, err.Error(), status)
			return
		}
		if respondDatabaseBusy(w, r, "upload", err) {
			return
		}
		answerServerErrorJSON(w, app, store.status, noteServerError(r, "upload", err), err, map[string]any{"error": errUploadStoreFault.Error()})
	}
}

// writeUploadsOff answers a request to an upload route while the app has
// features.uploads: false: the route's 404, as JSON like every other
// /api/* miss, with the code a multipart create's refusal carries, so page
// code can tell "uploads are switched off" from a wrong path. The body is
// never read.
func writeUploadsOff(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	httpJSON(w, http.StatusNotFound, withRefusalDocs(map[string]any{
		"error":   uploadsDisabledCode,
		"message": errUploadsDisabled.Error(),
	}, uploadsDisabledCode))
}

// discardStoredUpload removes the bytes a refused request left behind, then
// their ownership row, and only if the byte delete succeeded (or the object was
// already gone). Best effort and logged: the request is already being refused.
func discardStoredUpload(app *App, destPath string) {
	var err error
	if backend := storageBackendForApp(app); backend != nil {
		err = backend.Delete(destPath)
	} else if err = os.Remove(destPath); os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		// Keep the ownership row: the uploader rule is checked against it,
		// and bytes with no row are held to the reference rule alone
		// (upload_owners.go).
		log.Printf("discard refused upload %s: %v (ownership row kept)", destPath, err)
		return
	}
	if app != nil && app.DB != nil {
		owners := publicUploadOwnersTable
		if isPrivateUploadPath(destPath) {
			owners = privateUploadOwnersTable
		}
		if _, err := app.DB.Exec(`DELETE FROM `+owners+` WHERE path = ?`, uploadRelPath(destPath)); err != nil && !strings.Contains(err.Error(), "no such table") {
			log.Printf("discard refused upload %s ownership: %v", destPath, err)
		}
	}
}

func generateShortID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// RegisterUploadRoute registers POST /api/_upload - the canonical
// generic upload endpoint the bm SDK / docs reference.
//
// Accepts multipart/form-data with:
//
//	file       (required) the file blob
//	kind       (optional) subfolder under uploads/ - "avatars", "imports",
//	           "feedback", etc. Defaults to "files".
//	_csrf      (required for cookie auth) framework's CSRF token.
//	           Bearer-auth requests are exempt.
//
// Returns JSON (the generated bm.d.ts types bm.upload's answer from this;
// TestUploadTypeMatchesTheAnswer keeps the two the same):
//
//	{ "path": "<the stored reference: /uploads/<kind>/<id>.<ext>, or a media CDN URL>",
//	  "url":  "<the same reference>",
//	  "filename": "<original filename>",
//	  "size": <bytes> }
//
// A request with several `file` parts stores each one; the answer describes
// the first and adds `files` and, for parts not stored, `ignored_files`
// (addFurtherUploads).
//
// 200 on success, 401 if anonymous + auth required, 403 on CSRF mismatch,
// 413 (Payload Too Large) when the file exceeds the per-file cap,
// 415 (Unsupported Media Type) for a refused type or extension.
func RegisterUploadRoute(mux appRouteRegistrar, app *App) {
	mux.HandleFunc("POST /api/_upload", func(w http.ResponseWriter, r *http.Request) {
		if !app.FeatureEnabled("uploads") {
			writeUploadsOff(w)
			return
		}
		// Auth: require a session when the app has auth: configured.
		var session *Session
		if NeedsAuth(app) {
			if session = getSession(app, r); session == nil {
				httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
				return
			}
		}
		release, ok := limitUploadBody(w, r, app, session)
		if !ok {
			return
		}
		defer release()
		// CSRF - bypass for bearer.
		if !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "invalid CSRF token")
			return
		}
		// A scoped credential stores a file only for a table it may write
		// (scoped_credential_routes.go).
		if !requireUploadTableScope(w, r, app, session) {
			return
		}

		// `kind` becomes the storage folder under uploads/.
		kind, err := normalizeUploadKind(r.FormValue("kind"))
		if err != nil {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if app.hipaa() {
			// Under compliance: hipaa the default is private and a public
			// kind is refused: PHI must never land on the public tier.
			if r.FormValue("kind") != "" && kind != "private" {
				httpJSON(w, http.StatusBadRequest, map[string]any{"error": hipaaPublicUploadRefusal(kind)})
				return
			}
			kind = "private"
		}

		// HandleFileUpload parses the multipart body, validates size +
		// MIME, writes via the per-app storage backend (local or S3).
		// Returns the stored path/URL.
		savedURL, err := HandleFileUpload(app, r, "file", kind, 0, nil)
		if err != nil {
			writeUploadRefusal(w, r, app, err)
			return
		}
		if savedURL == "" {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "no file in form (field 'file' missing)"})
			return
		}

		// HandleFileUpload may return either a relative path "/uploads/..."
		// or an absolute S3 URL. Surface both: callers usually want `path`
		// for the framework's signed-url + soft-delete handling, plus
		// `url` for direct rendering.
		describe := func(p uploadedPart) map[string]any {
			return map[string]any{"path": p.url, "url": p.url, "filename": p.header.Filename, "size": p.header.Size}
		}
		out := describe(uploadedPart{url: savedURL, header: r.MultipartForm.File["file"][0]})
		addFurtherUploads(app, r, kind, out, describe)
		httpJSON(w, http.StatusOK, out)
	})
}

// normalizeUploadKind maps POST /api/_upload's `kind` onto its storage
// folder under uploads/. Only the folder `private` is the private tier
// (isPrivateUploadPath); every other folder is PUBLIC. So `private` and
// `public` are matched in any letter case (`Private` must not silently make
// a public folder named Private), and a kind that reads as private but is
// not that folder (`private-docs`, `my_private`) is refused rather than
// stored public. Other names stay public folders (`avatars`), restricted to
// letters, digits, `-` and `_` so a kind cannot traverse ("../foo").
func normalizeUploadKind(kind string) (string, error) {
	if kind == "" {
		return "files", nil
	}
	for _, c := range kind {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return "", fmt.Errorf("invalid kind (alphanumeric/-/_ only)")
		}
	}
	switch lower := strings.ToLower(kind); {
	case lower == "private" || lower == "public":
		return lower, nil
	case strings.Contains(lower, "private"):
		return "", fmt.Errorf("kind %q is not private: only kind=private stores a private file, and every other kind is a PUBLIC folder. Use kind=private, or a public folder name without \"private\"", kind)
	}
	return kind, nil
}

// applyUploadFileDispositionHeaders sniffs the same pinned file that the
// caller will serve. ReadAt leaves its position unchanged for streaming.
func applyUploadFileDispositionHeaders(w http.ResponseWriter, fullPath string, file io.ReaderAt) {
	applyUploadDispositionWithSniff(w, fullPath, func() bool { return uploadsReaderSniffActive(file) })
}

func applyUploadDispositionWithSniff(w http.ResponseWriter, fullPath string, sniffActive func() bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	ext := strings.ToLower(filepath.Ext(fullPath))
	inlineOK := false
	switch ext {
	case ".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".ico",
		".mp4", ".webm", ".mov", ".m4a", ".mp3", ".wav", ".ogg",
		".pdf", ".txt", ".csv", ".json":
		// Inline OK - these can't carry script in the app's origin.
		inlineOK = true
	}
	// Defense in depth: base the decision on the SNIFFED content type, not
	// just the extension. A file renamed to a safe extension (e.g. a
	// polyglot SVG saved as "logo.png") can still sniff to an
	// active/scriptable type; force attachment whenever the bytes look
	// like HTML/XML/SVG/script regardless of the extension allowlist.
	if inlineOK && sniffActive() {
		inlineOK = false
	}
	if inlineOK {
		return
	}
	// Everything else (.html, .svg, .xml, .js, .wasm, .htm, anything
	// unknown or sniffed-active) downloads instead of renders.
	base := filepath.Base(fullPath)
	w.Header().Set("Content-Disposition", `attachment; filename="`+base+`"`)
}

func uploadsReaderSniffActive(f io.ReaderAt) bool {
	buf := make([]byte, 512)
	n, _ := f.ReadAt(buf, 0)
	sniff := strings.ToLower(http.DetectContentType(buf[:n]))
	if strings.HasPrefix(sniff, "text/html") ||
		strings.HasPrefix(sniff, "text/xml") ||
		strings.HasPrefix(sniff, "application/xml") ||
		strings.HasPrefix(sniff, "image/svg") {
		return true
	}
	// http.DetectContentType never returns image/svg+xml; catch a leading
	// "<svg" / "<?xml" prefix directly (after an optional UTF-8 BOM and
	// surrounding whitespace).
	head := strings.TrimPrefix(string(buf[:n]), "\uFEFF") // strip UTF-8 BOM
	head = strings.ToLower(strings.TrimSpace(head))
	if strings.HasPrefix(head, "<?xml") || strings.HasPrefix(head, "<svg") {
		return true
	}
	return false
}

// ===== Credential resolution =====
//
// AWS S3 requests can use either:
//
//   1. Static keys passed in by env vars (BACKUP_S3_KEY / S3_KEY etc.).
//   2. IAM role credentials fetched from IMDSv2 - the AWS-recommended
//      path, which needs no long-lived access key in the server's
//      configuration. The framework's stdlib-only SigV4 signer adds
//      X-Amz-Security-Token (above) so role creds work.
//
// resolveCreds chooses between them. Explicit Key wins (operators can
// override on a per-instance basis). When Key is empty AND we're on
// AWS (no custom Endpoint), we hit IMDSv2 and cache the response in
// memory until it expires.

func (s3 *S3Storage) resolveCreds() (key, secret, token string) {
	if s3.Key != "" {
		return s3.Key, s3.Secret, s3.Token
	}
	// Non-AWS endpoints (R2, MinIO, Spaces) never have IMDS - return
	// empty so the caller can choose to send unsigned.
	if s3.Endpoint != "" && !strings.Contains(s3.Endpoint, "amazonaws.com") {
		return "", "", ""
	}
	creds := imdsCredentials()
	if creds == nil {
		return "", "", ""
	}
	return creds.AccessKeyID, creds.SecretAccessKey, creds.Token
}

// imdsCreds holds a cached role credential set plus its expiry.
type imdsCreds struct {
	AccessKeyID     string
	SecretAccessKey string
	Token           string
	Expiry          time.Time
}

var (
	imdsCredsCache *imdsCreds
	imdsCredsMu    sync.Mutex
)

// imdsCredentials fetches the EC2 instance role's temporary credentials
// using IMDSv2. Returns nil if the host isn't on EC2 or the IMDS
// endpoint is blocked (HttpEndpoint=disabled on the instance). Cached
// until 5 minutes before expiry to avoid hammering IMDS.
func imdsCredentials() *imdsCreds {
	imdsCredsMu.Lock()
	defer imdsCredsMu.Unlock()
	if imdsCredsCache != nil && time.Now().Before(imdsCredsCache.Expiry.Add(-5*time.Minute)) {
		return imdsCredsCache
	}
	// 1. Get an IMDSv2 token (PUT with TTL header).
	tokenReq, _ := http.NewRequest("PUT", "http://169.254.169.254/latest/api/token", nil)
	tokenReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	client := &http.Client{Timeout: 2 * time.Second}
	tokResp, err := client.Do(tokenReq)
	if err != nil {
		return nil
	}
	tokBytes, _ := io.ReadAll(io.LimitReader(tokResp.Body, 2048))
	tokResp.Body.Close()
	if tokResp.StatusCode != 200 || len(tokBytes) == 0 {
		return nil
	}
	imdsToken := string(tokBytes)

	// 2. Discover the role name attached to the instance.
	roleReq, _ := http.NewRequest("GET",
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/", nil)
	roleReq.Header.Set("X-aws-ec2-metadata-token", imdsToken)
	roleResp, err := client.Do(roleReq)
	if err != nil {
		return nil
	}
	roleName, _ := io.ReadAll(io.LimitReader(roleResp.Body, 256))
	roleResp.Body.Close()
	if roleResp.StatusCode != 200 || len(roleName) == 0 {
		return nil
	}

	// 3. Fetch the credential document.
	credReq, _ := http.NewRequest("GET",
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/"+string(roleName), nil)
	credReq.Header.Set("X-aws-ec2-metadata-token", imdsToken)
	credResp, err := client.Do(credReq)
	if err != nil {
		return nil
	}
	credBody, _ := io.ReadAll(io.LimitReader(credResp.Body, 16*1024))
	credResp.Body.Close()
	if credResp.StatusCode != 200 {
		return nil
	}
	var doc struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
		Expiration      string `json:"Expiration"`
	}
	if err := json.Unmarshal(credBody, &doc); err != nil {
		return nil
	}
	exp, err := time.Parse(time.RFC3339, doc.Expiration)
	if err != nil {
		exp = time.Now().Add(5 * time.Minute) // pessimistic fallback
	}
	imdsCredsCache = &imdsCreds{
		AccessKeyID:     doc.AccessKeyID,
		SecretAccessKey: doc.SecretAccessKey,
		Token:           doc.Token,
		Expiry:          exp,
	}
	return imdsCredsCache
}

// An app bucket may expose every uploads/ key for public file delivery.
// Never write private bytes into that namespace. Managed media uses a
// separate private/ prefix and does not pass a logical upload path here.
var errPrivateBucketUpload = fmt.Errorf("private uploads require local storage or managed media, not an app S3_BUCKET")

func privateBucketUpload(key string) bool {
	logical := strings.TrimPrefix(strings.ToLower(filepath.ToSlash(key)), "/")
	return strings.HasPrefix(logical, "uploads/") && isPrivateUploadPath(logical)
}
