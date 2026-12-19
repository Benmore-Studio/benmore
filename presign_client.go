package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"
)

// presignBrokerSocketPath returns the unix socket the router listens on and
// per-app processes dial. Overridable for tests / alternate layouts.
func presignBrokerSocketPath() string {
	if p := strings.TrimSpace(os.Getenv("BENMORE_PRESIGN_SOCKET")); p != "" {
		return p
	}
	return defaultPresignSocket
}

// presignReq is the per-app → router request. For put/delete the client
// sends its own prefix + the logical upload path; the broker derives
// visibility from the path and validates the prefix against the connection's
// peer-uid. For sign, Path is the full bucket key (private/<prefix>/...) and
// ExpiresIn the requested lifetime in seconds.
type presignReq struct {
	Operation   string `json:"operation,omitempty"` // empty or put, delete or sign
	Prefix      string `json:"prefix"`
	Path        string `json:"path"`
	ContentType string `json:"content_type"`
	Disposition string `json:"disposition"`
	ExpiresIn   int64  `json:"expires_in,omitempty"`
	// Size is the exact length of the body a put will carry. The broker signs
	// it into the URL as the Content-Length, so the store refuses any other
	// body, and charges it to the owner account's media allowance
	// (media_allowance.go). Optional on the wire.
	Size *int64 `json:"size,omitempty"`
	// Instance, Time and Proof say which instance of the peer uid's app
	// sent the request: an HMAC under that instance's own server secret
	// (presignInstanceMAC). All three are empty when the sender has no
	// proof to give (attachPresignInstanceProof).
	Instance string `json:"instance,omitempty"`
	Time     int64  `json:"ts,omitempty"`
	Proof    string `json:"proof,omitempty"`
}

// presignResp is the router → per-app reply.
type presignResp struct {
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Key     string            `json:"key,omitempty"`
	Error   string            `json:"error,omitempty"`
	// Code, UsedBytes and LimitBytes accompany Error when the upload was
	// refused for the owner account's media allowance (mediaAllowanceCode).
	Code       string `json:"code,omitempty"`
	UsedBytes  int64  `json:"used_bytes,omitempty"`
	LimitBytes int64  `json:"limit_bytes,omitempty"`
}

func brokerSocketReachable(sock string) bool {
	fi, err := os.Stat(sock)
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// brokerPublicDeletePath accepts a public upload reference for the broker's
// delete in its one canonical form: uploads/<segments>, at most one leading
// slash, no empty, dot or dot-dot segment, no backslash, NUL, query, fragment
// or percent-encoding, and not a path the PUT branch would store privately
// (those keep the stricter uploads/private rule).
func brokerPublicDeletePath(raw string) (string, bool) {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, "\\\x00?#%") {
		return "", false
	}
	raw = strings.TrimPrefix(raw, "/")
	if !strings.HasPrefix(raw, "uploads/") || isPrivateUploadPath(raw) {
		return "", false
	}
	for _, part := range strings.Split(raw, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	return raw, true
}

// brokerObjectMeta decides an object's Content-Type and Content-Disposition
// from its path alone. The broker is the trust boundary for tenant writes to
// the shared media origin, so a tenant-supplied type (text/html, say, with
// an inline disposition) is never used: the same extension policy as the
// upload path applies, and the active types that path refuses are refused
// here too.
func brokerObjectMeta(logical string) (contentType, disposition string, err error) {
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(logical), "."))
	switch ext {
	case "svg", "svgz", "xml", "xhtml", "html", "htm", "shtml", "js", "mjs", "":
		return "", "", fmt.Errorf("file type not allowed")
	}
	contentType, disposition = uploadContentMeta(ext, "", path.Base(logical))
	switch strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0])) {
	case "text/html", "application/xhtml+xml", "image/svg+xml", "text/xml", "application/xml",
		"application/javascript", "text/javascript", "application/ecmascript", "text/ecmascript":
		contentType = "application/octet-stream"
	}
	return contentType, disposition, nil
}

// ─── Per-app client ─────────────────────────────────────────────────────────

// requestPresignBroker dials the broker for a presigned PUT, scoped delete or
// signed CloudFront URL, proving which instance (instance subdomain) asks.
func requestPresignBroker(sockPath string, req presignReq, instance string) (*presignResp, error) {
	attachPresignInstanceProof(&req, instance, time.Now())
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := json.Marshal(req)
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		uc.CloseWrite() // signal EOF so the broker's decoder returns
	}
	var resp presignResp
	if err := json.NewDecoder(io.LimitReader(conn, 64<<10)).Decode(&resp); err != nil {
		return nil, err
	}
	if resp.Code == mediaAllowanceCode {
		// The owner account's media allowance: a refusal the upload routes
		// answer as such (respondMediaAllowance), not a broker fault.
		return nil, &mediaAllowanceError{Message: resp.Error, UsedBytes: resp.UsedBytes, LimitBytes: resp.LimitBytes}
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("presign broker: %s", resp.Error)
	}
	if req.Operation != "delete" && resp.URL == "" {
		return nil, fmt.Errorf("presign broker: empty url")
	}
	return &resp, nil
}

// ─── CDNStorage broker integration ──────────────────────────────────────────

// saveViaBroker requests a scoped PUT URL and uploads the exact body to S3.
func (c *CDNStorage) saveViaBroker(sockPath, path string, data io.Reader, contentType, disposition string) (string, error) {
	// Stream a seekable body (the spooled multipart file, a bytes.Reader)
	// with its exact length: reading a 50 MB upload whole and copying it
	// into a string would hold over 100 MB per upload, multiplied by the
	// uploads in flight.
	size, openBody, err := uploadBodyWithSize(data)
	if err != nil {
		return "", err
	}
	// A reader already past its end uploads an empty body.
	size = max(size, 0)
	resp, err := requestPresignBroker(sockPath, presignReq{
		Prefix:      c.Prefix,
		Path:        strings.TrimPrefix(path, "/"),
		ContentType: contentType,
		Disposition: disposition,
		// Declared so the router can sign it into the URL and count it.
		Size: &size,
	}, c.Instance)
	if err != nil {
		return "", fmt.Errorf("save upload: %w", err)
	}
	req, err := http.NewRequest("PUT", resp.URL, http.NoBody)
	if err != nil {
		return "", err
	}
	if size > 0 {
		// GetBody lets a 307/308 replay the body.
		req.GetBody = func() (io.ReadCloser, error) {
			b, err := openBody()
			return io.NopCloser(b), err
		}
		if req.Body, err = req.GetBody(); err != nil {
			return "", err
		}
		req.ContentLength = size
	}
	for k, v := range resp.Headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 60 * time.Second}
	r, err := client.Do(req)
	if err != nil {
		return "", err
	}
	rb, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode >= 400 {
		return "", fmt.Errorf("save upload: S3 PUT via presign failed: %d: %s", r.StatusCode, string(rb))
	}
	return "https://" + c.CDNDomain + "/" + resp.Key, nil
}

// uploadBodyWithSize returns the length of the rest of data and a function
// that opens an independent reader over exactly those bytes. A file or
// bytes.Reader (io.ReaderAt + io.Seeker: the spooled multipart file is
// either) is read in place, never buffered; anything else is read into
// memory once.
func uploadBodyWithSize(data io.Reader) (int64, func() (io.Reader, error), error) {
	if ra, ok := data.(interface {
		io.ReaderAt
		io.Seeker
	}); ok {
		start, err := ra.Seek(0, io.SeekCurrent)
		if err != nil {
			return 0, nil, err
		}
		end, err := ra.Seek(0, io.SeekEnd)
		if err != nil {
			return 0, nil, err
		}
		if _, err := ra.Seek(start, io.SeekStart); err != nil {
			return 0, nil, err
		}
		return end - start, func() (io.Reader, error) { return io.NewSectionReader(ra, start, end-start), nil }, nil
	}
	b, err := io.ReadAll(data)
	if err != nil {
		return 0, nil, err
	}
	return int64(len(b)), func() (io.Reader, error) { return bytes.NewReader(b), nil }, nil
}

func (c *CDNStorage) deleteViaBroker(sockPath, path string) error {
	_, err := requestPresignBroker(sockPath, presignReq{
		Operation: "delete",
		Prefix:    c.Prefix,
		Path:      strings.TrimPrefix(path, "/"),
	}, c.Instance)
	if err != nil {
		return fmt.Errorf("delete upload: %w", err)
	}
	return nil
}
