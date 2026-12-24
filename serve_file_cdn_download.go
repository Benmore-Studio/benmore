//go:build !cli

package main

// serve_file downloads of media-CDN objects.
//
// `run: serve_file` answers a CDN-backed file with a redirect, so the
// response headers are the ones stored on the object: a step's
// `disposition: attachment` and `filename:` do not reach the browser that
// way, and a "Download" link opens the file inline under its storage name.
// CloudFront signed URLs can carry `response-content-disposition` to the
// bucket only if the distribution forwards that query string to the origin,
// which the framework cannot check from here, so a download is streamed
// through the app instead. The signed URL is minted for this request only
// (signPrivateMediaURL) and never leaves the process.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// serveFileCDNClient returns the client a download fetches its object with:
// the strict outbound client (dial-time address check, no environment proxy)
// that never follows a redirect. A variable so tests can reach an httptest
// TLS server, which the strict client rightly refuses (loopback).
var serveFileCDNClient = func() *http.Client {
	c := safeHTTPClientStrict(0)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

const (
	// serveFileDownloadMaxDuration bounds one streamed download. A proxy in
	// front of the app can have a shorter response window of its own, which
	// is then the practical limit.
	serveFileDownloadMaxDuration = 30 * time.Minute
	// serveFileDownloadWriteTimeout is the deadline for each write to the
	// client. It moves forward with every chunk, so a slow but reading client
	// is never cut by the server's 30-second WriteTimeout, and one that stops
	// reading releases the request.
	serveFileDownloadWriteTimeout = 60 * time.Second
)

// fetchCDNObject asks the media CDN for the object at cdnURL (unsigned, as
// cdnURLForServe resolved it; signed here when private) for a caller the app
// has already authorized. The signed URL is made for this one request and
// never leaves the process, in an error either. On an error, why is the text
// for the client.
func fetchCDNObject(ctx context.Context, app *App, cfg *PlatformMediaConfig, method, cdnURL string, isPrivate bool, header http.Header) (resp *http.Response, why string, err error) {
	target := cdnURL
	if isPrivate {
		if target, err = signPrivateMediaURL(app, cfg, cdnURL, serveFileSignTTL); err != nil {
			return nil, "media signing unavailable", err
		}
	}
	const unavailable = "media download unavailable"
	// The broker's answer is trusted to be a CDN URL; check it anyway so a
	// misbehaving signer cannot point this fetch somewhere else.
	if !strings.HasPrefix(target, "https://"+cfg.CDNDomain+"/") {
		return nil, unavailable, errors.New("signed media URL is not on the media CDN")
	}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, unavailable, errors.New("media URL cannot be requested")
	}
	req.Header = header
	if resp, err = serveFileCDNClient().Do(req); err != nil {
		// The client's error text carries the URL it asked for.
		if withURL := (*url.Error)(nil); errors.As(err, &withURL) {
			err = withURL.Err
		}
		return nil, unavailable, err
	}
	return resp, "", nil
}

// streamCDNDownload streams the CDN object at cdnURL (unsigned; signed here
// when private) to the client as an attachment named filename (the object's
// own name when empty). Range requests are passed through. Errors are
// answered here; the caller stops the flow either way. The name's extension
// follows the object's (serveFileDownloadName).
func streamCDNDownload(ctx *FlowContext, cfg *PlatformMediaConfig, cdnURL string, isPrivate bool, filename string) {
	w, r := ctx.Writer, ctx.Request
	// The step's name (else the object's own) with the object's extension.
	filename = serveFileDownloadName(filename, path.Base(strings.SplitN(cdnURL, "?", 2)[0]))

	fetchCtx, cancel := context.WithTimeout(r.Context(), serveFileDownloadMaxDuration)
	defer cancel()
	method := http.MethodGet
	if r.Method == http.MethodHead {
		method = http.MethodHead
	}
	ask := http.Header{}
	for _, h := range []string{"Range", "If-Range"} {
		if v := r.Header.Get(h); v != "" {
			ask.Set(h, v)
		}
	}
	resp, why, err := fetchCDNObject(fetchCtx, ctx.App, cfg, method, cdnURL, isPrivate, ask)
	if err != nil {
		serverError(w, r, ctx.App, "serve_file", err, why)
		return
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusPartialContent, http.StatusRequestedRangeNotSatisfiable:
	case http.StatusForbidden, http.StatusNotFound:
		// A missing object and an unsigned private one look the same.
		http.Error(w, "Not found", http.StatusNotFound)
		return
	default:
		serverError(w, r, ctx.App, "serve_file", fmt.Errorf("media CDN answered %d", resp.StatusCode), "media download unavailable")
		return
	}

	h := w.Header()
	for _, k := range []string{"Content-Type", "Content-Length", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified"} {
		if v := resp.Header.Get(k); v != "" {
			h.Set(k, v)
		}
	}
	if h.Get("Content-Type") == "" {
		h.Set("Content-Type", "application/octet-stream")
	}
	h.Set("Content-Disposition", serveFileContentDisposition("attachment", filename))
	h.Set("X-Content-Type-Options", "nosniff")
	// The flow authorized this caller; no shared cache may keep the bytes.
	h.Set("Cache-Control", "private, no-store")
	w.WriteHeader(resp.StatusCode)
	if method == http.MethodHead {
		return
	}

	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(serveFileDownloadWriteTimeout))
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
		}
		if readErr != nil {
			return
		}
	}
}
