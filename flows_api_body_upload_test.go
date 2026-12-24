//go:build !cli

package main

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

const sendDocFlow = `on:
  request:
    method: POST
    path: /api/docs/:id/send
    auth: required
jobs:
  send:
    steps:
      - id: doc
        run: sql
        with: { query: "SELECT id, file_url FROM docs WHERE id = :id AND user_id = :user_id" }
      - id: sent
        run: api
        with:
          method: PUT
          url: https://8.8.8.8/inbox/${{ steps.doc.outputs.id }}
          body_upload:
            path: ${{ steps.doc.outputs.file_url }}
            record: { table: docs, id: "${{ steps.doc.outputs.id }}" }
      - run: respond
        with: { json: { status: "${{ steps.sent.outputs.status }}" } }
`

// A call sends a private file as its body: the bytes as stored, only when the
// named row holds the reference and vouches for the uploader, and never to a
// host the request chose.
func TestAPIBodyUploadSendsOnlyAVouchedFile(t *testing.T) {
	app, mux, cleanup := signedURLApp(t)
	defer cleanup()
	mustExec(t, app.DB, `DELETE FROM docs`)
	alice := createCrudScopeSession(t, app, "alice@example.com", "user", "", "")
	bob := createCrudScopeSession(t, app, "bob@example.com", "user", "", "")
	file := []byte("%PDF-1.4 \x00\xff\xfe bob's statement {{env.X}}")
	path := uploadedPath(t, uploadAs(t, mux, bob, "private", "statement.pdf", file))
	bobDoc, copied := createDocAs(t, mux, bob, path), createDocAs(t, mux, alice, path)

	run := func(source, id, token string) (sent []*http.Request, bodies [][]byte, code int) {
		if msg := validateFlowsYAML(source); msg != "" {
			t.Fatalf("refused: %s", msg)
		}
		flows, err := parseGHAFlowFile(filepath.Join(app.Dir, "flows", "send.yaml"), []byte(source))
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: apiStatusRoundTripper(func(r *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(r.Body)
			sent, bodies = append(sent, r), append(bodies, body)
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
		})}
		req := httptest.NewRequest("POST", "/api/docs/"+id+"/send", strings.NewReader("{}"))
		req.SetPathValue("id", id)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		_ = executeFlowHTTPAsWithAPIClient(app, &flows[0], rr, req, getSession(app, req), client)
		return sent, bodies, rr.Code
	}
	sent, bodies, code := run(sendDocFlow, bobDoc, bob)
	if code != 200 || len(sent) != 1 || !bytes.Equal(bodies[0], file) || sent[0].Header.Get("Content-Type") != "application/pdf" {
		t.Fatalf("own file: %d, %d calls, bodies %q", code, len(sent), bodies)
	}
	if sent, _, code = run(sendDocFlow, copied, alice); code < 400 || len(sent) != 0 {
		t.Errorf("a copied reference was sent: %d, %d calls", code, len(sent))
	}
	// The row id straight from the request: the caller must be able to read it.
	unchecked := strings.Replace(strings.Replace(sendDocFlow, " AND user_id = :user_id", "", 1), `record: { table: docs, id: "${{ steps.doc.outputs.id }}" }`, `record: { table: docs, id: "${{ params.id }}" }`, 1)
	if sent, _, code = run(unchecked, bobDoc, alice); code < 400 || len(sent) != 0 {
		t.Errorf("alice sent bob's file through his row: %d, %d calls", code, len(sent))
	}
	// A file is as private as a key: request input may not choose who gets it.
	if msg := validateFlowsYAML(strings.Replace(sendDocFlow, "https://8.8.8.8/inbox/", "https://${{ params.host }}/", 1)); msg == "" {
		t.Error("a request-chosen host was accepted")
	}
	for _, bad := range []string{
		"          body_upload: ${{ steps.doc.outputs.file_url }}\n",
		"          body_upload: { path: \"${{ steps.doc.outputs.file_url }}\" }\n",
		"          body_upload: { path: x, record: { table: docs, id: 1 }, name: y }\n",
		"          body_upload: { path: x, record: { table: docs, id: 1 } }\n          json: { a: 1 }\n",
	} {
		source := sendDocFlow[:strings.Index(sendDocFlow, "          body_upload:")] + bad
		if msg := validateFlowsYAML(source); !strings.Contains(msg, "body_upload") {
			t.Errorf("%s accepted: %q", bad, msg)
		}
	}
}

// The documented way to keep a file another service serves: one api step
// reads it, a second posts it to the app's upload route as multipart text.
func TestAPIStepForwardsAFileAsMultipart(t *testing.T) {
	app := expectRowsApp(t)
	file := "%PDF-1.4 \x00\xff\xfe \"quoted\" {{ x }}\r\nend"
	source := responseValueFlow("", `      - id: file
        run: api
        with: { url: "https://8.8.8.8/report.pdf", max_bytes: 4000000 }
      - id: kept
        run: api
        with:
          method: POST
          url: https://8.8.4.4/api/_upload
          headers: { Content-Type: "multipart/form-data; boundary=file-part-7d1f" }
          body: "--file-part-7d1f\r\nContent-Disposition: form-data; name=\"kind\"\r\n\r\nprivate\r\n--file-part-7d1f\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\nContent-Type: application/pdf\r\n\r\n${{ steps.file.outputs.body }}\r\n--file-part-7d1f--\r\n"
      - run: respond
        with: { json: { ok: true } }
`)
	got := map[string]string{}
	_, rr := runUpstreamFlow(t, app, source, "{}", func(r *http.Request) (int, string) {
		if r.Method == "GET" {
			return 200, file
		}
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			t.Fatal(err)
		}
		parts := multipart.NewReader(r.Body, params["boundary"])
		for {
			part, err := parts.NextPart()
			if err != nil {
				break
			}
			body, _ := io.ReadAll(part)
			got[part.FormName()+"/"+part.FileName()] = string(body)
		}
		return 200, "{}"
	})
	if rr.Code != 200 || got["kind/"] != "private" || got["file/report.pdf"] != file {
		t.Errorf("%d, parts %q", rr.Code, got)
	}
}
