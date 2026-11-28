package main

import (
	"strings"
	"testing"
)

func TestAWSURIEncode(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in          string
		encodeSlash bool
		want        string
	}{
		{"public/app/uploads/a b.png", false, "public/app/uploads/a%20b.png"}, // space encoded, slash kept
		{"public/app/uploads/a b.png", true, "public%2Fapp%2Fuploads%2Fa%20b.png"},
		{"AKIA.../scope", true, "AKIA...%2Fscope"}, // dots pass, slash encoded
		{"safe-_.~chars", true, "safe-_.~chars"},   // unreserved pass through
		{"a+b=c", true, "a%2Bb%3Dc"},               // + and = encoded
	}
	for _, c := range cases {
		if got := awsURIEncode(c.in, c.encodeSlash); got != c.want {
			t.Errorf("awsURIEncode(%q,%v) = %q, want %q", c.in, c.encodeSlash, got, c.want)
		}
	}
}

func TestAWSCanonicalQuery(t *testing.T) {
	t.Parallel()
	got := awsCanonicalQuery(map[string]string{
		"X-Amz-SignedHeaders": "content-type;host",
		"X-Amz-Algorithm":     "AWS4-HMAC-SHA256",
		"X-Amz-Date":          "20260601T000000Z",
	})
	// Must be sorted by key, RFC3986-encoded (semicolon → %3B).
	want := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20260601T000000Z&X-Amz-SignedHeaders=content-type%3Bhost"
	if got != want {
		t.Errorf("awsCanonicalQuery =\n  %q\nwant\n  %q", got, want)
	}
}

// The broker ignores the tenant's Content-Type and Content-Disposition: a
// compromised tenant process must not be able to publish inline HTML or
// script on the shared media origin.
func TestPresignBrokerDerivesObjectMetaFromPath(t *testing.T) {
	t.Parallel()
	s3 := &S3Storage{Bucket: "b", Region: "us-east-1", Key: "AKIDEXAMPLE", Secret: "secret"}
	put := func(p, ct, disp string) (*presignResp, error) {
		return executePresignBrokerRequest(presignReq{Path: p, ContentType: ct, Disposition: disp}, presignScope{write: "tenant", read: []string{"tenant"}}, s3)
	}
	resp, err := put("uploads/files/abc.png", "text/html", "inline")
	if err != nil {
		t.Fatal(err)
	}
	if ct := resp.Headers["Content-Type"]; ct != "image/png" {
		t.Fatalf("tenant-chosen content type used: %q", ct)
	}
	if d := resp.Headers["Content-Disposition"]; d != "" {
		t.Fatalf("image forced to download: %q", d)
	}
	resp, err = put("uploads/files/abc.zip", "text/html", "inline")
	if err != nil {
		t.Fatal(err)
	}
	if d := resp.Headers["Content-Disposition"]; !strings.HasPrefix(d, "attachment") {
		t.Fatalf("unknown type not forced to download: %q", d)
	}
	for _, p := range []string{"uploads/files/x.html", "uploads/files/x.svg", "uploads/files/x.js", "uploads/files/noext"} {
		if _, err := put(p, "image/png", ""); err == nil {
			t.Errorf("broker presigned an active or untyped object: %s", p)
		}
	}
}
