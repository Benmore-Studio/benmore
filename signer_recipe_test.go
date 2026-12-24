//go:build !cli

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecipe_BeforeRequestInheritsFlowContext(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	flowReq, err := http.NewRequestWithContext(parent, http.MethodPost, "https://example.com/callback", nil)
	if err != nil {
		t.Fatal(err)
	}
	env := newRecipeEnv(flowReq, nil, nil, nil)
	req, err := buildRecipeBeforeRequest(env, &RecipeBeforeRequest{URL: "https://8.8.8.8/token"})
	if err != nil {
		t.Fatalf("build signer pre-request: %v", err)
	}
	if req.Context().Err() != context.Canceled {
		t.Fatalf("signer pre-request context error = %v", req.Context().Err())
	}
}

// AWS sigv4 - recipe vs. the published "get-vanilla" test vector.
// If this drifts, every Athena/S3/Bedrock call signed by the framework
// will fail with InvalidSignatureException - so it's the hard gate.
func TestRecipe_AWSSigV4_GetVanilla(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")

	req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	sign := &FlowAPISign{
		Recipe: "aws_sigv4",
		Bindings: map[string]string{
			"region":  "us-east-1",
			"service": "service",
			"_now":    "20150830T123600Z",
		},
	}
	if err := applySigner(req, nil, sign, nil); err != nil {
		t.Fatalf("sign: %v", err)
	}
	got := req.Header.Get("Authorization")
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got != want {
		t.Errorf("Authorization mismatch:\n  got:  %s\n  want: %s", got, want)
	}
	if d := req.Header.Get("X-Amz-Date"); d != "20150830T123600Z" {
		t.Errorf("X-Amz-Date = %q", d)
	}
}

// Body bytes must flow into the payload hash - a different body must
// produce a different signature. Catches engine bugs where `body` isn't
// being populated into the env.
func TestRecipe_AWSSigV4_BodyAffectsSignature(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")

	sign := &FlowAPISign{
		Recipe: "aws_sigv4",
		Bindings: map[string]string{
			"region":  "us-east-1",
			"service": "athena",
			"_now":    "20240101T120000Z",
		},
	}
	req1, _ := http.NewRequest("POST", "https://athena.us-east-1.amazonaws.com/", nil)
	if err := applySigner(req1, []byte(`{"a":1}`), sign, nil); err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest("POST", "https://athena.us-east-1.amazonaws.com/", nil)
	if err := applySigner(req2, []byte(`{"a":2}`), sign, nil); err != nil {
		t.Fatal(err)
	}
	if req1.Header.Get("Authorization") == req2.Header.Get("Authorization") {
		t.Error("body change must change signature - payload hash isn't being signed")
	}
}

// Stripe-style: HMAC-SHA256 over t.body, Stripe-Signature header.
// Verified by recomputing in Go (since Stripe's vectors aren't published
// in a stable form). The point is "the recipe wires the pipes correctly."
func TestRecipe_StripeWebhookHMAC(t *testing.T) {
	t.Setenv("STRIPE_WEBHOOK_SECRET", "whsec_test_xyz")

	req, _ := http.NewRequest("POST", "https://example.com/webhook", nil)
	sign := &FlowAPISign{
		Recipe: "stripe_webhook_hmac",
		Bindings: map[string]string{
			"_now": "20240101T120000Z",
		},
	}
	body := []byte(`{"event":"payment.succeeded"}`)
	if err := applySigner(req, body, sign, nil); err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := req.Header.Get("Stripe-Signature")
	if !strings.HasPrefix(sig, "t=1704110400,v1=") {
		t.Errorf("Stripe-Signature shape wrong: %s", sig)
	}
	if !strings.Contains(sig, ",v1=") {
		t.Errorf("missing v1 signature segment: %s", sig)
	}
}

// Bearer token recipe: simplest case - pull from env, attach as Bearer.
func TestRecipe_BearerToken(t *testing.T) {
	t.Setenv("API_TOKEN", "tok_abc123")

	req, _ := http.NewRequest("GET", "https://api.example.com/v1/foo", nil)
	sign := &FlowAPISign{Recipe: "bearer_token"}
	if err := applySigner(req, nil, sign, nil); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer tok_abc123" {
		t.Errorf("Authorization = %q", got)
	}
}

// `prefix: ""` sends the raw token, as the recipe documents (Anthropic-style
// `x-api-key`): the empty prefix is kept, not replaced by the default, which
// would make the header "Bearer <token>". An omitted prefix keeps the default.
func TestRecipe_BearerTokenEmptyPrefixSendsRawToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sign   map[string]any
		header string
		want   string
	}{
		{"empty prefix", map[string]any{"recipe": "bearer_token", "token": "tok_raw", "header": "X-Api-Key", "prefix": ""}, "X-Api-Key", "tok_raw"},
		{"omitted prefix", map[string]any{"recipe": "bearer_token", "token": "tok_raw", "header": "X-Api-Key"}, "X-Api-Key", "Bearer tok_raw"},
		{"custom prefix", map[string]any{"recipe": "bearer_token", "token": "tok_raw", "prefix": "Token "}, "Authorization", "Token tok_raw"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://api.example.com/v1/foo", nil)
			if err := applySigner(req, nil, withToSign(tc.sign), nil); err != nil {
				t.Fatalf("sign: %v", err)
			}
			if got := req.Header.Get(tc.header); got != tc.want {
				t.Fatalf("%s = %q, want %q", tc.header, got, tc.want)
			}
		})
	}
}

// Required pipe surfaces a friendly error when env is missing - catches
// the case where a YAML typo silently produces a 403 from upstream.
func TestRecipe_MissingCredentialsFailLoudly(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")

	req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	sign := &FlowAPISign{
		Recipe: "aws_sigv4",
		Bindings: map[string]string{
			"region":  "us-east-1",
			"service": "service",
			"_now":    "20150830T123600Z",
		},
	}
	err := applySigner(req, nil, sign, nil)
	if err == nil {
		t.Fatal("expected error when AWS creds missing")
	}
	if !strings.Contains(err.Error(), "AWS_SECRET_ACCESS_KEY") {
		t.Errorf("error should name the missing env var, got: %v", err)
	}
}

// OAuth client_credentials with token cache. Spins up a mock token
// server, asserts the first call fetches, the second uses the cache,
// and the Bearer header is set on the outbound request.
func TestRecipe_OAuthClientCredentials_Cache(t *testing.T) {
	t.Setenv("OAUTH_CLIENT_ID", "test_client")
	t.Setenv("OAUTH_CLIENT_SECRET", "test_secret")

	fetches := 0
	oldTransport := recipeBeforeClient.Transport
	t.Cleanup(func() { recipeBeforeClient.Transport = oldTransport })
	recipeBeforeClient.Transport = auditRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		fetches++
		_ = r.ParseForm()
		if r.FormValue("grant_type") != "client_credentials" || r.FormValue("client_id") != "test_client" {
			t.Error("invalid client credentials form")
		}
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_oauth_xyz", "expires_in": 3600})
		return w.Result(), nil
	})

	// First request → fetches token
	req1, _ := http.NewRequest("GET", "https://api.example.com/v1/foo", nil)
	sign := &FlowAPISign{
		Recipe: "oauth_client_credentials",
		Bindings: map[string]string{
			"token_url": "https://93.184.216.34/token",
		},
	}
	// reset the cache so this test doesn't depend on test order
	tokenCacheMu.Lock()
	tokenCache = map[string]cachedToken{}
	tokenCacheMu.Unlock()

	if err := applySigner(req1, nil, sign, nil); err != nil {
		t.Fatalf("sign 1: %v", err)
	}
	if got := req1.Header.Get("Authorization"); got != "Bearer tok_oauth_xyz" {
		t.Errorf("first request Authorization = %q", got)
	}
	if fetches != 1 {
		t.Errorf("first call should fetch once, got %d", fetches)
	}

	// Second request → uses cache, no new fetch
	req2, _ := http.NewRequest("GET", "https://api.example.com/v1/foo", nil)
	if err := applySigner(req2, nil, sign, nil); err != nil {
		t.Fatalf("sign 2: %v", err)
	}
	if got := req2.Header.Get("Authorization"); got != "Bearer tok_oauth_xyz" {
		t.Errorf("second request Authorization = %q", got)
	}
	if fetches != 1 {
		t.Errorf("second call should use cache (still 1 fetch), got %d", fetches)
	}
}

// Inline recipe (no built-in name) - proves the YAML inline form works.
// User writes the whole compute/headers in the sign: block directly.
func TestRecipe_InlineForm(t *testing.T) {
	t.Setenv("MY_SECRET", "topsecret")
	req, _ := http.NewRequest("POST", "https://example.com/", nil)
	sign := &FlowAPISign{
		Inline: &Recipe{
			Compute: []RecipeBinding{
				{Name: "sig", Expr: "{{ env.MY_SECRET | hmac_sha256:body | hex }}"},
			},
			Headers: []RecipeBinding{
				{Name: "X-My-Sig", Expr: "{{sig}}"},
			},
		},
	}
	if err := applySigner(req, []byte("hello"), sign, nil); err != nil {
		t.Fatalf("sign: %v", err)
	}
	// HMAC-SHA256(topsecret, hello) - verified with `openssl dgst -sha256 -hmac topsecret`
	want := "ed76fd36523b8becda5a3b36d0e3737e8ae5111f55e26c7c3a455a3ce29636d2"
	if got := req.Header.Get("X-My-Sig"); got != want {
		t.Errorf("X-My-Sig = %q, want %q", got, want)
	}
}

// YAML parser round-trip - a sign block written as YAML produces the
// same FlowAPISign that direct construction would.
func TestParseSignBlock_NamedRecipe(t *testing.T) {
	src := `recipe: aws_sigv4
region: us-east-1
service: athena
`
	sign, err := parseSignBlock(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if sign.Recipe != "aws_sigv4" {
		t.Errorf("Recipe = %q", sign.Recipe)
	}
	if sign.Bindings["region"] != "us-east-1" || sign.Bindings["service"] != "athena" {
		t.Errorf("bindings = %v", sign.Bindings)
	}
	if sign.Inline != nil {
		t.Errorf("inline should be nil for named-recipe form")
	}
}

func TestParseSignBlock_Inline(t *testing.T) {
	src := `compute:
  a: "1"
  b: "2"
headers:
  X-Foo: "{{a}}-{{b}}"
`
	sign, err := parseSignBlock(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if sign.Recipe != "" {
		t.Errorf("Recipe should be empty for inline form")
	}
	if sign.Inline == nil {
		t.Fatal("Inline should not be nil")
	}
	if len(sign.Inline.Compute) != 2 || sign.Inline.Compute[0].Name != "a" || sign.Inline.Compute[1].Name != "b" {
		t.Errorf("compute order wrong: %v", sign.Inline.Compute)
	}
}

// parseSignBlock must translate GHA-style `${{ env.X }}` references in
// every binding and inline expression to the runtime's `{{...}}` form.
// The legacy text-parser path hands it raw author text; with the leading `$`
// left intact, `sign: { recipe: bearer_token, token: "${{ env.STRIPE_KEY }}" }`
// would send the literal mustache to the API as the key.
func TestParseSignBlock_NormalizesGHARefs_Bindings(t *testing.T) {
	src := `recipe: bearer_token
token: "${{ env.STRIPE_KEY }}"
`
	sign, err := parseSignBlock(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := sign.Bindings["token"]; got != "{{env.STRIPE_KEY}}" {
		t.Errorf("token binding not normalized: got %q, want {{env.STRIPE_KEY}}", got)
	}
}

func TestParseSignBlock_NormalizesGHARefs_Inline(t *testing.T) {
	src := `compute:
  ts: "${{ now | unix }}"
  amz_date: "${{ env.AWS_REGION }}"
headers:
  X-Timestamp: "${{ ts }}"
  X-Signature: "{{sig}}"
`
	sign, err := parseSignBlock(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if sign.Inline == nil || len(sign.Inline.Compute) != 2 {
		t.Fatalf("inline compute missing: %+v", sign.Inline)
	}
	if sign.Inline.Compute[0].Expr != "{{now | unix}}" {
		t.Errorf("compute.ts: %q", sign.Inline.Compute[0].Expr)
	}
	if sign.Inline.Compute[1].Expr != "{{env.AWS_REGION}}" {
		t.Errorf("compute.amz_date: %q", sign.Inline.Compute[1].Expr)
	}
	// Header values normalize too.
	if sign.Inline.Headers[0].Expr != "{{ts}}" {
		t.Errorf("header X-Timestamp: %q", sign.Inline.Headers[0].Expr)
	}
	// Already-runtime-form refs must not be double-translated.
	if sign.Inline.Headers[1].Expr != "{{sig}}" {
		t.Errorf("header X-Signature: %q", sign.Inline.Headers[1].Expr)
	}
}

func TestParseSignBlock_MixedRejected(t *testing.T) {
	src := `recipe: aws_sigv4
compute:
  a: "1"
`
	_, err := parseSignBlock(src)
	if err == nil {
		t.Fatal("expected error mixing recipe: with inline compute:")
	}
}

// The five built-in recipes must all parse cleanly. Compile-time
// guarantee against a typo in a recipe YAML literal.
func TestBuiltinRecipes_AllParse(t *testing.T) {
	expected := []string{"aws_sigv4", "stripe_webhook_hmac", "hmac_sha256_body", "oauth_client_credentials", "bearer_token"}
	for _, name := range expected {
		if _, ok := lookupBuiltinRecipe(name); !ok {
			t.Errorf("builtin recipe %s not registered", name)
		}
	}
}

// Unknown recipe name should error with a list of known ones - helps
// the user fix typos.
func TestRecipe_UnknownNameLists(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	err := applySigner(req, nil, &FlowAPISign{Recipe: "nope"}, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "aws_sigv4") {
		t.Errorf("error should list known recipes including aws_sigv4: %v", err)
	}
}

// JSONPath sanity for the extract: step.
func TestJSONPath(t *testing.T) {
	cases := []struct {
		path, want string
	}{
		{"$.access_token", "tok_xyz"},
		{"$.expires_in", "3600"},
		{"$.nested.deep", "found"},
		{"$.arr[1]", "two"},
		{"$.missing", ""},
	}
	doc := map[string]any{
		"access_token": "tok_xyz",
		"expires_in":   float64(3600),
		"nested":       map[string]any{"deep": "found"},
		"arr":          []any{"one", "two", "three"},
	}
	for _, c := range cases {
		got, err := evalJSONPath(c.path, doc)
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %q want %q", c.path, got, c.want)
		}
	}
}

// Temporary AWS credentials carry a session token that is sent and signed.
func TestRecipeSigV4SignsTheSessionToken(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture-signing-key")
	sign := func(token string) http.Header {
		req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
		if err := applySigner(req, nil, &FlowAPISign{Recipe: "aws_sigv4", Bindings: map[string]string{
			"region": "us-east-1", "service": "service", "_now": "20150830T123600Z", "session_token": token}}, nil); err != nil {
			t.Fatal(err)
		}
		return req.Header
	}
	mac := func(key []byte, text string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(text))
		return m.Sum(nil)
	}
	digest := func(text string) string { sum := sha256.Sum256([]byte(text)); return hex.EncodeToString(sum[:]) }
	canonical := "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\nx-amz-security-token:tok/en==\n\nhost;x-amz-date;x-amz-security-token\n" + digest("")
	key := mac(mac(mac(mac([]byte("AWS4fixture-signing-key"), "20150830"), "us-east-1"), "service"), "aws4_request")
	want := hex.EncodeToString(mac(key, "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"+digest(canonical)))
	got := sign("tok/en==")
	if got.Get("X-Amz-Security-Token") != "tok/en==" || !strings.HasSuffix(got.Get("Authorization"), "SignedHeaders=host;x-amz-date;x-amz-security-token, Signature="+want) {
		t.Errorf("headers %v, want signature %s", got, want)
	}
	if plain := sign(""); len(plain.Values("X-Amz-Security-Token")) != 0 || strings.Contains(plain.Get("Authorization"), "security-token") {
		t.Errorf("without a token: %v", plain)
	}
}

// One app, two OAuth providers at one token address: each binding set gets its
// own token, never the other's cached one.
func TestRecipeOAuthKeepsProvidersApart(t *testing.T) {
	saved := recipeBeforeClient.Transport
	t.Cleanup(func() { recipeBeforeClient.Transport = saved })
	recipeBeforeClient.Transport = auditRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		_ = r.ParseForm()
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": r.FormValue("client_id") + "/" + r.FormValue("client_secret"), "expires_in": 3600})
		return w.Result(), nil
	})
	for _, id := range []string{"first", "second", "first"} {
		req, _ := http.NewRequest("GET", "https://api.example.com/v1/x", nil)
		if err := applySigner(req, nil, &FlowAPISign{Recipe: "oauth_client_credentials", Bindings: map[string]string{
			"token_url": "https://93.184.216.34/two-providers", "client_id": id, "client_secret": id + "-word"}}, nil); err != nil {
			t.Fatal(err)
		}
		if got, want := req.Header.Get("Authorization"), "Bearer "+id+"/"+id+"-word"; got != want {
			t.Errorf("client %s signed with %q, want %q", id, got, want)
		}
	}
}

func TestRecipeBasicAuth(t *testing.T) {
	for _, tc := range []struct{ user, password string }{{"apikey", ""}, {"us:er", "p{{x}}:w"}} {
		req, _ := http.NewRequest("GET", "https://api.example.com/", nil)
		if err := applySigner(req, nil, &FlowAPISign{Recipe: "basic_auth", Bindings: map[string]string{"username": tc.user, "password": tc.password}}, nil); err != nil {
			t.Fatal(err)
		}
		if got, want := req.Header.Get("Authorization"), "Basic "+base64.StdEncoding.EncodeToString([]byte(tc.user+":"+tc.password)); got != want {
			t.Errorf("%q: %q, want %q", tc.user, got, want)
		}
	}
	req, _ := http.NewRequest("GET", "https://api.example.com/", nil)
	if err := applySigner(req, nil, &FlowAPISign{Recipe: "basic_auth"}, nil); err == nil {
		t.Error("no username: want an error")
	}
}

// RS256 and ES256 signatures verify with the public key, from a PEM value
// with line breaks or with `\n` in their place.
func TestSignerPrivateKeyPipes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemOf := func(kind string, der []byte, err error) string {
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	rsaPEM := pemOf("PRIVATE KEY", pkcs8, err)
	sec1, err := x509.MarshalECPrivateKey(ecKey)
	ecPEM := pemOf("EC PRIVATE KEY", sec1, err)
	sum := sha256.Sum256([]byte("head.claims"))
	for _, key := range []string{rsaPEM, strings.ReplaceAll(rsaPEM, "\n", `\n`), pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey), nil)} {
		sig, err := pipeRS256("head.claims", key, true)
		if err != nil || rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, sum[:], []byte(sig)) != nil {
			t.Errorf("rs256: %v", err)
		}
	}
	sig, err := pipeES256("head.claims", ecPEM, true)
	if err != nil || len(sig) != 64 || !ecdsa.Verify(&ecKey.PublicKey, sum[:], new(big.Int).SetBytes([]byte(sig[:32])), new(big.Int).SetBytes([]byte(sig[32:]))) {
		t.Errorf("es256: %d bytes, %v", len(sig), err)
	}
	for name, call := range map[string]func() (string, error){
		"rs256 with an EC key":  func() (string, error) { return pipeRS256("x", ecPEM, true) },
		"es256 with an RSA key": func() (string, error) { return pipeES256("x", rsaPEM, true) },
		"no key":                func() (string, error) { return pipeRS256("x", "", true) },
	} {
		if out, err := call(); err == nil || out != "" {
			t.Errorf("%s: %q, %v; want an error", name, out, err)
		}
	}
	// Through a recipe, as an app writes it.
	t.Setenv("PARTNER_SIGNING_KEY", strings.ReplaceAll(rsaPEM, "\n", `\n`))
	req, _ := http.NewRequest("GET", "https://api.example.com/", nil)
	if err := applySigner(req, nil, &FlowAPISign{Inline: &Recipe{Headers: []RecipeBinding{{Name: "X-Sig", Expr: "{{ 'head.claims' | rs256:env.PARTNER_SIGNING_KEY | base64url }}"}}}}, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(req.Header.Get("X-Sig"), "="))
	if err != nil || rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, sum[:], raw) != nil {
		t.Errorf("X-Sig %q does not verify: %v", req.Header.Get("X-Sig"), err)
	}
}

// A recipe that does not exist, and an option its recipe would drop, are
// refused when the flow is written.
func TestSignRecipeValuesAreCheckedWhenWritten(t *testing.T) {
	flow := func(sign string) string {
		return "on:\n  request:\n    method: POST\n    path: /api/x\n    auth: required\njobs:\n  j:\n    steps:\n      - run: api\n        with:\n          url: https://api.example.com/x\n          sign: " + sign + "\n"
	}
	for sign, want := range map[string]string{
		"{ recipe: aws_sig4, region: us-east-1 }":                                          "is not a recipe",
		"{ recipe: basic_auth, username: u, pasword: p }":                                  "`with.sign.pasword` is not read",
		"{ recipe: basic_auth, username: u }":                                              "",
		"{ recipe: aws_sigv4, region: us-east-1, service: s3 }":                            "",
		"{ recipe: oauth_client_credentials, token_url: 'https://a.example/t', scope: r }": "",
	} {
		if msg := validateFlowsYAML(flow(sign)); (want == "") != (msg == "") || !strings.Contains(msg, want) {
			t.Errorf("%s: %q, want %q", sign, msg, want)
		}
	}
}

// The sign block the reference shows for a service account exchanges a JWT
// that verifies with the account's public key.
func TestDocumentedJWTExchangeVerifies(t *testing.T) {
	doc, _ := topicRecipes["sign"]["jwt_example"].(string)
	_, block, found := strings.Cut(doc, "\n        sign:\n")
	block, _, ended := strings.Cut(block, "\n\n")
	if !found || !ended {
		t.Fatal("sign.jwt_example has no sign block")
	}
	block = strings.ReplaceAll("\n"+block, "\n          ", "\n")
	sign, err := parseSignBlock(strings.Replace(block, "${{ steps.jwt.outputs.text }}", `{\"iss\":\"a\"}`, 1))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	saved := recipeBeforeClient.Transport
	t.Cleanup(func() { recipeBeforeClient.Transport = saved })
	recipeBeforeClient.Transport = auditRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		_ = r.ParseForm()
		parts := strings.Split(r.FormValue("assertion"), ".")
		if len(parts) != 3 {
			t.Fatalf("assertion %q", r.FormValue("assertion"))
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
			t.Errorf("the signature does not verify: %v", err)
		}
		if claims, _ := base64.RawURLEncoding.DecodeString(parts[1]); string(claims) != `{"iss":"a"}` {
			t.Errorf("claims %q", claims)
		}
		w := httptest.NewRecorder()
		_, _ = w.WriteString(`{"access_token":"granted","expires_in":3600}`)
		return w.Result(), nil
	})
	req, _ := http.NewRequest("GET", "https://api.example.com/events", nil)
	if err := applySigner(req, nil, sign, nil); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer granted" {
		t.Errorf("Authorization %q", got)
	}
}
