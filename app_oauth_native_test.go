//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestFirstPartyNativePasskey(t *testing.T) {
	app, cleanup := newOAuthTestApp(t)
	defer cleanup()
	EnsureLoginAttemptsTable(app.DB)
	if err := EnsurePasskeysTable(app.DB); err != nil {
		t.Fatal(err)
	}
	a := newTestAuthenticator(t, false)
	if _, err := app.DB.Exec("INSERT INTO _benmore_passkeys (user_id,credential_id,public_key,alg) VALUES (1,?,?,?)", b64urlEncode(a.credID), a.cose, coseAlgES256); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterAppOAuthProvider(mux, app)
	const policy = `[{"client_id":"native_ios","issuer":"https://app.example.com","redirect_uri":"https://links.example.com/login","scope":"notes:read"}]`
	const callback = "https://links.example.com/login"
	verifier := generateToken(32)
	params := func() url.Values {
		return url.Values{"response_type": {"code"}, "client_id": {"native_ios"}, "scope": {"notes:read"}, "state": {generateToken(24)}, "code_challenge": {oauthPKCEChallenge(verifier)}, "code_challenge_method": {"S256"}, "redirect_uri": {callback}}
	}
	send := func(method, path string, v url.Values, origin string, cookie *http.Cookie) *httptest.ResponseRecorder {
		body := v.Encode()
		if method == "GET" {
			path += "?" + body
			body = ""
		}
		r := httptest.NewRequest(method, testOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	page := func(v url.Values) *httptest.ResponseRecorder { return send("GET", "/oauth/authorize", v, "", nil) }
	if page(params()).Code != 400 {
		t.Fatal("unconfigured client accepted")
	}
	SetAppEnv(app.Dir, "NATIVE_OAUTH_CLIENTS", policy)
	defer SetAppEnv(app.Dir, "NATIVE_OAUTH_CLIENTS", "")
	original := app.Design
	for _, auth := range []map[string]string{{"passkeys": "false"}, {"otp": "true"}, {"oauth_only": "true"}} {
		app.Design = &DesignConfig{Auth: auth}
		if page(params()).Code != 400 {
			t.Fatal("login policy bypassed")
		}
	}
	app.Design = original
	app.MCP = &AppMCPManifest{}
	if nativeClientAllowed(app, httptest.NewRequest("GET", testOrigin, nil), "native_ios", callback, "notes:read") {
		t.Fatal("connector grants bypassed")
	}
	app.MCP = nil
	for _, invalid := range []string{
		strings.Replace(policy, testOrigin, "https://other.example.com", 1),
		strings.Replace(policy, callback, testOrigin+"/login", 1),
		strings.Replace(policy, callback, "http://links.example.com/login", 1),
		strings.Replace(policy, "notes:read", "notes:*", 1),
		policy[:len(policy)-1] + "," + policy[1:],
	} {
		SetAppEnv(app.Dir, "NATIVE_OAUTH_CLIENTS", invalid)
		v := params()
		var clients []nativeClient
		if err := json.Unmarshal([]byte(invalid), &clients); err != nil {
			t.Fatal(err)
		}
		v.Set("redirect_uri", clients[0].Callback)
		v.Set("scope", clients[0].Scope)
		if page(v).Code != 400 {
			t.Fatal("unsafe or ambiguous configuration accepted")
		}
	}
	SetAppEnv(app.Dir, "NATIVE_OAUTH_CLIENTS", policy)
	for k, value := range map[string]string{"client_id": "native_other", "redirect_uri": callback + "/extra", "scope": "*", "resource": "other", "code_challenge": "short", "state": "short", "code_challenge_method": "plain"} {
		v := params()
		v.Set(k, value)
		if page(v).Code != 400 {
			t.Errorf("%s accepted", k)
		}
	}
	v := params()
	v.Add("client_id", "native_ios")
	if page(v).Code != 400 {
		t.Fatal("duplicate parameter accepted")
	}
	w := page(params())
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Sign in with a passkey") || strings.Contains(w.Body.String(), "Approve") || !strings.Contains(w.Body.String(), `name="client_id" value="native_ios"`) || w.Header().Get("Location") != "" {
		t.Fatalf("landing %d %s", w.Code, w.Body.String())
	}
	assert := func() (url.Values, *http.Cookie) {
		v := params()
		v.Set("_csrf", authMintCSRFToken(""))
		v.Set("assertion", "")
		if send("POST", "/oauth/authorize", v, "https://other.example.com", nil).Code != 403 {
			t.Fatal("foreign origin accepted")
		}
		w := send("POST", "/oauth/authorize", v, testOrigin, nil)
		var opts struct{ Challenge string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &opts) != nil || opts.Challenge == "" {
			t.Fatalf("options %d %s", w.Code, w.Body.String())
		}
		challenge, _ := b64url(opts.Challenge)
		cd, ad, sig := a.get(testRP, testOrigin, challenge, webauthnFlagUP|webauthnFlagUV)
		body := passkeyCredentialJSON{Type: "public-key", RawID: b64urlEncode(a.credID)}
		body.Response.ClientDataJSON = b64urlEncode(cd)
		body.Response.AuthenticatorData = b64urlEncode(ad)
		body.Response.Signature = b64urlEncode(sig)
		data, _ := json.Marshal(body)
		v.Set("assertion", string(data))
		return v, w.Result().Cookies()[0]
	}
	v, cookie := assert()
	v.Set("code_challenge", oauthPKCEChallenge(generateToken(32)))
	if send("POST", "/oauth/authorize", v, testOrigin, cookie).Code != 401 {
		t.Fatal("challenge substitution accepted")
	}
	v, cookie = assert()
	login := httptest.NewRequest("POST", testOrigin+"/api/_auth/passkeys/login", strings.NewReader(v.Get("assertion")))
	login.Header.Set("X-CSRF-Token", v.Get("_csrf"))
	login.Header.Set("Content-Type", "application/json")
	login.AddCookie(cookie)
	w = httptest.NewRecorder()
	passkeyLogin(app)(w, login)
	if w.Code != 401 {
		t.Fatalf("native assertion on web login returned %d", w.Code)
	}
	issue := func() url.Values {
		v, cookie := assert()
		w := send("POST", "/oauth/authorize", v, testOrigin, cookie)
		if w.Code != 303 {
			t.Fatalf("sign in %d %s", w.Code, w.Body.String())
		}
		for _, c := range w.Result().Cookies() {
			if c.Value != "" {
				t.Fatal("browser credential issued")
			}
		}
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil || loc.Query().Get("state") != v.Get("state") || loc.Query().Get("code") == "" || !strings.HasPrefix(loc.String(), callback+"?") {
			t.Fatal("incorrect callback")
		}
		if send("POST", "/oauth/authorize", v, testOrigin, cookie).Code != 400 {
			t.Fatal("assertion replay")
		}
		return url.Values{"grant_type": {"authorization_code"}, "client_id": {"native_ios"}, "redirect_uri": {callback}, "code_verifier": {verifier}, "code": {loc.Query().Get("code")}}
	}
	v = issue()
	redeem := func(v url.Values, origin string) *httptest.ResponseRecorder {
		return send("POST", "/oauth/token", v, origin, nil)
	}
	w = redeem(v, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"scope":"notes:read"`) || !strings.Contains(w.Body.String(), `"access_token":"bma_`) {
		t.Fatalf("exchange %d", w.Code)
	}
	var token struct {
		Access string `json:"access_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &token); err != nil || GetSessionFromAPIToken(app.DB, token.Access) == nil {
		t.Fatal("token did not authenticate")
	}
	if redeem(v, "").Code != 400 {
		t.Fatal("code replay accepted")
	}
	if redeem(issue(), testOrigin).Code != 400 {
		t.Fatal("browser exchange accepted")
	}
	v = issue()
	v.Set("code_verifier", generateToken(32))
	if redeem(v, "").Code != 400 {
		t.Fatal("wrong verifier accepted")
	}
	v = issue()
	if send("POST", "/oauth/token", v, "", &http.Cookie{Name: "benmore_session", Value: "cookie"}).Code != 400 || redeem(v, "").Code != 400 {
		t.Fatal("cookie exchange or reuse accepted")
	}
	v = issue()
	tx, err := app.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := revokeUserAccessExcept(tx, 1, ""); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if redeem(v, "").Code != 400 || GetSessionFromAPIToken(app.DB, token.Access) != nil {
		t.Fatal("grant survived account revocation")
	}
	v = issue()
	SetAppEnv(app.Dir, "NATIVE_OAUTH_CLIENTS", "")
	if redeem(v, "").Code != 400 {
		t.Fatal("code survived client removal")
	}
}
