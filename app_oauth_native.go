package main

import (
	"crypto/sha256"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// A fixed client is a deployment decision. Public registration cannot allocate
// this namespace. Missing, ambiguous or changed policy denies the grant.
type nativeClient struct {
	ID       string `json:"client_id"`
	Issuer   string `json:"issuer"`
	Callback string `json:"redirect_uri"`
	Scope    string `json:"scope"`
}

var (
	nativeClientID = regexp.MustCompile(`^native_[a-z0-9_]{1,48}$`)
	nativeCallback = regexp.MustCompile(`^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*$`)
	nativeState    = regexp.MustCompile(`^[A-Za-z0-9_-]{22,128}$`)
	nativeVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

func nativeClientAllowed(app *App, r *http.Request, id, redirect, scope string) bool {
	if app.Dir == "" || !nativeClientID.MatchString(id) || appMCPManifestSnapshot(app) != nil || !passkeysEnabled(app) || otpLoginEnabled(app) {
		return false
	}
	_, issuer := passkeyRP(r)
	if !strings.HasPrefix(issuer, "https://") || !nativeCallback.MatchString(redirect) || strings.HasPrefix(redirect, issuer+"/") || scope == "" || strings.Contains(scope, "*") || appOAuthGrantScope(scope) != scope {
		return false
	}
	var clients []nativeClient
	raw := GetAppEnv(app.Dir, "NATIVE_OAUTH_CLIENTS")
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid([]byte(raw)) || dec.Decode(&clients) != nil {
		return false
	}
	found := false
	for _, c := range clients {
		if c.ID == id {
			if found || c.Issuer != issuer || c.Callback != redirect || c.Scope != scope {
				return false
			}
			found = true
		}
	}
	return found
}

// The authenticator signs a domain-separated digest. A regular login
// assertion, another tab's assertion, or a changed PKCE target cannot work.
func nativeChallenge(challenge []byte, p oauthAuthorizeParams) []byte {
	sum := sha256.Sum256(append(challenge, oauthConsentDigest("native-passkey-v1", p)...))
	return sum[:]
}

func nativeAuthorize(w http.ResponseWriter, r *http.Request, app *App, v url.Values) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	bad := func() { http.Error(w, "invalid native sign-in request", http.StatusBadRequest) }
	if !appMCPOAuthSingleFields(v, "client_id", "redirect_uri", "state", "scope", "response_type", "code_challenge", "code_challenge_method") ||
		v.Get("response_type") != "code" || v.Get("code_challenge_method") != "S256" || !nativeState.MatchString(v.Get("state")) || r.Header.Get("Authorization") != "" {
		bad()
		return
	}
	p := oauthAuthorizeParams{ClientID: v.Get("client_id"), RedirectURI: v.Get("redirect_uri"), State: v.Get("state"), Scope: v.Get("scope"), CodeChallenge: v.Get("code_challenge"), CodeChallengeMethod: "S256"}
	raw, err := b64url(p.CodeChallenge)
	if err != nil || len(raw) != 32 || b64urlEncode(raw) != p.CodeChallenge || !nativeClientAllowed(app, r, p.ClientID, p.RedirectURI, p.Scope) {
		bad()
		return
	}
	rp, origin := passkeyRP(r)
	if r.Method == http.MethodGet {
		if len(v) != 7 {
			bad()
			return
		}
		nonce := generateToken(16)
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; base-uri 'none'; frame-ancestors 'none'; form-action "+oauthConsentFormAction(p.RedirectURI))
		_ = nativeLoginPage.Execute(w, map[string]any{"Nonce": nonce, "App": appSiteName(app), "Client": p.ClientID, "Callback": p.RedirectURI, "Scope": p.Scope, "Fields": v, "CSRF": authMintCSRFToken(authRawSessionID(r))})
		return
	}
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Origin") != origin || !sameOriginPost(r) || !validateCSRF(r) {
		http.Error(w, "native sign-in requires a same-origin form", 403)
		return
	}
	if len(v) != 9 || !appMCPOAuthSingleFields(v, "_csrf", "assertion") {
		bad()
		return
	}
	if v.Get("assertion") == "" {
		challenge, err := newPasskeyChallenge(w, r, app, "login", 0)
		if err != nil {
			passkeyServerError(w, r, app, err, "could not start passkey sign-in")
			return
		}
		httpJSON(w, 200, map[string]any{"challenge": b64urlEncode(nativeChallenge(challenge, p)), "rpId": rp, "timeout": passkeyChallengeTTL * 1000, "userVerification": "required"})
		return
	}
	passkeyLoginFor(app, &p)(w, r)
}

// Keep the assertion submission a top-level navigation. The page never
// receives the authorization code or bearer in a fetch response.
var nativeLoginPage = template.Must(template.New("native").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in to {{.App}}</title>
<style nonce="{{.Nonce}}">body{font:17px/1.5 system-ui,sans-serif;margin:0;min-height:100svh;display:grid;place-items:center;color:#172336;background:#f4f6fa}main{max-width:26rem;padding:2rem;overflow-wrap:anywhere}h1{line-height:1.15}button{width:100%;background:#14386f;color:white;border:0;border-radius:.65rem;padding:1rem;font:inherit;font-weight:600}button:disabled{opacity:.6}small{color:#425470}#error{color:#852120}</style>
<main><h1>Sign in to {{.App}}</h1>
<p>Use your passkey to sign in on this device. Continue only if you started this in the mobile app.</p>
<p><small>{{.Client}} · {{.Callback}}<br>Access for up to 30 days · {{.Scope}}</small></p>
<form method="post" action="/oauth/authorize">
{{range $k,$values:=.Fields}}<input type="hidden" name="{{$k}}" value="{{index $values 0}}">{{end}}
<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="assertion">
<button type="button">Sign in with a passkey</button></form><p id="error" role="alert"></p></main>
<script nonce="{{.Nonce}}">
const form=document.forms[0], button=form.querySelector("button"), message=document.getElementById("error");
const encode=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
button.onclick=async()=>{
 button.disabled=true; message.textContent="";
 try {
  const response=await fetch(form.action,{method:"POST",body:new URLSearchParams(new FormData(form)),redirect:"error"});
  if(!response.ok) throw Error();
  const key=await response.json();
  key.challenge=Uint8Array.from(atob(key.challenge.replaceAll("-","+").replaceAll("_","/")),s=>s.charCodeAt(0));
  const c=await navigator.credentials.get({publicKey:key}), a=c.response;
  form.elements.assertion.value=JSON.stringify({type:c.type,rawId:encode(c.rawId),response:{clientDataJSON:encode(a.clientDataJSON),authenticatorData:encode(a.authenticatorData),signature:encode(a.signature),userHandle:a.userHandle?encode(a.userHandle):""}});
  form.submit();
 }catch{
  message.textContent="Sign-in did not finish. Try again or return to the app.";
  button.disabled=false;
 }
};
</script></html>`))
