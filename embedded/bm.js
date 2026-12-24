// bm - Benmore frontend SDK. Auto-served at /_internal/bm.js, resolved
// in TSX/JS via the `import 'bm'` bare specifier (HTML pages set up an
// import map pointing to this file).
//
// Surface intentionally narrow. Does ONE thing: wraps the backend so
// app code doesn't reinvent fetch/CSRF/SSE/WS on every app.
// Rendering / DOM / state are NOT in scope - bring your own.
//
// Hard cap: <5KB gzipped. Anything that creeps past goes into an opt-in
// /_internal/bm-<thing>.js side-module instead.
//
// =================================================================
//  1. fetch wrapper - auto CSRF, auto JSON, uniform { ok, status, data }
// =================================================================

// The page's CSRF token: the <meta name="csrf-token"> the runtime writes into
// every page, or the token this module fetched when the page has no such tag.
let _csrfOwn = '';
const CSRF_META = () => document.querySelector('meta[name="csrf-token"]')?.content || _csrfOwn;

// A token is `nonce|unix seconds|signature` and the server accepts it for 24
// hours. A page that stays open longer (an installed app on a phone, a pinned
// tab) still holds the token it was loaded with, and a mutation sent with
// that token is refused with 403 "Invalid CSRF token". Two things keep a
// long-lived page working:
//   - before a mutation, and when the page comes back into view, a token
//     older than CSRF_REFRESH_AFTER_S is replaced from GET /api/_csrf;
//   - a mutation the server refuses for its token (csrfRefused) gets a fresh
//     token and is sent once more. That also covers what the token's age
//     does not show: a rotated signing key, or a token bound to a session
//     the page has since signed out of. The refusal comes before the server
//     runs anything, so sending the request again cannot repeat an action.
const CSRF_REFRESH_AFTER_S = 12 * 3600;
let _csrfFetched = '';   // the last token fetched here: never judged stale again (a wrong device clock)
let _csrfRefreshing = null;

function csrfStale(token) {
  if (!token || token === _csrfFetched) return false;
  const issued = Number(token.split('|')[1]);
  return Number.isFinite(issued) && issued > 0 && Date.now() / 1000 - issued > CSRF_REFRESH_AFTER_S;
}

// refreshCSRF fetches a token and puts it where the page's code reads one:
// the meta tag and every hidden _csrf form field. Resolves false when no
// token could be fetched (offline, signed out of reach); the caller then
// goes on with the token it has. Concurrent callers share one fetch.
function refreshCSRF() {
  if (!_csrfRefreshing) {
    _csrfRefreshing = (async () => {
      try {
        const res = await fetch('/api/_csrf', {
          credentials: 'same-origin', cache: 'no-store',
          headers: { Accept: 'application/json', 'X-Benmore-Background': '1' },
        });
        const token = res.ok ? JSON.parse(await res.text())?.token : '';
        if (typeof token !== 'string' || !token) return false;
        _csrfFetched = token;
        const meta = document.querySelector('meta[name="csrf-token"]');
        if (meta) meta.content = token;
        else _csrfOwn = token;
        document.querySelectorAll?.('input[name="_csrf"]').forEach((input) => { input.value = token; });
        return true;
      } catch {
        return false;
      } finally {
        _csrfRefreshing = null;
      }
    })();
  }
  return _csrfRefreshing;
}

// csrfRefused: is this the server's refusal of the request's CSRF token?
// The framework answers 403 with one of these texts in `error`.
function csrfRefused(status, data) {
  return status === 403 && !!data && typeof data === 'object' && typeof data.error === 'string'
    && /^(invalid csrf( token)?\b|missing or expired csrf token|csrf validation failed)/i.test(data.error);
}

if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && csrfStale(CSRF_META())) refreshCSRF();
  });
}

// Requests the SDK sends with nobody at the tab (a live query's refetch after
// a realtime event, heartbeats, the refresh when a tab becomes visible) carry
// X-Benmore-Background: 1, so they do not count as activity for
// auth.idle_timeout. inBackground marks every request fn starts synchronously.
let _backgroundDepth = 0;
function inBackground(fn) {
  _backgroundDepth++;
  try { return fn(); } finally { _backgroundDepth--; }
}

async function request(method, path, body, options) {
  const headers = new Headers({ Accept: 'application/json' });
  if (options?.headers) {
    new Headers(options.headers).forEach((value, name) => headers.set(name, value));
  }
  // Read before the first await: inBackground marks only what starts synchronously.
  const background = _backgroundDepth > 0 || !!options?.background;
  if (background) headers.set('X-Benmore-Background', '1');
  const init = { method, credentials: 'same-origin', headers };
  if (options?.signal !== undefined) init.signal = options.signal;
  if (body !== undefined && body !== null) {
    headers.set('Content-Type', 'application/json');
    init.body = JSON.stringify(body);
  }
  const mutation = method !== 'GET' && method !== 'HEAD';
  if (mutation) {
    if (csrfStale(CSRF_META())) await refreshCSRF();
    headers.set('X-CSRF-Token', CSRF_META());
    setTenantHeader(headers, path);
  }
  const started = Date.now();
  let res;
  try {
    res = await fetch(path, init);
  } catch (err) {
    captureRequest(method, path, 0, started, null, err);
    throw err;
  }
  if (res.status === 204) {
    captureRequest(method, path, res.status, started);
    observeSessionResponse(method, path, true, null);
    return { ok: true, status: 204, data: null };
  }
  let data;
  try {
    data = await responseData(res, method);
  } catch (err) {
    captureRequest(method, path, res.status, started, res.headers.get('X-Request-Id'), err);
    throw err;
  }
  if (mutation && !options?.csrfRetried && csrfRefused(res.status, data) && await refreshCSRF()) {
    return request(method, path, body, { ...options, background, csrfRetried: true });
  }
  observeSessionResponse(method, path, res.ok, data);
  if (mutation) observeTenantRefusal(res.status, data);
  captureRequest(method, path, res.status, started, (data && typeof data === 'object' && typeof data.request_id === 'string' && data.request_id) || res.headers.get('X-Request-Id'));
  warnIgnoredParams(path, res);
  const out = { ok: res.ok, status: res.status, data, redirected: !!res.redirected, url: res.url || '' };
  const retryAfter = retryAfterSeconds(res);
  if (retryAfter !== undefined) out.retryAfter = retryAfter;
  return out;
}

// retryAfterSeconds is a refused answer's Retry-After in whole seconds (the
// framework sends seconds, never a date), else undefined.
function retryAfterSeconds(res) {
  const value = res.ok ? '' : res.headers.get('Retry-After') || '';
  return /^\d+$/.test(value) ? Number(value) : undefined;
}

// A read names the query parameters it did not apply in X-Ignored-Params (a
// filter on a column the table lacks): the rows are then not the ones asked
// for, so say so, once per path and set of names.
const _warnedIgnoredParams = new Set();
function warnIgnoredParams(path, res) {
  const names = res.headers.get('X-Ignored-Params');
  const route = String(path).split('?', 1)[0];
  if (!names || _warnedIgnoredParams.has(route + '\u0000' + names)) return;
  _warnedIgnoredParams.add(route + '\u0000' + names);
  console.warn(`bm: ${route} did not apply: ${names}. The answer is as if they were not sent; add _strict=1 to have such a request refused.`);
}

// responseData reads a response body by its Content-Type:
//   JSON (application/json, any +json)  the parsed value ({error: text} if it does not parse;
//                                       a failed one as below)
//   2xx text/* (CSV, plain text, HTML)  the text, a string
//   2xx of any other type               a Blob: an image, audio, PDF or ZIP from
//                                       run: proxy or run: serve_file
//   non-2xx that is not JSON            {error, body}: see failedText
//   empty body, HEAD                    null
// A non-JSON success is never wrapped as {error: text}: a flow that answers
// an image resolves to the Blob, with its bytes intact.
async function responseData(res, method) {
  if (method === 'HEAD') return null;
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  const type = ct.split(';', 1)[0].trim();
  const json = ct.includes('application/json') || type.endsWith('+json');
  if (res.ok && type && !json && !type.startsWith('text/')) return res.blob();
  const text = await res.text();
  if (!text) return null;
  if (json) {
    try { return JSON.parse(text); } catch { return res.ok ? { error: text } : failedText(res, type, text); }
  }
  return res.ok ? text : failedText(res, type, text);
}

// failedText is a failed answer whose body is not JSON (a 404 page, a
// proxy's error page, a plain-text error) as {error, body}: body is the text
// as received; error, which becomes the thrown Error's message, is that text
// only when it is one short line of plain text, else "Request failed (HTTP
// <status>)". A whole HTML page never becomes the message, so a sign-in form
// that prints the message does not show one to the person.
function failedText(res, type, text) {
  const line = text.trim();
  const plain = type !== 'text/html' && line.length <= 200 && !/[\r\n<]/.test(line);
  return { error: plain && line ? line : `Request failed (HTTP ${res.status})`, body: text };
}

// apiError builds the Error a failed request throws. The framework's JSON
// errors carry a short code in `error` and, when there is more to say, the
// explanation in `message` (a refused write, a flow that failed): the Error's
// message is that explanation, else the code, else fallback, and err.code is
// the code. err.status and err.body are the response as received (for a body
// that is not JSON, {error, body} with the text in body: see failedText).
// err.retryAfter is the wait in seconds when the answer gave one (a 429).
function apiError(res, fallback) {
  const data = res.data;
  let text = fallback;
  let code;
  if (data && typeof data === 'object') {
    if (typeof data.error === 'string' && data.error) { code = data.error; text = data.error; }
    if (typeof data.message === 'string' && data.message) text = data.message;
  }
  const err = new Error(text);
  err.status = res.status;
  err.body = data;
  if (code) err.code = code;
  if (res.retryAfter !== undefined) err.retryAfter = res.retryAfter;
  return err;
}

// Convenience: unwrap or throw. Most agent code wants this shape:
//   const message = await bm.api.post('/api/messages', {...});
async function unwrap(res) {
  if (!res.ok) throw apiError(res, `HTTP ${res.status}`);
  return res.data;
}

export const api = {
  // Raw forms - return { ok, status, data }, never throw on HTTP errors.
  raw: {
    get:    (p, o)    => request('GET',    p, undefined, o),
    post:   (p, b, o) => request('POST',   p, b, o),
    patch:  (p, b, o) => request('PATCH',  p, b, o),
    delete: (p, o)    => request('DELETE', p, undefined, o),
  },
  // Convenience forms - throw on !ok, return data directly.
  get:    async (p, o)    => unwrap(await request('GET',    p, undefined, o)),
  post:   async (p, b, o) => unwrap(await request('POST',   p, b, o)),
  patch:  async (p, b, o) => unwrap(await request('PATCH',  p, b, o)),
  delete: async (p, o)    => unwrap(await request('DELETE', p, undefined, o)),

  /**
   * Optimistic mutation + reconcile. Applies the change to local
   * state IMMEDIATELY (so the UI is instant), races a network
   * PATCH/POST/DELETE, and reconciles when the server responds.
   *
   *   const handle = bm.api.optimistic({
   *     apply:    () => state.markDone(taskId),      // local mutation
   *     revert:   (snapshot) => state.restore(snapshot),   // on failure
   *     snapshot: () => state.snapshotTask(taskId),        // for revert
   *     request:  () => bm.api.patch('/api/tasks/' + taskId, { done_at: new Date().toISOString() }),
   *   });
   *   // optional: await handle for the server response (or .catch for errors)
   *
   * Returns a thenable that resolves with the server response (or
   * rejects with the error after the local state has been reverted).
   *
   * A "newer-wins" guard on a timestamp field maps
   * directly onto `snapshot()` / `revert()` here - keep a snapshot of
   * the field before the optimistic apply, restore it on rejection
   * BUT only if no NEWER optimistic apply happened in between (track
   * a generation counter at the caller side or via the snapshot).
   */
  optimistic({ apply, revert, snapshot, request }) {
    if (typeof apply !== 'function' || typeof request !== 'function') {
      throw new Error('bm.api.optimistic({ apply, request, ... }) requires apply + request functions');
    }
    let snap;
    try {
      if (typeof snapshot === 'function') snap = snapshot();
      apply();
    } catch (err) {
      // apply() itself blew up - bail before sending the request.
      return Promise.reject(err);
    }
    return Promise.resolve()
      .then(() => request())
      .catch(err => {
        if (typeof revert === 'function') {
          try { revert(snap); } catch (rerr) {
            console.warn('[bm.api.optimistic] revert threw:', rerr);
          }
        }
        throw err;
      });
  },
};

// =================================================================
//  2. Auth - current user, sign out
// =================================================================

let _meCache = undefined; // distinguish "never fetched" (undefined) from "fetched, no session" (null)
let _authRevision = 0;
// The tenant of the profile this page last read (group_id), null for none. The
// session's tenant is shared by every tab, so each write names the one its
// page was loaded for and the server refuses it (409 tenant_changed) once
// the session is in another. It stays until the page reads its profile again:
// after a refusal, pressing Save once more is refused too, not saved in the
// other tenant.
let _pageTenant = null;
let _tenantReadAt = 0; // when the page asked for that profile
let _tenantMoveSeen = false; // this page has been told that _pageTenant is over
const _sessionListeners = new Set();

const TENANT_SWITCHES = ['/api/_switch_group', '/api/_groups/create'];

// switchedTenantItself: this page has called a tenant switch with plain fetch,
// which request() does not see, since it read its profile. The browser's own
// request timings are per page, so another tab's switch is not among them. A
// page whose timing buffer is full gets the refusal, which stores nothing.
function switchedTenantItself() {
  if (typeof location === 'undefined' || typeof performance === 'undefined' || !performance.getEntriesByName) return false;
  return TENANT_SWITCHES.some(path => performance.getEntriesByName(new URL(path, location.href).href, 'resource')
    .some(entry => entry.startTime >= _tenantReadAt));
}

// setTenantHeader names the page's tenant on a write. The calls that change
// the session or its tenant, the account's own routes and the POST that reads
// (_query) carry none.
function setTenantHeader(headers, path) {
  const route = String(path).split(/[?#]/, 1)[0];
  if (_pageTenant === null || route[0] !== '/' || route[1] === '/' || route.startsWith('/api/_auth/')
    || ['/login', '/logout', '/signup', '/verify-otp', '/verify-mfa', ...TENANT_SWITCHES, '/api/_query'].includes(route)) return;
  if (switchedTenantItself()) { _pageTenant = null; return; }
  headers.set('X-Benmore-Tenant', encodeURIComponent(_pageTenant));
}

function emitWindowEvent(type, detail) {
  if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
    window.dispatchEvent(new CustomEvent(type, { detail }));
  }
}

// observeTenantRefusal: the first write refused because the session is in
// another tenant clears what this page cached and says so on window
// (bm:tenant-changed). Later refusals of the same page only throw: a query
// that refetches with a POST would otherwise reset itself in a loop.
function observeTenantRefusal(status, data) {
  if (status !== 409 || data?.code !== 'tenant_changed' || _tenantMoveSeen) return;
  sessionMoved();
  _tenantMoveSeen = true;
  emitWindowEvent('bm:tenant-changed', { group_id: data.group_id ?? null });
}

// sessionMoved is resetSessionState for a change made outside this page: the
// tenant the page was loaded for is kept.
function sessionMoved() {
  const tenant = _pageTenant;
  resetSessionState();
  _pageTenant = tenant;
}

// sessionChanged handles the server's session_changed event (a role, a
// membership, the current tenant or the account's standing changed). The
// event stream and each room deliver it, so arrivals close together count once.
let _sessionChangedTimer = null;
function sessionChanged() {
  if (_sessionChangedTimer !== null) return;
  _sessionChangedTimer = setTimeout(() => {
    _sessionChangedTimer = null;
    sessionMoved();
    emitWindowEvent('bm:session-changed', null);
  }, 50);
}

function resetSessionState(profile = undefined) {
  _authRevision++;
  _pageTenant = null;
  _tenantMoveSeen = false;
  _meCache = profile;
  if (profile) _pushRebind();
  resetSessionQueries();
  const bus = _liveConns.get('__bus__');
  if (bus) bus.reconnect(profile !== null);
  _sessionListeners.forEach(reset => reset(profile !== null));
  // Error context belongs to the session that recorded it: the next
  // account's reports must not carry its console text, paths or tags.
  errorCrumbs.length = 0;
  errorSent.length = 0;
  for (const key of Object.keys(errorTags)) delete errorTags[key];
}

// These native endpoints change the cookie session or its active tenant. A
// successful password/passkey proof that still needs OTP/MFA is not a session.
// Custom auth routes can explicitly finish with auth.refreshMe().
function observeSessionResponse(method, path, ok, data) {
  if (!ok || typeof path !== 'string') return;
  const route = path.split(/[?#]/, 1)[0];
  if (route === '/api/_auth/act_as' && (method === 'POST' || method === 'DELETE')) {
    resetSessionState();
    return;
  }
  if (method !== 'POST') return;
  if (route === '/logout') resetSessionState(null);
  else if (['/login', '/signup', '/api/_auth/passkeys/login'].includes(route)) {
    if (data?.user?.id != null) resetSessionState();
  } else if (route === '/api/_auth/mfa/verify') {
    if (data?.token && data?.user_id != null) resetSessionState();
  } else if (['/api/_switch_group', '/api/_groups/create', '/api/_auth/impersonate', '/api/_auth/end-impersonation', '/verify-mfa', '/verify-otp'].includes(route)) {
    if (!data?.otp_required && !data?.mfa_required && !data?.mfa_setup_required) resetSessionState();
  }
}

// me - the signed-in user, or null when nobody is signed in. Only an answer
// that says so is remembered: no session (401), no such account (404), or a
// session the server holds back until a step is done. Any other failure (a
// rate limit, a server being restarted) says nothing about the session, so it
// throws and the next call asks again.
const HELD_SESSION = ['password_change_required', 'mfa_enrollment_required', 'email_verification_required'];
async function me() {
  if (_meCache !== undefined) return _meCache;
  const revision = _authRevision;
  const askedAt = typeof performance === 'undefined' ? 0 : performance.now();
  const res = await request('GET', '/api/_auth/profile');
  if (revision !== _authRevision) return me();
  const signedOut = res.status === 401 || res.status === 404
    || (res.status === 403 && HELD_SESSION.includes(res.data?.error));
  if (!res.ok && !signedOut) throw apiError(res, 'Could not check who is signed in');
  _meCache = res.ok ? res.data : null;
  const tenant = _meCache?.group_id;
  _pageTenant = tenant === undefined || tenant === null || tenant === '' ? null : String(tenant);
  _tenantReadAt = askedAt;
  _tenantMoveSeen = false;
  return _meCache;
}

async function signOut() {
  // Framework's logout endpoint is registered at app.Paths.Logout (default /logout).
  await unwrap(await request('POST', '/logout'));
}

// Force-refresh the profile cache (useful right after signup).
async function refreshMe() {
  resetSessionState();
  return me();
}

// signIn - POST /login. `identifier` is the email/phone/username.
// Server side accepts both form-encoded and JSON bodies.
// Returns the user object on success; throws { status, body } on failure.
async function signIn(identifier, password) {
  const res = await request('POST', '/login', { email: identifier, password });
  if (!res.ok) throw apiError(res, 'Invalid credentials');
  const step = signInStepURL('/login', res, _pageLocation());
  if (step) return _goToSignInStep(step);
  return res.data?.user || null;
}

// A sign-in or sign-up that still needs a second step (the emailed or texted
// code with auth.otp, an authenticator code with MFA, enrolling an
// authenticator for a role in auth.require_mfa_for_roles) has not made a
// session: the server answers {otp_required: true, redirect} (or mfa_required,
// or mfa_setup_required), or redirects the request to the step's page. An
// account that must replace a temporary password has a session that can do
// nothing else, so its password_change_required redirect is followed too. The
// app serves those pages (the scaffold's static/verify-otp.html,
// verify-mfa.html, mfa-setup.html). signInStepURL returns that page,
// same-origin and carrying the current page's ?next=, else null (also when
// there is no page: outside a browser the calls resolve null).
// Callers send the browser there, as a form post would, and do not return: code written as
// `await bm.auth.signIn(...); location.href = '/'` would otherwise leave the
// person on a page with no session and the code already emailed.
function signInStepURL(path, res, loc) {
  if (!loc || typeof loc.assign !== 'function') return null;
  const data = res && res.data;
  let to = '';
  if (data && typeof data === 'object' && (data.otp_required || data.mfa_required || data.mfa_setup_required || data.password_change_required) && typeof data.redirect === 'string') {
    to = data.redirect;
  } else if (res && res.redirected && typeof res.url === 'string' && loc.origin && res.url.startsWith(loc.origin + '/')) {
    const target = res.url.slice(loc.origin.length);
    if (target.split(/[?#]/, 1)[0] !== String(path).split(/[?#]/, 1)[0]) to = target;
  }
  if (!to || to[0] !== '/' || to[1] === '/' || to[1] === '\\') return null;
  const m = /[?&]next=([^&#]*)/.exec(loc.search || '');
  if (m && !/[?&]next=/.test(to)) {
    let next = '';
    try { next = decodeURIComponent(m[1].replace(/\+/g, ' ')); } catch { next = ''; }
    if (next[0] === '/' && next[1] !== '/' && next[1] !== '\\') to += (to.includes('?') ? '&' : '?') + 'next=' + encodeURIComponent(next);
  }
  return to;
}

function _pageLocation() {
  return typeof location === 'undefined' ? null : location;
}

// The page is leaving for the step; the caller's code after the await must
// not run, so the promise never settles.
function _goToSignInStep(url) {
  location.assign(url);
  return new Promise(() => {});
}

// signUp - POST /signup. Pass any extra signup_fields (configured in
// app.yaml's `auth.signup_fields`) as additional keys on the object:
//   await bm.auth.signUp({ email, password, first_name: 'Ada' })
async function signUp(fields) {
  const res = await request('POST', '/signup', fields);
  if (!res.ok) {
    throw apiError(res, 'Sign-up failed');
  }
  const step = signInStepURL('/signup', res, _pageLocation());
  if (step) return _goToSignInStep(step);
  return res.data?.user || null;
}

// passwordProblem - why the server would refuse this new password, in its
// words, or null when it would take it. Show it beside the field while the
// person types; the server checks again (validatePasswordComplexity).
function passwordProblem(password) {
  const text = String(password ?? '');
  let bytes = 0;
  for (const ch of text) { const c = ch.codePointAt(0); bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4; }
  if (bytes > 128) return 'Password must be at most 128 characters';
  const needs = [];
  if (bytes < 8) needs.push('at least 8 characters');
  if (!/[A-Z]/.test(text)) needs.push('an uppercase letter');
  if (!/[!-\/:-@[-`{-~]/.test(text)) needs.push('a punctuation mark such as !');
  if (!needs.length) return null;
  const last = needs.pop();
  return 'Password needs ' + (needs.length ? needs.join(', ') + ' and ' : '') + last;
}

// =================================================================
//  Passkeys - sign in with Face ID, Touch ID, Windows Hello or a phone.
// =================================================================
//   await bm.auth.passkey.register('MacBook', { password })   // signed in: add a passkey
//   await bm.auth.passkey.signIn()              // signed out: sign in
//   await bm.auth.passkey.list(); await bm.auth.passkey.remove(id)
// bm.auth.passkey.supported() is false where the browser has no WebAuthn.

function _b64uToBuf(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function _bufToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function _passkeyCall(method, path, body, fallback) {
  const res = await request(method, path, body);
  if (!res.ok) {
    throw apiError(res, fallback);
  }
  return res.data;
}

const passkey = {
  supported() {
    return typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials;
  },
  async register(name, proof) {
    // proof: { password } or { mfa_code } - adding a passkey re-confirms the account.
    // Optional within 10 minutes of signing in on this browser (e.g. with Google).
    const o = await _passkeyCall('POST', '/api/_auth/passkeys/register/options', proof || {}, 'Could not start passkey setup');
    const cred = await navigator.credentials.create({ publicKey: {
      ...o,
      challenge: _b64uToBuf(o.challenge),
      user: { ...o.user, id: _b64uToBuf(o.user.id) },
      excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: _b64uToBuf(c.id) })),
    } });
    const r = cred.response;
    return (await _passkeyCall('POST', '/api/_auth/passkeys/register', {
      id: cred.id, rawId: _bufToB64u(cred.rawId), type: cred.type, name: name || '',
      response: {
        clientDataJSON: _bufToB64u(r.clientDataJSON),
        attestationObject: _bufToB64u(r.attestationObject),
      },
    }, 'Could not save the passkey')).passkey;
  },
  async signIn() {
    const o = await _passkeyCall('POST', '/api/_auth/passkeys/login/options', {}, 'Could not start passkey sign-in');
    const cred = await navigator.credentials.get({ publicKey: {
      ...o,
      challenge: _b64uToBuf(o.challenge),
      allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: _b64uToBuf(c.id) })),
    } });
    const r = cred.response;
    const data = await _passkeyCall('POST', '/api/_auth/passkeys/login', {
      id: cred.id, rawId: _bufToB64u(cred.rawId), type: cred.type,
      response: {
        clientDataJSON: _bufToB64u(r.clientDataJSON),
        authenticatorData: _bufToB64u(r.authenticatorData),
        signature: _bufToB64u(r.signature),
        userHandle: r.userHandle ? _bufToB64u(r.userHandle) : '',
      },
    }, 'Passkey sign-in failed');
    // With auth.otp the passkey proves the account and the emailed code
    // still has to be entered before there is a session; a role that requires
    // MFA enrollment goes to the setup page first.
    const step = signInStepURL('/api/_auth/passkeys/login', { data }, _pageLocation());
    if (step) return _goToSignInStep(step);
    return data.user || null;
  },
  async list() {
    return (await _passkeyCall('GET', '/api/_auth/passkeys', undefined, 'Could not list passkeys')).passkeys || [];
  },
  async remove(id) {
    await _passkeyCall('DELETE', '/api/_auth/passkeys/' + _seg(id), undefined, 'Could not remove the passkey');
  },
};

export const auth = { me, signOut, refreshMe, signIn, signUp, passwordProblem, passkey };

// =================================================================
//  3. Users - public user-lookup (default-private)
// =================================================================

export const users = {
  async list(opts = {}) {
    const qs = new URLSearchParams();
    if (opts.limit)  qs.set('limit',  String(opts.limit));
    if (opts.offset) qs.set('offset', String(opts.offset));
    if (opts.include_deactivated) qs.set('include_deactivated', '1');
    const path = '/api/_auth/users' + (qs.toString() ? '?' + qs : '');
    const r = await api.get(path);
    return r.users || [];
  },
  async get(id) {
    return api.get(`/api/_auth/users/${_rowRef(id)}`);
  },
};

// =================================================================
//  4. Tables - CRUD for any model in schema.prisma
//     Usage: bm.table('messages').list() / .get(id) / .create({...})
//            .update(id, {...}) / .delete(id)
//
//     INTERCEPTORS: register transforms that mutate every
//     read/write opts before the request fires. Use case: multi-tenant
//     apps that need to inject `where[group_id]=N` on every query.
//
//       bm.table.before('read', opts => ({
//         ...opts,
//         where: { ...opts.where, group_id: currentGroupId() }
//       }));
//
//     Hooks: 'read' fires for list/get/count; 'write' fires for
//     create/update/delete. The hook receives (opts, ctx) where
//     ctx = { table, op } so an interceptor can scope by table.
//     Multiple hooks run in registration order, output of one feeds
//     the next. A multi-tenant app scopes every query this way and
//     stays on the typed client, with no list helper of its own
//     around api.get.
// =================================================================

const _tableHooks = { read: [], write: [] };
const _runHooks = (kind, opts, ctx) => {
  let cur = opts || {};
  for (const fn of _tableHooks[kind]) {
    try { cur = fn(cur, ctx) ?? cur; }
    catch (e) { console.warn('bm.table interceptor threw:', e); }
  }
  return cur;
};

// A row id goes into the path as written (apps pass `id + '?include=...'`),
// and the browser resolves dot segments, so an id taken from a URL param
// such as `../_auth/tokens/7` would aim the CSRF-bearing PATCH/DELETE/POST
// at another endpoint. Refuse dot segments and backslashes, judged after
// removing tab, LF and CR the way the URL parser does (`.\t.` is `..`).
function _rowRef(id) {
  const s = String(id);
  const path = s.split(/[?#]/, 1)[0].replace(/[\t\n\r]/g, '');
  if (path.includes('\\') || /(^|\/)(\.|%2e){1,2}(\/|$)/i.test(path)) {
    throw new Error('bm.table: invalid row id ' + JSON.stringify(s));
  }
  return s;
}

// One encoded path segment. encodeURIComponent leaves '.' alone, and an id of
// '..' would remove the segment before it (DELETE /api/docs/../permissions/x
// is DELETE /api/permissions/x), so '.' and '..' are refused.
function _seg(v) {
  const e = encodeURIComponent(String(v));
  if (e === '.' || e === '..') throw new Error('bm: invalid path segment ' + JSON.stringify(String(v)));
  return e;
}

// list() options it sends. Anything else (a filter written at the top level
// instead of under where:, a misspelled option) never reaches the server, so
// say so once per table and key instead of returning unfiltered rows quietly.
const _LIST_OPTS = new Set(['limit', 'offset', 'cursor', 'q', 'sort', 'order', 'orderBy', 'order_by',
  'include', 'fields', 'page', 'per_page', 'perPage', 'where']);
const _warnedListOpts = new Set();
function _warnUnknownListOpts(table, opts) {
  for (const k of Object.keys(opts || {})) {
    if (_LIST_OPTS.has(k) || _warnedListOpts.has(table + '\u0000' + k)) continue;
    _warnedListOpts.add(table + '\u0000' + k);
    console.warn(`bm.table('${table}').list(): option "${k}" is not sent. ` +
      `Filters go under where: { ${k}: ... }; list options are ${[..._LIST_OPTS].join(', ')}.`);
  }
}

// _listQuery is the query string of a list request, under the REST names.
function _listQuery(opts) {
  const qs = new URLSearchParams();
  if (opts.limit)  qs.set('limit',  String(opts.limit));
  if (opts.offset) qs.set('offset', String(opts.offset));
  if (opts.cursor != null) qs.set('cursor', String(opts.cursor));
  if (opts.q)      qs.set('q',      String(opts.q));
  if (opts.sort)   qs.set('sort',   String(opts.sort));
  if (opts.order)  qs.set('order',  String(opts.order));
  // The REST list parameters under their REST names: orderBy=col:dir,
  // include=rel,rel, page/per_page, fields=a,b.
  const orderBy = opts.orderBy ?? opts.order_by;
  if (orderBy) qs.set('orderBy', String(orderBy));
  const csv = (v) => (Array.isArray(v) ? v.join(',') : String(v));
  if (opts.include) qs.set('include', csv(opts.include));
  if (opts.fields)  qs.set('fields',  csv(opts.fields));
  if (opts.page != null) qs.set('page', String(opts.page));
  const perPage = opts.per_page ?? opts.perPage;
  if (perPage != null) qs.set('per_page', String(perPage));
  if (opts.where) {
    for (const [k, v] of Object.entries(opts.where)) {
      if (v !== undefined) qs.set(k, String(v));
    }
  }
  return qs;
}

// _rowsOf is the row list of an answer: offset lists are bare arrays,
// cursor/page lists use { data: [...] }, table adapters { rows: [...] }.
const _rowsOf = (r) => (Array.isArray(r) ? r : (r?.rows || r?.data));

// all() reads in id order by keyset pages, so it takes no order or page of
// its own.
const _ALL_REFUSED = ['sort', 'order', 'orderBy', 'order_by', 'limit', 'offset', 'cursor', 'page', 'per_page', 'perPage'];
const _ALL_PAGE = 500;
const _ALL_MAX_ROWS = 50000;

export function table(name) {
  if (!name || typeof name !== 'string') {
    throw new Error('bm.table(name) requires a string table name');
  }
  // Trim leading /api/ if the agent pasted a path; trim trailing slash.
  const t = name.replace(/^\/api\//, '').replace(/\/+$/, '');
  const base = `/api/${t}`;
  return {
    name: t,
    async list(opts = {}) {
      opts = _runHooks('read', opts, { table: t, op: 'list' });
      const qs = _listQuery(opts);
      _warnUnknownListOpts(t, opts);
      const path = base + (qs.toString() ? '?' + qs : '');
      const r = await api.get(path);
      return _rowsOf(r) || [];
    },
    // bm.table('x').all({ where, q, fields, include }) - every row that
    // matches, in id order, read page by page with the list's keyset cursor
    // (steady while rows are added or removed). More than maxRows matching
    // rows throws (err.code 'too_many_rows', the rows read so far in
    // err.rows): a part never passes for the whole.
    async all(opts = {}) {
      const { signal, maxRows, ...rest } = opts;
      for (const k of _ALL_REFUSED) {
        if (rest[k] != null) throw new Error(`bm.table('${t}').all(): ${k} is not accepted; all() reads every matching row in id order. Sort the result, or use list().`);
      }
      const max = Math.floor(Number(maxRows)) > 0 ? Math.floor(Number(maxRows)) : _ALL_MAX_ROWS;
      const { where, q, fields, include, ...other } = _runHooks('read', rest, { table: t, op: 'list' });
      _warnUnknownListOpts(t, other);
      const rows = [];
      let cursor = 0;
      for (;;) {
        const r = await api.get(`${base}?${_listQuery({ where, q, fields, include, limit: _ALL_PAGE, cursor })}`, { signal });
        const page = _rowsOf(r);
        if (!Array.isArray(page)) throw new Error(`${base} did not answer a list of rows`);
        for (const row of page) {
          if (rows.length >= max) {
            const err = new Error(`bm.table('${t}').all(): more than ${max} rows match. Narrow the filter, or raise maxRows.`);
            err.code = 'too_many_rows';
            err.rows = rows;
            throw err;
          }
          rows.push(row);
        }
        if (r.next_cursor == null || page.length === 0) return rows;
        cursor = r.next_cursor;
      }
    },
    get(id, opts = {}) {
      const merged = _runHooks('read', { ...opts, id }, { table: t, op: 'get' });
      const rowId = merged.id ?? id;
      const qs = new URLSearchParams();
      const csv = (v) => (Array.isArray(v) ? v.join(',') : String(v));
      if (merged.include) qs.set('include', csv(merged.include));
      if (merged.fields)  qs.set('fields',  csv(merged.fields));
      if (merged.as_of)   qs.set('as_of',   String(merged.as_of));
      const suffix = qs.toString() ? '?' + qs : '';
      return api.get(`${base}/${_rowRef(rowId)}${suffix}`);
    },
    create(body) {
      const opts = _runHooks('write', { body }, { table: t, op: 'create' });
      return api.post(base, opts.body ?? body);
    },
    update(id, body) {
      const opts = _runHooks('write', { id, body }, { table: t, op: 'update' });
      return api.patch(`${base}/${_rowRef(opts.id ?? id)}`, opts.body ?? body);
    },
    delete(id) {
      const opts = _runHooks('write', { id }, { table: t, op: 'delete' });
      return api.delete(`${base}/${_rowRef(opts.id ?? id)}`);
    },
    // bm.table('x').count({ where, q }) - TRUE row count, no LIMIT cap.
    //
    // Auto-CRUD list defaults to a 50-row page cap, so the length of a
    // list is not the number of rows in the table. This
    // hits /api/<table>?count=true which short-circuits the row fetch
    // server-side and returns just { count: N }. WHERE filters are
    // honored (`where`, `q`); LIMIT / page caps are not.
    async count(opts = {}) {
      opts = _runHooks('read', opts, { table: t, op: 'count' });
      const qs = new URLSearchParams({ count: '1' });
      if (opts.q) qs.set('q', String(opts.q));
      if (opts.where) {
        for (const [k, v] of Object.entries(opts.where)) {
          if (v !== undefined) qs.set(k, String(v));
        }
      }
      const r = await api.get(`${base}?${qs}`);
      return (r && typeof r.count === 'number') ? r.count : 0;
    },
    // Feature methods - TS gates them at compile time per TableFeatures.
    // At runtime they always exist; the server returns 4xx when the
    // table doesn't actually support the operation.
    restore:  (id)               => api.post(`${base}/${_rowRef(id)}/restore`),
    versions: (id)               => api.get(`${base}/${_rowRef(id)}/versions`),
    revertTo: (id, version)      => api.post(`${base}/${_rowRef(id)}/revert/${_rowRef(version)}`),
  };
}

// Interceptor surface - attached to the table function itself so the
// call site reads `bm.table.before('read', fn)`. Two hook points:
//
//   'read'   fires for list / get / count   - receives (opts, ctx)
//   'write'  fires for create / update / delete - receives (opts, ctx)
//
// Hooks run in registration order; each hook's return value feeds the
// next. Returning undefined keeps the previous opts (so `() => {}` is
// a no-op, not a wipe). Throwing logs a warning + continues - never
// aborts the request, never silently drops data.
table.before = function (kind, fn) {
  if (kind !== 'read' && kind !== 'write') {
    throw new Error("bm.table.before(kind, fn): kind must be 'read' or 'write'");
  }
  if (typeof fn !== 'function') {
    throw new Error('bm.table.before(kind, fn): fn must be a function');
  }
  _tableHooks[kind].push(fn);
  // Return an unsubscribe so a feature module can undo its own
  // interceptor on teardown (test cleanup, dynamic provider swap).
  return () => {
    const i = _tableHooks[kind].indexOf(fn);
    if (i >= 0) _tableHooks[kind].splice(i, 1);
  };
};
table.clearHooks = function () {
  _tableHooks.read.length = 0;
  _tableHooks.write.length = 0;
};

// =================================================================
//  5. Live - SSE invalidation, NAMED event-aware
//
// The framework emits `event: change\ndata: {...}` - a NAMED event.
// EventSource.onmessage only catches DEFAULT events, so wiring onmessage
// alone silently drops every framework broadcast. bm.live() wires BOTH
// listeners so this trap is impossible.
//
// Usage:
//   const stop = bm.live('messages', ev => render(...));
//   stop(); // unsubscribe + close connection
//   const stop2 = bm.live('*', ev => log(ev)); // every table
// =================================================================

const _liveConns = new Map(); // share one EventSource per page

function liveBus() {
  if (_liveConns.has('__bus__')) {
    const bus = _liveConns.get('__bus__');
    bus.ensure();
    return bus;
  }
  const subs = new Set();
  let es = null;
  const reconnect = (connect = true) => {
    if (es) es.close();
    es = null;
    if (!connect) return;
    const current = es = new EventSource('/sse/events');
    const fire = (raw) => {
      if (es !== current) return; // queued event from a previous session
      let data;
      try { data = JSON.parse(raw); } catch { return; }
      subs.forEach(fn => { try { fn(data); } catch (e) { console.error(e); } });
    };
    current.addEventListener('change', e => fire(e.data));
    current.addEventListener('session_changed', () => { if (es === current) sessionChanged(); });
    current.onmessage = e => fire(e.data);
    current.onerror = () => { /* EventSource auto-reconnects */ };
  };
  const bus = { subs, reconnect, ensure: () => { if (!es) reconnect(); }, close: () => reconnect(false) };
  reconnect();
  _liveConns.set('__bus__', bus);
  return bus;
}

export function live(tableOrStar, cb) {
  if (typeof cb !== 'function') {
    throw new Error('bm.live(table, callback) requires a function');
  }
  const bus = liveBus();
  const handler = (data) => {
    // table === '' means "generic refresh hint for an owner-scoped table
    // you can't see the row of." `*` subscribers always get it.
    if (tableOrStar === '*' ||
        data.table === tableOrStar ||
        data.action === 'refresh') {
      cb(data);
    }
  };
  bus.subs.add(handler);
  return () => {
    bus.subs.delete(handler);
    if (bus.subs.size === 0) bus.close();
  };
}

// bm.live.scoped(table, fetchAndRender, opts) - `live()` with the
// production-grade plumbing baked in:
//
//   - **Serialized callbacks**: one fetchAndRender runs at a time per
//     subscription. Events during a pending callback queue one trailing
//     refresh, so an older callback cannot overwrite a newer callback's
//     render. The returned promise must cover all fetch and render work.
//
//   - **Trailing-edge debounce**: bursts of events coalesce into a
//     single fetch fired `debounce` ms after the LAST event. Avoids
//     N round-trips for N events; the framework's SSE fan-out is
//     intentionally chatty (every CRUD mutation emits) so debouncing
//     downstream is the right pattern.
//
// `fetchAndRender` is called with no args; it should read whatever
// data it needs (auto-CRUD list, custom flow, whatever) and update
// the DOM. Its returned promise is awaited; other values are ignored.
// Errors are caught + logged. Detached work and separate subscriptions
// are not serialized. A callback that never settles blocks its queue.
//
// Returns an unsubscribe function. Calling it stops the SSE
// subscription AND cancels pending/queued fetches. An already-running
// callback cannot be cancelled; callers must guard its teardown effects.
//
//   const unsub = bm.live.scoped('messages', refreshChat, { debounce: 60 });
//   // ... later
//   unsub();
live.scoped = function liveScoped(tableOrStar, fetchAndRender, opts) {
  if (typeof fetchAndRender !== 'function') {
    throw new Error('bm.live.scoped(table, fetchAndRender, opts) requires a function');
  }
  const debounceMs = (opts && typeof opts.debounce === 'number') ? opts.debounce : 60;
  let running = false, queued = false, stopped = false;
  let pendingTimer = null;

  const runFetch = async () => {
    pendingTimer = null;
    if (stopped) return;
    if (running) { queued = true; return; }
    running = true;
    try {
      const result = inBackground(fetchAndRender);
      if (result && typeof result.then === 'function') {
        await result;
      }
    } catch (err) {
      console.warn('[bm.live.scoped] fetchAndRender threw:', err);
    } finally {
      running = false;
      if (queued && !stopped) {
        queued = false;
        schedule();
      }
    }
  };

  const schedule = () => {
    if (stopped) return;
    if (pendingTimer != null) clearTimeout(pendingTimer);
    pendingTimer = setTimeout(runFetch, debounceMs);
  };

  // Prime through the debounce window so the caller doesn't need to
  // double-call: `bm.live.scoped('x', refresh); refresh();`. Just
  // pass the renderer and we'll prime the view on mount.
  schedule();

  const unsub = live(tableOrStar, () => schedule());

  // Visibility hook: when the tab returns to foreground, fire a
  // fresh fetch - many SSE events get dropped by browsers that
  // sleep the page while it's backgrounded.
  let visibilityHandler = null;
  if (typeof document !== 'undefined') {
    visibilityHandler = () => {
      if (!document.hidden) schedule();
    };
    document.addEventListener('visibilitychange', visibilityHandler);
  }

  return () => {
    stopped = true;
    queued = false;
    unsub();
    if (pendingTimer != null) {
      clearTimeout(pendingTimer);
      pendingTimer = null;
    }
    if (visibilityHandler && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', visibilityHandler);
    }
  };
};

// =================================================================
//  6. Rooms - WebSocket room broadcast (chat, presence, WebRTC signaling)
//
// Broadcasts deliver across the users of one app.
// Multi-tenant isolation (groups: config) still applies.
//
// Usage:
//   const room = bm.room('lobby');
//   room.on('hello',   (payload, from) => greet(from));
//   room.onAny((payload, from) => log(payload));
//   room.on('bm:status', s => setBadge(s.state));  // open / reconnecting / closed
//   room.on('bm:error',  e => toast(e.message));     // e.g. not a member
//   room.send({ kind: 'hello' });
//   room.leave();
//
// One WebSocket per room. A dropped socket (app restart, env change, the
// server's heartbeat close after sign-out or a tenant switch) reconnects with
// jittered exponential backoff (0.5 s doubling, 30 s ceiling; ten stable
// seconds start it over) and joins the room again. Messages others sent
// while it was down are not replayed: refetch durable state on
// {state:'open', reconnected:true}. It stops for good after leave(), a
// refused join ({type:'error'} from the server: ws_rooms membership) or a
// refused handshake (401/403). Sends while not open are queued (16 max,
// sent in order after the join); send() throws once the room is closed or
// the queue is full, so nothing is dropped silently. SDK events carry
// from === null; peers' frames never do.
// =================================================================

const ROOM_QUEUE_MAX = 16;       // below the server's 20 frames/s per connection
const ROOM_RETRY_BASE_MS = 500;
const ROOM_RETRY_MAX_MS = 30000;
const ROOM_STABLE_MS = 10000;
const ROOM_JOIN_ACK_MS = 3000;  // a server that does not confirm joins counts as joined after this

// The server's refused-join bodies (websocket.go), as stable codes.
function roomErrorCode(body) {
  if (body === 'not a member of this room') return 'not_member';
  if (body === 'too many rooms on this connection') return 'too_many_rooms';
  return 'join_refused';
}

function roomError(code, message, name) {
  const err = new Error(message);
  err.code = code;
  err.room = name;
  return err;
}

export function room(name) {
  if (!name || typeof name !== 'string') {
    throw new Error('bm.room(name) requires a string room name');
  }
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const url = `${proto}://${location.host}/ws`;
  const namedHandlers = new Map(); // kind -> Set<fn>
  const anyHandlers = new Set();
  let queue = [];          // serialized broadcast frames waiting for the next join
  let ws = null;
  let state = 'connecting'; // 'connecting' | 'open' | 'reconnecting' | 'closed'
  let closedReason = null;
  let attempt = 0;
  let everOpened = false;
  let timer = null;        // the one pending timer: the next connect, or the join confirmation
  let gen = 0;             // bumps on every new socket or close; stale callbacks compare

  const dispatch = (kind, payload, from) => {
    const set = namedHandlers.get(kind);
    if (set) [...set].forEach(fn => { try { fn(payload, from); } catch (e) { console.error(e); } });
    [...anyHandlers].forEach(fn => { try { fn(payload, from, kind); } catch (e) { console.error(e); } });
  };
  const setStatus = (next, info) => {
    state = next;
    dispatch('bm:status', Object.assign({ state: next }, info), null);
  };
  const dropSocket = () => {
    gen++;
    if (timer !== null) { clearTimeout(timer); timer = null; }
    if (ws && ws.readyState <= WebSocket.OPEN) { try { ws.close(1000); } catch { /* already closing */ } }
  };
  const finish = (reason, info) => {
    if (state === 'closed') return;
    if (reason === 'left' && ws && ws.readyState === WebSocket.OPEN) {
      try { ws.send(JSON.stringify({ type: 'leave', room: name })); } catch { /* closing anyway */ }
    }
    dropSocket();
    if (reason === 'left') _sessionListeners.delete(onSession);
    const unsent = queue.length;
    queue = [];
    closedReason = reason;
    setStatus('closed', Object.assign({ reason }, info, unsent ? { unsent } : {}));
  };
  const retry = (info) => {
    const ceiling = Math.min(ROOM_RETRY_MAX_MS, ROOM_RETRY_BASE_MS * Math.pow(2, attempt));
    const delay = Math.round(ceiling / 2 + Math.random() * ceiling / 2);
    attempt++;
    // Arm the timer before telling handlers, so a leave() from a status
    // handler cancels it.
    timer = setTimeout(connect, delay);
    setStatus('reconnecting', Object.assign({ attempt, retryIn: delay }, info));
  };
  // A handshake that failed before opening: browsers hide the HTTP status,
  // so ask /ws with a plain GET. 401/403 are the upgrade's own refusals and
  // cannot change by retrying; 400 (it would upgrade), 429, 5xx and network
  // errors (a restart in progress) are transient.
  const probe = () => (typeof fetch === 'function'
    ? fetch('/ws', { credentials: 'same-origin', cache: 'no-store' }).then(r => r.status, () => 0)
    : Promise.resolve(0));

  function connect() {
    timer = null;
    if (state === 'closed') return;
    const my = ++gen;
    let openedAt = -1;
    const sock = ws = new WebSocket(url);
    sock.onopen = () => {
      if (my !== gen) return;
      openedAt = Date.now();
      sock.send(JSON.stringify({ type: 'join', room: name, ack: true }));
      // The server handles frames in order, so these reach the joined room.
      const pending = queue;
      queue = [];
      pending.forEach(frame => sock.send(frame));
      timer = setTimeout(joined, ROOM_JOIN_ACK_MS);
    };
    // 'open' means the server has this connection in the room: whatever is
    // sent to the room from here on arrives.
    const joined = () => {
      if (my !== gen || state === 'open') return;
      if (timer !== null) { clearTimeout(timer); timer = null; }
      const reconnected = everOpened;
      everOpened = true;
      setStatus('open', reconnected ? { reconnected: true } : {});
    };
    sock.onmessage = (ev) => {
      if (my !== gen) return;
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'error') {
        // An error frame with `tables` answers a table subscribe sent on
        // this socket (unknown table names): it is not about the room.
        if (Array.isArray(msg.tables)) return;
        // Every other error frame refuses a join; on this room's own
        // connection that refusal is final.
        const message = typeof msg.body === 'string' && msg.body ? msg.body : 'room error';
        const code = roomErrorCode(msg.body);
        dispatch('bm:error', { code, message, room: msg.room || name }, null);
        if (!msg.room || msg.room === name) finish('refused');
        return;
      }
      if (msg.type === 'joined') {
        if (msg.room === name) joined();
        return;
      }
      if (msg.type === 'session_changed') {
        sessionChanged();
        return;
      }
      if (msg.type !== 'message' && msg.type !== 'presence') return;
      const payload = msg.payload || {};
      const from = msg.from;
      const kind = payload.kind || msg.type; // 'presence' has no kind
      dispatch(kind, payload, from);
    };
    sock.onerror = () => { /* onclose follows */ };
    sock.onclose = (ev) => {
      if (my !== gen) return;
      if (timer !== null) { clearTimeout(timer); timer = null; }
      const code = ev && ev.code;
      if (openedAt >= 0) {
        if (Date.now() - openedAt >= ROOM_STABLE_MS) attempt = 0;
        retry({ code });
        return;
      }
      probe().then((status) => {
        if (my !== gen || state === 'closed') return;
        if (status === 401 || status === 403) {
          const reason = status === 401 ? 'unauthorized' : 'forbidden';
          dispatch('bm:error', { code: reason, message: `the server refused the WebSocket connection (HTTP ${status})`, room: name }, null);
          finish(reason);
          return;
        }
        retry(status ? { code, http: status } : { code });
      });
    };
  }

  // The socket carries the session it opened with. When the page's session
  // changes (bm.auth sign-in/out, tenant switch, act-as), open a fresh one,
  // like the bm.live stream; a refused room gets another try with the new
  // identity. A room the app left stays closed.
  function onSession() {
    if (closedReason === 'left') return;
    dropSocket();
    attempt = 0;
    closedReason = null;
    if (everOpened) setStatus('reconnecting', { attempt: 0, retryIn: 0 });
    else state = 'connecting';
    connect();
  }
  _sessionListeners.add(onSession);
  connect();

  const client = {
    name,
    /** 'connecting' | 'open' | 'reconnecting' | 'closed' */
    get state() { return state; },
    /** The current (or last) WebSocket; it changes on reconnect. */
    get raw() { return ws; },
    on(kind, fn) {
      if (!namedHandlers.has(kind)) namedHandlers.set(kind, new Set());
      namedHandlers.get(kind).add(fn);
      return client;
    },
    onAny(fn) { anyHandlers.add(fn); return client; },
    off(kind, fn) {
      namedHandlers.get(kind)?.delete(fn);
      return client;
    },
    // true: written to the open socket; false: queued for the next join.
    send(payload) {
      if (state === 'closed') {
        throw roomError('room_closed', `bm.room('${name}') is closed (${closedReason}); call bm.room() to join again`, name);
      }
      const frame = JSON.stringify({ type: 'broadcast', room: name, payload });
      // An open socket has sent its join already (onopen).
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(frame);
        return true;
      }
      if (queue.length >= ROOM_QUEUE_MAX) {
        throw roomError('room_queue_full', `bm.room('${name}') is not connected and already holds ${ROOM_QUEUE_MAX} unsent messages`, name);
      }
      queue.push(frame);
      return false;
    },
    leave() { finish('left'); },
  };
  return client;
}

// =================================================================
//  7. Flows - per-flow methods generated from flows.yaml
//
// At runtime there's no per-flow client - the agent calls
// bm.flows.<flowName>(params, body), which routes to the URL by
// looking up a runtime registry written by the type generator at
// /_internal/flows.json. We Proxy() the lookup so unknown names
// throw a clear runtime error to match the TS error.
//
// params fill the route's :path segments; a GET or HEAD flow takes the rest
// as its query string (it has no body): bm.flows.img({ id: 7, kind: 'png' })
// → GET /api/img/7?kind=png. The call resolves what responseData reads: the
// parsed JSON, the text of a text/* answer (a CSV), or a Blob for any other
// type (the image or PDF a run: proxy or run: serve_file flow answers).
// =================================================================

let _flowsRegistry = null;
async function loadFlowsRegistry() {
  if (_flowsRegistry !== null) return _flowsRegistry;
  try {
    const r = await fetch('/_internal/flows.json', { credentials: 'same-origin', cache: 'no-store' });
    if (r.ok) _flowsRegistry = await r.json();
    else _flowsRegistry = {};
  } catch { _flowsRegistry = {}; }
  return _flowsRegistry;
}

// Registry keys are camelCase (company_setup / company-setup → companySetup;
// bm_types.go flowSDKName is the same rule). Accept snake_case and
// kebab-case spellings too - agents naturally write bm.flows.company_setup
// when the file is flows/company-setup.yaml, and making the obvious spelling
// work beats making them learn the mapping.
function camelizeFlowName(name) {
  const parts = String(name).split(/[-_]+/).filter(Boolean);
  if (!parts.length) return name;
  return parts.map((p, i) => (i === 0 ? p.charAt(0).toLowerCase() : p.charAt(0).toUpperCase()) + p.slice(1)).join('');
}

// Own keys only: a name such as 'constructor' must not resolve through the
// prototype chain of the parsed registry.
function flowRegistryEntry(reg, name) {
  const own = (k) => (Object.prototype.hasOwnProperty.call(reg, k) ? reg[k] : undefined);
  return own(name) || own(camelizeFlowName(name));
}

// flowRequestPath builds the URL a flow call requests. Each `:name` path
// segment takes params[name] (else query[name]) as one encoded segment (never '.' or '..').
// For a GET or HEAD flow (`query` not null) the params no segment used go in
// the query string, where the flow binds them, followed by the fields of
// `query` (the body a caller passed; FlowForm and FlowButton pass one) that
// params did not name. Objects and arrays travel as JSON text, as a JSON body
// binds them; null and undefined are left out. A flow with a body passes null.
function flowRequestPath(template, params, query) {
  const used = new Set();
  let path = String(template || '').split('/').map((seg) => {
    if (seg[0] !== ':') return seg;
    const name = seg.slice(1);
    // A GET body naming the path parameter fills it too: repeating it in the
    // query would conflict with the routed value (400).
    const own = (o) => o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, name);
    const src = own(params) ? params : (own(query) && query[name] != null ? query : null);
    if (!src) return seg;
    used.add(name);
    return _seg(src[name]);
  }).join('/');
  if (!query) return path;
  const pairs = [];
  const add = (k, v) => {
    if (used.has(k) || v === undefined || v === null) return;
    used.add(k);
    const text = typeof v !== 'object' ? String(v)
      : typeof v.toJSON === 'function' ? String(v.toJSON()) : JSON.stringify(v);
    pairs.push(encodeURIComponent(k) + '=' + encodeURIComponent(text));
  };
  for (const [k, v] of Object.entries(params)) add(k, v);
  for (const [k, v] of Object.entries(query)) add(k, v);
  if (pairs.length) path += (path.includes('?') ? '&' : '?') + pairs.join('&');
  return path;
}

export const flows = new Proxy({}, {
  get(_target, flowName) {
    if (typeof flowName !== 'string') return undefined;
    return async (params = {}, body) => {
      let reg = await loadFlowsRegistry();
      let entry = flowRegistryEntry(reg, flowName);
      if (!entry) {
        // The registry lists only flows THIS caller may call, so one loaded
        // before sign-in (or before a role grant) can be missing the flow.
        // Refetch once before reporting it as undeclared.
        _flowsRegistry = null;
        reg = await loadFlowsRegistry();
        entry = flowRegistryEntry(reg, flowName);
      }
      if (!entry) {
        const available = Object.keys(reg).sort();
        const call = (n) => (/^[A-Za-z_$][\w$]*$/.test(n) ? `bm.flows.${n}()` : `bm.flows[${JSON.stringify(n)}]()`);
        const listing = available.length
          ? `Available flows: ${available.map(call).join(', ')}.`
          : 'No flows are registered (flows.yaml / flows/*.yaml define none with on.request triggers).';
        throw new Error(
          `bm.flows.${flowName} is not declared in flows.yaml. ${listing} ` +
          `Note: a single-job file flows/company-setup.yaml registers as bm.flows.companySetup ` +
          `(file name, camelCased) - snake/kebab spellings of the same name also resolve.`
        );
      }
      const method = (entry.method || 'POST').toUpperCase();
      const noBody = method === 'GET' || method === 'HEAD';
      if (noBody && body !== undefined && body !== null && (typeof body !== 'object' || Array.isArray(body))) {
        throw new Error(`bm.flows.${flowName} is a ${method} flow: pass its inputs as fields of params, which are sent as the query string (a ${method} request has no body).`);
      }
      const path = flowRequestPath(entry.path, params || {}, noBody ? (body || {}) : null);
      const res = await request(method, path, noBody ? undefined : body);
      if (!res.ok) throw apiError(res, `flow ${flowName} failed (${res.status})`);
      // Async flows return {job_id, status_url} - wrap into a Job handle.
      if (res.data && res.data.job_id && res.data.status_url) {
        return makeJob(res.data.job_id, res.data.status_url);
      }
      return res.data;
    };
  }
});

// =================================================================
//  8. Workflows - typed state-machine client
//     bm.workflow('orders', 7).transitionTo('shipped')
//     bm.workflow('orders', 7).available()
//     bm.workflow('orders', 7).current()
// =================================================================

export function workflow(table, id) {
  if (!table || id === undefined || id === null) {
    throw new Error('bm.workflow(table, id) requires both args');
  }
  const base = `/api/${_seg(table)}/${_seg(id)}`;
  return {
    table,
    id,
    // Server expects { to: <newState>, comment? } (workflows.go handleTransition)
    // and answers { status: 'transitioned', from, to, id }.
    transitionTo: (state, comment) => api.post(`${base}/transition`, comment ? { to: state, comment } : { to: state }),
    // { current, transitions: [{ to, role? }] } (handleAvailableTransitions).
    available:    () => api.get(`${base}/transitions`),
    // The transitions endpoint reads the workflow's own field (workflows.yaml
    // field:), whatever it is named; reading row.state ?? row.status would miss
    // any other field. It needs a signed-in caller, so an anonymous reader of
    // a public table falls back to the row.
    current:      async () => {
      const res = await request('GET', `${base}/transitions`);
      if (res.status === 401) {
        const row = await api.get(base);
        return row?.state ?? row?.status;
      }
      return (await unwrap(res))?.current;
    },
  };
}

// =================================================================
//  9. Aggregates - materialized SQL values
//     bm.aggregate('total_revenue')   → scalar
//     bm.aggregates.all()              → { name: value, ... }
// =================================================================

// The framework exposes /api/_aggregates as a single list endpoint -
// no per-name route. We fetch the whole list (cheap, ~N rows) and
// pick out the one the caller asked for. The list is cached on the
// server side so this is one round-trip then a hash lookup.
export async function aggregate(name) {
  const r = await api.get('/api/_aggregates');
  const list = (r && (r.aggregates || r)) || [];
  if (Array.isArray(list)) {
    const hit = list.find(a => a && a.name === name);
    return hit ? (hit.value ?? null) : null;
  }
  // Map shape: { name: value }
  return (r && r[name] !== undefined) ? r[name] : null;
}

export const aggregates = {
  get: aggregate,
  async all() {
    const r = await api.get('/api/_aggregates');
    const list = (r && (r.aggregates || r)) || [];
    if (!Array.isArray(list)) return r;
    return Object.fromEntries(list.map(a => [a.name, a.value]));
  },
};

// =================================================================
//  10. Jobs - async-flow status + wait helper
// =================================================================

function makeJob(jobId, statusUrl) {
  const statusPath = statusUrl || `/api/_jobs/${_seg(jobId)}/status`;
  return {
    job_id: jobId,
    status_url: statusUrl,
    status: () => api.get(statusPath),
    wait: (opts = {}) => waitForJob(jobId, { ...opts, statusUrl }),
  };
}

async function waitForJob(jobId, { intervalMs = 1000, timeoutMs = 5 * 60 * 1000, statusUrl = '' } = {}) {
  const statusPath = statusUrl || `/api/_jobs/${_seg(jobId)}/status`;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const status = await api.get(statusPath);
    if (status.status === 'completed') return status.result;
    if (status.status === 'failed') {
      const err = new Error(status.error || `job ${jobId} failed`);
      err.status = status; throw err;
    }
    await new Promise(r => setTimeout(r, intervalMs));
  }
  throw new Error(`job ${jobId} timed out after ${timeoutMs}ms`);
}

export const jobs = {
  // statusUrl is the tokenized URL returned by an async flow's submit
  // response. Without it, the bare /api/_jobs/{id}/status path 404s for any
  // non-admin caller (the status endpoint requires the capability token), so
  // always pass through the server-issued status_url when polling outside an
  // admin session.
  status: (jobId, statusUrl) =>
    api.get(statusUrl || `/api/_jobs/${_seg(jobId)}/status`),
  wait: waitForJob,
};

// =================================================================
//  11. Notifications - in-app inbox
// =================================================================

export const notifications = {
  async list(opts = {}) {
    const qs = new URLSearchParams();
    if (opts.limit)  qs.set('limit',  String(opts.limit));
    if (opts.offset) qs.set('offset', String(opts.offset));
    if (opts.unread) qs.set('unread', '1');
    const path = '/api/_notifications' + (qs.toString() ? '?' + qs : '');
    const r = await api.get(path);
    return Array.isArray(r) ? r : (r.notifications || []);
  },
  markRead:    (id) => api.patch(`/api/_notifications/${_seg(id)}/read`),
  markAllRead: ()   => api.post('/api/_notifications/read-all'),
  delete:      (id) => api.delete(`/api/_notifications/${_seg(id)}`),
  // Events carry no rows. Drain an ID cursor (including rows already marked
  // read by another tab), coalescing insert events into one paginated fetch.
  onNew(cb) {
    let active = true, current;
    const isCurrent = state => active && current === state && state.revision === _authRevision;
    const initialize = state => api.get('/api/_notifications?limit=1')
      .then((result) => {
        if (isCurrent(state) && Number.isSafeInteger(result.latest_id) && result.latest_id >= 0) {
          state.lastSeen = result.latest_id;
        }
      })
      .catch(() => {});
    // Each session owns its baseline, cursor and pending drain. A delayed old
    // response must neither publish private rows nor stall the next account.
    const reset = (enabled = true) => {
      const state = current = { revision: _authRevision, enabled, lastSeen: null, pending: false, running: false };
      state.ready = enabled ? initialize(state) : Promise.resolve();
    };
    _sessionListeners.add(reset);
    reset();
    const drain = async state => {
      if (state.running || !isCurrent(state)) return;
      state.running = true;
      try {
        await state.ready;
        if (!isCurrent(state)) return;
        if (state.lastSeen === null) {
          state.ready = initialize(state);
          await state.ready;
          if (!isCurrent(state) || state.lastSeen === null) return;
        }
        while (isCurrent(state) && state.pending) {
          state.pending = false;
          while (isCurrent(state)) {
            const result = await api.get(`/api/_notifications?limit=100&after_id=${state.lastSeen}`);
            if (!isCurrent(state)) return;
            const rows = result.notifications || [];
            let advanced = false;
            for (const n of rows) {
              if (!isCurrent(state)) return;
              if (!Number.isSafeInteger(n.id) || n.id <= state.lastSeen) continue;
              state.lastSeen = n.id; advanced = true;
              try { cb(n); } catch (e) { console.error(e); }
            }
            if (rows.length < 100 || !advanced) break;
          }
        }
      } catch (_) { /* Retry from the last delivered ID on the next event. */ }
      finally { state.running = false; }
    };
    const stop = live('_benmore_notifications', (ev) => {
      if (ev.action !== 'insert' || !current.enabled) return;
      current.pending = true;
      void drain(current);
    });
    return () => { active = false; _sessionListeners.delete(reset); stop(); };
  },
};

// =================================================================
//  11b. Push - notifications on the device (push: in app.yaml)
// =================================================================
//
//   if (bm.push.supported()) await bm.push.subscribe();   // from a click or tap
//   await bm.push.status();     // { supported, enabled, permission, subscribed }
//   await bm.push.unsubscribe();
//
// With `push: true` in app.yaml, every notification stored for the
// user (bm.notifications) is also sent to the devices they subscribed.
// subscribe() asks for the browser's notification permission, so call it
// from a click or tap. iOS and iPadOS deliver push only to an app added to
// the Home Screen. A device is bound to the session that subscribed it: it
// stops receiving after sign-out, and bm.push binds it to the new session by
// itself after the next sign-in (_pushRebind).

const _pushSupported = () => typeof window !== 'undefined' && typeof navigator !== 'undefined'
  && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;

// The app's push key, or null when web push is off or nobody is signed in.
async function _pushConfig() {
  const res = await api.raw.get('/api/_push/config');
  return res.ok && res.data && res.data.public_key ? res.data : null;
}

// The active service worker (the one the framework serves at /sw.js).
async function _pushWorker() {
  const existing = await navigator.serviceWorker.getRegistration();
  if (!existing) await navigator.serviceWorker.register('/sw.js');
  return Promise.race([
    navigator.serviceWorker.ready,
    new Promise((_, reject) => setTimeout(() => reject(new Error('The service worker did not become active')), 10000)),
  ]);
}

// A subscription made with another key (the app's key changed) cannot
// receive: it is replaced. A browser that does not report the key is trusted.
function _pushSameKey(sub, publicKey) {
  const key = sub.options && sub.options.applicationServerKey;
  return !key || _bufToB64u(key) === publicKey;
}

async function _pushSubscribeWith(reg, cfg) {
  let sub = await reg.pushManager.getSubscription();
  if (sub && !_pushSameKey(sub, cfg.public_key)) { await sub.unsubscribe(); sub = null; }
  if (!sub) {
    sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: _b64uToBuf(cfg.public_key) });
  }
  return sub;
}

// Binds an already subscribed device to the current session. Runs when the
// page loads and after a sign-in; does nothing (and asks nothing) unless the
// permission was granted and the browser holds a subscription.
function _pushRebind() {
  if (!_pushSupported() || Notification.permission !== 'granted') return;
  navigator.serviceWorker.getRegistration()
    .then((reg) => reg && reg.pushManager.getSubscription().then(async (sub) => {
      if (!sub) return;
      const cfg = await _pushConfig();
      if (!cfg || (cfg.bound && _pushSameKey(sub, cfg.public_key))) return;
      const current = await _pushSubscribeWith(reg, cfg);
      await api.raw.post('/api/_push/subscriptions', current.toJSON());
    }))
    .catch(() => {});
}

export const push = {
  supported: _pushSupported,
  async status() {
    if (!_pushSupported()) return { supported: false, enabled: false, permission: 'unsupported', subscribed: false };
    const cfg = await _pushConfig();
    const reg = await navigator.serviceWorker.getRegistration();
    const sub = reg ? await reg.pushManager.getSubscription() : null;
    return { supported: true, enabled: !!cfg, permission: Notification.permission, subscribed: !!cfg && !!sub && Notification.permission === 'granted' };
  },
  async subscribe() {
    if (!_pushSupported()) {
      throw Object.assign(new Error('This browser does not support web push (on iOS and iPadOS, add the app to the Home Screen first)'), { code: 'push_unsupported' });
    }
    const cfg = await _pushConfig();
    if (!cfg) {
      throw Object.assign(new Error('Web push is not enabled for this app, or nobody is signed in'), { code: 'push_not_enabled' });
    }
    const permission = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
    if (permission !== 'granted') {
      throw Object.assign(new Error('The notification permission was not granted'), { code: 'push_permission_' + permission });
    }
    const sub = await _pushSubscribeWith(await _pushWorker(), cfg);
    await api.post('/api/_push/subscriptions', sub.toJSON());
    return { subscribed: true };
  },
  async unsubscribe() {
    if (!_pushSupported()) return { subscribed: false };
    const reg = await navigator.serviceWorker.getRegistration();
    const sub = reg ? await reg.pushManager.getSubscription() : null;
    if (sub) {
      // The server row first: a browser that already forgot the
      // subscription could no longer name it.
      const res = await request('DELETE', '/api/_push/subscriptions', { endpoint: sub.endpoint });
      if (!res.ok && res.status !== 404) throw apiError(res, `HTTP ${res.status}`);
      await sub.unsubscribe();
    }
    return { subscribed: false };
  },
};

if (typeof window !== 'undefined') _pushRebind();

// =================================================================
//  12. Upload - multipart file upload
// =================================================================

// The framework's upload handler accepts CSRF in EITHER the header
// OR a `_csrf` form field. Sending both makes the call work whether
// the deployed framework version honors header-CSRF for multipart
// (newer) or only form-CSRF (older).
export async function upload(file, opts = {}) {
  if (csrfStale(CSRF_META())) await refreshCSRF();
  const send = () => {
    const csrf = CSRF_META();
    const fd = new FormData();
    fd.append('file', file, opts.filename || (file.name || 'upload'));
    if (opts.kind) fd.append('kind', opts.kind);
    if (csrf) fd.append('_csrf', csrf);
    const headers = new Headers({ 'X-CSRF-Token': csrf });
    setTenantHeader(headers, '/api/_upload');
    return fetch('/api/_upload', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: fd,
    });
  };
  let res = await send();
  if (!res.ok) {
    // Same Error shape as bm.api: a proxy's HTML "413 Request Entity Too
    // Large" page stays in err.body, not in the message.
    let data = await responseData(res, 'POST');
    // A token refused for a reason its age does not show (see refreshCSRF):
    // nothing was stored, so the file is sent once more with a fresh token.
    if (csrfRefused(res.status, data) && await refreshCSRF()) {
      res = await send();
      if (res.ok) return res.json();
      data = await responseData(res, 'POST');
    }
    observeTenantRefusal(res.status, data);
    throw apiError({ status: res.status, data, retryAfter: retryAfterSeconds(res) }, `upload failed (HTTP ${res.status})`);
  }
  return res.json();
}

// =================================================================
//  13. Audit log (admin endpoint)
// =================================================================

export const audit = {
  async list(filter = {}) {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(filter)) {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    }
    const path = '/api/_audit' + (qs.toString() ? '?' + qs : '');
    const r = await api.get(path);
    return Array.isArray(r) ? r : (r.entries || []);
  },
};

// =================================================================
//  14. Permissions - per-row ACLs
// =================================================================

// Permission enum matches the framework's permissionLevel map:
// 'view' | 'edit' | 'delete' | 'admin' (see permissions.go).
// Body shape: { email, permission, expires_at? }.
export const permissions = {
  share:  (table, id, email, permission = 'view', expires_at) =>
    api.post(`/api/${_seg(table)}/${_seg(id)}/share`,
             { email, permission, ...(expires_at ? { expires_at } : {}) }),
  revoke: (table, id, email) =>
    api.delete(`/api/${_seg(table)}/${_seg(id)}/permissions/${_seg(email)}`),
  list:   (table, id) =>
    api.get(`/api/${_seg(table)}/${_seg(id)}/permissions`),
};

// =================================================================
//  15. Signed URLs - time-limited file access
// =================================================================

// The framework exposes GET /api/_signed_url?path=...&expires_in=...
// (signed_urls.go).
// signedUrl(path, opts) - mint a time-limited URL for a file.
//   opts can be a number (ttlSeconds, back-compat) OR
//   { ttlSeconds?, record?: { table, id } }. ttlSeconds is whole seconds
//   (300) or a duration string ("90s", "2h"), as the endpoint reads
//   expires_in: at least 1s, at most 6h.
// PRIVATE files on the platform media CDN REQUIRE `record` - the row that
// owns the file. The server authorizes the signature against THAT record's
// access policy (roles, perms, scopes, group/owner/ACL), not just a logged-in
// session, then signs. Public / local files don't need it.
//   await bm.signedUrl(doc.file_url, { record: { table: 'documents', id: doc.id } })
// Default lifetime: 5 minutes, except audio/video, which get the server's
// playback lifetime (4h): a <video>/<audio> keeps range-requesting the URL
// for as long as it plays, so a 5-minute link stalls a long video.
const SIGNED_MEDIA_RE = /\.(mp4|m4v|mov|webm|ogv|mkv|3gp|mp3|m4a|aac|wav|flac|ogg|oga|opus|weba)([?#]|$)/i;
export async function signedUrl(path, opts) {
  let ttlSeconds, record = null;
  if (typeof opts === 'number') ttlSeconds = opts;
  else if (opts && typeof opts === 'object') { ttlSeconds = opts.ttlSeconds ?? opts.ttl; record = opts.record || null; }
  if (ttlSeconds == null && !SIGNED_MEDIA_RE.test(String(path))) ttlSeconds = 300;
  const qs = new URLSearchParams({ path: String(path) });
  if (ttlSeconds != null) qs.set('expires_in', String(ttlSeconds));
  if (record && record.table && record.id != null) {
    qs.set('record_table', String(record.table));
    qs.set('record_id', String(record.id));
  }
  const r = await api.get('/api/_signed_url?' + qs.toString());
  // Prefer the ROOT-RELATIVE path: it inherits the page's scheme/host, so
  // it works on https (behind a TLS-terminating proxy the absolute `url` is
  // built http:// and would be blocked as mixed-content + CSP img-src 'self').
  return r.path || r.url || r;
}

// =================================================================
//  16. I18n - typed translation helper
//
// At runtime, the framework injects the active language's dictionary
// as window.__bm_i18n.strings via the per-page bootstrap. bm.t reads
// from there and falls back to the raw key when missing.
// =================================================================

export function t(key, vars) {
  const dict = (typeof window !== 'undefined' && window.__bm_i18n?.strings) || {};
  const out = Object.prototype.hasOwnProperty.call(dict, key) ? (dict[key] ?? key) : key;
  if (!vars) return out;
  // Match the original placeholders once. Variable names and inserted values
  // are literal data: no regex metacharacters, replacement-dollar semantics,
  // inherited keys, or recursive expansion of newly inserted placeholders.
  return out.replace(/\{\{\s*([^{}]*?)\s*\}\}/g, (match, name) =>
    Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match);
}

// =================================================================
//  17. MFA - TOTP enrollment + verification
// =================================================================

// =================================================================
//  13b. Broadcast - SFU-backed 1:N livestream
//
// In a peer mesh the publisher uploads one copy of their media per
// viewer, so its uplink saturates as viewers join. bm.broadcast routes
// media through Cloudflare Realtime SFU: the publisher uploads ONCE and
// the SFU fans out.
//
// Usage:
//
//   // Publisher (the streamer):
//   const stream = await navigator.mediaDevices.getUserMedia({video:true, audio:true});
//   const broadcast = await bm.broadcast.publish('my-stream-slug', stream);
//   // … broadcast.stop() when done
//
//   // Subscriber (every viewer):
//   const subscription = await bm.broadcast.subscribe('my-stream-slug');
//   videoElement.srcObject = subscription.stream;
//   // … subscription.stop() when leaving
//
//   // Stats (anyone, for "N watching" pills):
//   const { live, viewers } = await bm.broadcast.stats('my-stream-slug');
//
// Falls back gracefully when the platform operator hasn't configured
// an SFU app - bm.broadcast.publish() throws { status: 503,
// reason: 'SFU not configured' } and apps can recover to peer-mesh.
// =================================================================

async function broadcastIceServers() {
  // Re-use the same TURN/STUN resolver - SFU sessions still need ICE.
  try { return await webrtc.iceServers(); }
  catch { return [{ urls: ['stun:stun.l.google.com:19302'] }]; }
}

// waitForICEGathering blocks until the PC has finished gathering ICE
// candidates (or a timeout fires). Without this the SDP we send to
// CF's SFU has no ICE candidates → CF can't establish the UDP
// connection → SDP exchange succeeds but media never flows.
// 2s timeout: ICE gathering on a healthy network completes in <500ms;
// the timeout is a backstop in case `iceGatheringState === 'complete'`
// never fires (rare browser bug - Firefox <90 with certain TURN setups).
function waitForICEGathering(pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise(resolve => {
    let done = false;
    const finish = () => { if (done) return; done = true; resolve(); };
    pc.addEventListener('icegatheringstatechange', () => {
      if (pc.iceGatheringState === 'complete') finish();
    });
    setTimeout(finish, 2000);
  });
}

async function broadcastSDPExchange(path, slug, sdpOffer) {
  const res = await request('POST', path, { slug, sdp: sdpOffer });
  if (!res.ok) {
    throw apiError(res, 'broadcast: SDP exchange failed');
  }
  return res.data; // { sdp, session_id, slug }
}

// subscribeWithPolicy is the workhorse behind bm.broadcast.subscribe.
// First call uses iceTransportPolicy: 'all' (default) - tries direct
// path, then reflexive, then relay. If ICE state hits 'failed' or
// stalls in 'checking' for >10s (typical cellular symptom - UDP packets
// silently dropped by carrier NAT), we tear down and retry with
// iceTransportPolicy: 'relay'. That forces every candidate to go through
// TURN, which CF can ALWAYS reach because TURN gives the subscriber a
// stable, externally-reachable allocation address.
//
// Why subscribers need this more than publishers: publishers send a
// constant stream of RTP packets to CF, keeping the NAT mapping fresh.
// Subscribers send only sparse RTCP feedback, so address-restricted
// cone NATs (common on cellular) often refuse CF's RTP responses after
// the first few seconds. TURN solves this by holding a stable allocation.
async function subscribeWithPolicy(slug, policy, attempt = 1) {
  const ice = await broadcastIceServers();
  const pc = new RTCPeerConnection({ iceServers: ice, iceTransportPolicy: policy });

  pc.addTransceiver('video', { direction: 'recvonly' });
  pc.addTransceiver('audio', { direction: 'recvonly' });

  const remoteStream = new MediaStream();
  pc.ontrack = (ev) => {
    if (ev.streams && ev.streams[0]) {
      ev.streams[0].getTracks().forEach(t => remoteStream.addTrack(t));
    } else {
      remoteStream.addTrack(ev.track);
    }
  };

  // ICE connection-state probe. If we hit 'failed' OR stay stuck in
  // 'checking' / 'new' for too long, retry once with relay-only. Most
  // cellular failures show up as 'checking' that never advances -
  // UDP packets just get dropped at the carrier.
  let resolved = false;
  const failurePromise = new Promise((_, reject) => {
    const watchdog = setTimeout(() => {
      if (!resolved) reject(new Error(`subscribe ICE timeout (state=${pc.iceConnectionState}, policy=${policy})`));
    }, 10000);
    pc.addEventListener('iceconnectionstatechange', () => {
      const s = pc.iceConnectionState;
      if (s === 'connected' || s === 'completed') {
        resolved = true;
        clearTimeout(watchdog);
      } else if (s === 'failed' || s === 'disconnected') {
        clearTimeout(watchdog);
        reject(new Error(`subscribe ICE ${s} (policy=${policy})`));
      }
    });
  });

  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await waitForICEGathering(pc);

  const sdpExchange = await broadcastSDPExchange('/api/_broadcast/subscribe', slug, pc.localDescription.sdp);
  await pc.setRemoteDescription({ type: 'answer', sdp: sdpExchange.sdp });

  // Race ICE-success against the failure/timeout watchdog. If the
  // browser can't establish a path within 10s, retry over TURN-relay
  // ONLY. Don't retry forever - second failure means the network is
  // genuinely unreachable and we surface the error.
  try {
    await Promise.race([
      failurePromise,
      new Promise(resolve => {
        if (pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed') {
          resolved = true;
          resolve();
        } else {
          const check = () => {
            const s = pc.iceConnectionState;
            if (s === 'connected' || s === 'completed') {
              resolved = true;
              pc.removeEventListener('iceconnectionstatechange', check);
              resolve();
            }
          };
          pc.addEventListener('iceconnectionstatechange', check);
        }
      }),
    ]);
  } catch (e) {
    try { pc.close(); } catch {}
    if (attempt === 1 && policy !== 'relay') {
      console.warn('[bm.broadcast] direct/STUN subscribe failed, retrying via TURN relay:', e?.message || e);
      return subscribeWithPolicy(slug, 'relay', 2);
    }
    throw e;
  }

  let stopped = false;
  return {
    slug,
    sessionId: sdpExchange.session_id,
    pc,
    stream: remoteStream,
    policy,
    stop() {
      if (stopped) return;
      stopped = true;
      try { pc.close(); } catch {}
    },
  };
}

export const broadcast = {
  /**
   * Publish a MediaStream to the SFU under `slug`. Returns a handle
   * with .stop() to tear down. Throws when SFU isn't configured -
   * caller can catch and fall back to peer-mesh.
   */
  async publish(slug, mediaStream) {
    const ice = await broadcastIceServers();
    const pc = new RTCPeerConnection({ iceServers: ice });

    // Add every track from the supplied stream. CF infers the
    // direction (recv/send) from the SDP, so just sendonly tracks
    // for a publisher.
    for (const track of mediaStream.getTracks()) {
      pc.addTransceiver(track, { direction: 'sendonly', streams: [mediaStream] });
    }

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    // CRITICAL: wait for ICE gathering to finish so pc.localDescription
    // has the candidate lines baked in. Without this, CF receives an
    // offer with no candidates → no UDP path → media never flows even
    // though SDP exchange succeeds. Classic WebRTC race; symptom is
    // "black screen but everything looks fine in the logs".
    await waitForICEGathering(pc);

    const { sdp, session_id } = await broadcastSDPExchange('/api/_broadcast/publish', slug, pc.localDescription.sdp);
    await pc.setRemoteDescription({ type: 'answer', sdp });

    let stopped = false;
    // Keep the slug claimed while live: a publisher that stops
    // heartbeating is treated as crashed and its slug can be taken over.
    const heartbeat = setInterval(() => {
      if (!stopped) request('POST', '/api/_broadcast/heartbeat', { slug }, { background: true }).catch(() => {});
    }, 60000);
    return {
      slug,
      sessionId: session_id,
      pc,
      async stop() {
        if (stopped) return;
        stopped = true;
        clearInterval(heartbeat);
        try { pc.close(); } catch {}
        try { await request('POST', '/api/_broadcast/stop', { slug }); } catch {}
      },
    };
  },

  /**
   * Subscribe to a published slug. Returns { stream, pc, stop() }.
   * `stream` is a MediaStream you can wire into <video>.srcObject.
   *
   * Options:
   *   waitForPublisher: ms to keep retrying when no publisher is live
   *                     yet (404 / 503). Defaults to 30000. Set to 0
   *                     to fail fast on the first call.
   *                     The wait covers the publisher race: a viewer,
   *                     or the second joiner of a call, subscribes
   *                     before the publisher's publish has finished
   *                     ICE gathering.
   *   signal:           AbortSignal to cancel the retry loop early.
   */
  async subscribe(slug, opts = {}) {
    const waitMs = opts.waitForPublisher === undefined ? 30000 : opts.waitForPublisher;
    const signal = opts.signal;
    const deadline = Date.now() + waitMs;
    let attempt = 0;
    let lastErr;
    while (true) {
      if (signal && signal.aborted) {
        throw new Error('bm.broadcast.subscribe aborted');
      }
      try {
        return await subscribeWithPolicy(slug, 'all');
      } catch (e) {
        lastErr = e;
        // Only retry on "no publisher yet" shapes: 404 (slug not in
        // _benmore_broadcasts), 503 ({reason: 'publisher not live'}),
        // or a 503-like 4xx where the server's stats endpoint would
        // report live:false. ICE failures, network drops, auth 401s,
        // CSP rejections - all propagate immediately.
        const status = e?.status;
        const transient = status === 404 || status === 503;
        if (!transient || Date.now() >= deadline) throw e;
        // Backoff: 500ms, 1s, 2s, 4s, capped at 4s. Total wait inside
        // waitMs naturally.
        const delay = Math.min(500 * Math.pow(2, attempt), 4000);
        attempt++;
        await new Promise(r => setTimeout(r, delay));
      }
    }
    /* eslint-disable-next-line no-unreachable */
    throw lastErr;
  },

  /**
   * Returns { live: bool, viewers: number, started_at?: string }.
   * Safe to poll; cheap (one indexed lookup).
   */
  async stats(slug) {
    const res = await request('GET', `/api/_broadcast/stats/${_seg(slug)}`);
    return res.data || { live: false, viewers: 0 };
  },
};

// =================================================================
//  14. WebRTC - ICE servers (STUN + optional TURN)
//
// Agents building peer-to-peer apps (livestream, voice, screen-share)
// should NEVER hand-roll ICE config. STUN alone fails for ~30-50% of
// real-world connections (symmetric NAT on cellular, double-NAT homes).
// `bm.webrtc.iceServers()` returns whatever the framework has been
// configured to mint - STUN by default, plus TURN when the operator
// sets TURN_PROVIDER + creds via `benmore env set` on the deployed app.
//
// Cached in-memory per-tab for 30min (TURN creds typically last 1h
// server-side; we refresh before they expire).
// =================================================================

let _iceCache = null;
let _iceCacheUntil = 0;

export const webrtc = {
  /**
   * Returns the configured ICE servers array, suitable to pass directly
   * to `new RTCPeerConnection({ iceServers: ... })`.
   *
   * Always includes STUN. Includes TURN when the operator configured
   * one (TURN_PROVIDER + TURN_CF_APP_ID/TURN_CF_APP_TOKEN for Cloudflare,
   * or TURN_URL/TURN_USERNAME/TURN_CREDENTIAL for a static provider).
   */
  async iceServers() {
    if (_iceCache && Date.now() < _iceCacheUntil) return _iceCache;
    const res = await request('GET', '/api/_webrtc/ice');
    const list = res.data?.iceServers || [{ urls: ['stun:stun.l.google.com:19302'] }];
    _iceCache = list;
    _iceCacheUntil = Date.now() + 30 * 60 * 1000;
    return list;
  },
};

export const mfa = {
  // Signed-in enrollment re-proves the current password; the login-issued
  // setup token path (require_mfa_for_roles) needs none.
  enroll:  (password) => api.post('/api/_auth/mfa/setup', password ? { password } : {}),
  verify:  (code)     => api.post('/api/_auth/mfa/verify', { code }),
  // Turning the factor off takes a current authenticator code (not the
  // password, and not a backup code): the endpoint reads { code }.
  disable: (code)     => api.post('/api/_auth/mfa/disable', { code }),
};

// =================================================================
//  18. Soft-delete restore + versioning helpers - patched onto the
//      table() return value when the table has the feature. Pure
//      runtime: when the developer hits .restore on a table that
//      doesn't have deleted_at, the server returns a clear error.
//      The TS types stop the call at compile time.
// =================================================================

// (Already inside table() factory above for runtime - the type
// declaration in bm.d.ts gates compile-time access.)

// =================================================================
//  Default export
// =================================================================

// =================================================================
//  bm.html - XSS-safe tagged template literal
//
//  Every interpolated value gets HTML-escaped automatically. Stop
//  writing manual escapeHtml() calls; stop forgetting them. Use this
//  for ALL innerHTML / template-literal HTML construction.
//
//    el.innerHTML = bm.html`<li>${user.name}</li>`;        // safe
//    el.innerHTML = bm.html`<a href="${url}">${title}</a>`; // both escaped
//
//  Opt-out per-value via bm.raw(html) when the value is ALREADY safe
//  HTML (component output, sanitized markdown, framework-rendered icons):
//
//    el.innerHTML = bm.html`<div>${bm.raw(iconHtml)}${user.name}</div>`;
//
//  Arrays of strings are joined automatically, so a render loop reads:
//
//    el.innerHTML = bm.html`<ul>${rows.map(r => bm.html`<li>${r.name}</li>`)}</ul>`;
//
//  Notes:
//   - Returns a plain string - drop-in replacement for normal template
//     literals; nothing else changes about the calling code.
//   - Escapes the 5 XSS-relevant characters: & < > " '
//   - Nested bm.html`…` values are NOT double-escaped (they're tagged
//     as raw via a hidden symbol so the outer template knows they're
//     already safe). Same idea as React/lit's html`` tag.
//   - null / undefined render as empty string (matches lit / Preact).
// =================================================================

const _bmHtmlSafe = Symbol('bm.html.safe');

function _escForHtml(s) {
  const str = String(s);
  // Single-pass replace via charCodeAt is faster than chained .replace
  // for typical short strings; the difference matters in render loops
  // that hit thousands of cells per second.
  let out = '';
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if      (c === 38) out += '&amp;';   // &
    else if (c === 60) out += '&lt;';    // <
    else if (c === 62) out += '&gt;';    // >
    else if (c === 34) out += '&quot;';  // "
    else if (c === 39) out += '&#39;';   // '
    else               out += str[i];
  }
  return out;
}

function _interpolate(v) {
  if (v == null) return '';
  // Already-safe HTML (from bm.raw / nested bm.html / Array of either).
  if (typeof v === 'object' && v[_bmHtmlSafe] === true) return v.value;
  if (Array.isArray(v)) {
    let out = '';
    for (const item of v) out += _interpolate(item);
    return out;
  }
  return _escForHtml(v);
}

// A value that starts a URL attribute can't be made safe by escaping:
// href="javascript:..." still runs. Same rule as server-rendered pages
// (template_context.go dangerousURL): javascript:, vbscript:, livescript:
// and data: other than a raster image become #blocked-unsafe-url, with the
// scheme read as the URL parser reads it (leading control characters and any
// tab or newline ignored). bm.raw(url) opts out.
const _urlAttrOpen = /\s(?:href|src|action|formaction|xlink:href|poster|data|cite|background)\s*=\s*["']?$/i;
const _rasterDataURL = /^data:\s*image\/(png|gif|jpe?g|webp|avif|bmp|x-icon|vnd\.microsoft\.icon)[;,]/i;
function _scriptURL(v) {
  const u = String(v).replace(/^[\x00-\x20]+/, '').replace(/[\t\n\r]/g, '');
  const m = /^([^:/?#]+):/.exec(u);
  if (!m) return false;
  const scheme = m[1].toLowerCase();
  return scheme === 'javascript' || scheme === 'vbscript' || scheme === 'livescript' ||
    (scheme === 'data' && !_rasterDataURL.test(u));
}

export function html(strings, ...values) {
  let out = strings[0];
  for (let i = 0; i < values.length; i++) {
    let v = values[i];
    if (v != null && typeof v !== 'object' && _urlAttrOpen.test(strings[i]) && _scriptURL(v)) v = '#blocked-unsafe-url';
    out += _interpolate(v) + strings[i + 1];
  }
  // Tag the result so it can be nested into another bm.html`...`
  // without being escaped a second time.
  return raw(out);
}

/** Mark a string as already-safe HTML - escapes the surrounding
 *  bm.html`...` interpolation but trusts THIS value verbatim. Use for
 *  component output, sanitized markdown, framework icon helpers. */
export function raw(htmlString) {
  const value = String(htmlString ?? '');
  return { [_bmHtmlSafe]: true, value, toString() { return value; } };
}

// markdown - async loader for /_internal/markdown.js. Imported lazily
// on first call so apps that don't render markdown don't pay the
// download cost. The renderer escapes HTML before parsing, allowlists
// http/https/mailto link schemes, and supports **bold** / *italic* /
// `code` / ```fenced``` / [links](url) / lists / blockquotes. Chat,
// notes, comments - anywhere user-provided text becomes display HTML.
//
//   const html = await bm.markdown(messageText);
//   messageEl.innerHTML = html;
// markdown renders via the server-side benmark engine
// (POST /_internal/markdown): robust CommonMark + GFM + syntax highlighting,
// mermaid diagrams, and media embeds - one renderer shared with every other
// framework surface. Results are cached per text. On network failure we fall
// back to the tiny offline /_internal/markdown.js subset (and, failing that,
// HTML-escaped plaintext), so a message NEVER renders as raw or unsanitized
// HTML. Pass { inline: true } for the single-line chat subset.
const _mdCache = new Map();
let _mdFallback = null;
async function _mdFallbackFn(text, inline) {
  if (_mdFallback == null) {
    try { const m = await import('/_internal/markdown.js'); _mdFallback = m.markdown || m.default; }
    catch (_) {
      _mdFallback = (t) => String(t == null ? '' : t).replace(
        /[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }
  }
  return _mdFallback(text, inline);
}
async function markdown(text, opts) {
  if (text == null) return '';
  const inline = !!(opts && opts.inline);
  const key = (inline ? '1' : '0') + String(text);
  if (_mdCache.has(key)) return _mdCache.get(key);
  try {
    const res = await fetch('/_internal/markdown', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: String(text), inline }),
    });
    if (!res.ok) throw new Error('markdown ' + res.status);
    const html = await res.text();
    if (_mdCache.size > 500) _mdCache.clear();
    _mdCache.set(key, html);
    return html;
  } catch (_) {
    return _mdFallbackFn(text, inline);
  }
}
// markdownBatch renders many strings in ONE round-trip (POST
// /_internal/markdown/batch) - use it to render a whole message/notes list at
// once. items is an array of strings or { text, inline } objects; returns an
// array of HTML strings aligned by index. Results are added to the cache.
async function markdownBatch(items) {
  const norm = (items || []).map((it) =>
    typeof it === 'string' ? { text: it, inline: false }
      : { text: String((it && it.text) || ''), inline: !!(it && it.inline) });
  if (!norm.length) return [];
  try {
    const res = await fetch('/_internal/markdown/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ items: norm }),
    });
    if (!res.ok) throw new Error('markdown batch ' + res.status);
    const out = (await res.json()).html || [];
    norm.forEach((n, i) => { if (out[i] != null) _mdCache.set((n.inline ? '1' : '0') + n.text, out[i]); });
    return out;
  } catch (_) {
    return Promise.all(norm.map((n) => markdown(n.text, { inline: n.inline })));
  }
}

// =================================================================
//  presence - "who is live in <slug> right now"
//
//  Wraps the three-layer pattern every chat / huddle / live app
//  needs:
//    - 20s heartbeat PATCH so the server knows the tab is alive
//    - pagehide + sendBeacon to mark "I've left" on tab close
//    - server cron that sweeps expired rows (presence.go)
//
//  Usage:
//    const p = bm.presence('huddle:42');  // joins, starts heartbeat
//    p.members();                          // → [{user_id, joined_at,...}]
//    p.leave();                            // explicit; pagehide auto-fires
//
//  Stays subscribed to `_benmore_presence` SSE events so any change
//  (anyone joining / leaving / sweep expiry) triggers an updated count.
// =================================================================

function presence(slug) {
  if (typeof slug !== 'string' || !slug) {
    throw new Error('bm.presence(slug) requires a non-empty string');
  }
  let left = false;
  let heartbeatTimer = null;
  const onChangeUnsubs = new Set();

  const post = (action) => api.post('/api/_presence/heartbeat', { slug, action }, action === 'heartbeat' ? { background: true } : undefined).catch(() => {});
  const sendBeaconLeave = () => {
    // Beacon survives tab close - fetch with keepalive is the right
    // primitive but sendBeacon is the only one with universal support.
    if (left) return;
    left = true;
    try {
      const csrf = CSRF_META();
      const blob = new Blob(
        [JSON.stringify({ slug, action: 'leave', _csrf: csrf })],
        { type: 'application/json' }
      );
      navigator.sendBeacon?.('/api/_presence/heartbeat', blob);
    } catch {}
  };

  // Initial join + start the 18s heartbeat (slightly under the 20s
  // the server advertises so we're never close to the boundary).
  post('join');
  heartbeatTimer = setInterval(() => { if (!left) post('heartbeat'); }, 18000);

  // pagehide is more reliable than beforeunload across browsers.
  // Both fire when the tab is closed; pagehide also fires on bfcache.
  if (typeof window !== 'undefined') {
    window.addEventListener('pagehide', sendBeaconLeave);
    window.addEventListener('beforeunload', sendBeaconLeave);
  }

  return {
    slug,
    async members() {
      const res = await api.get('/api/_presence?slug=' + encodeURIComponent(slug));
      return Array.isArray(res?.members) ? res.members : [];
    },
    async count() {
      const res = await api.get('/api/_presence?slug=' + encodeURIComponent(slug));
      return typeof res?.count === 'number' ? res.count : 0;
    },
    // Subscribe to SSE invalidations on the presence table; callback
    // fires after any join/leave/sweep so the caller can refresh.
    onChange(fn) {
      if (typeof fn !== 'function') return () => {};
      const stop = live('_benmore_presence', () => fn());
      onChangeUnsubs.add(stop);
      return () => { onChangeUnsubs.delete(stop); stop(); };
    },
    leave() {
      if (left) return;
      left = true;
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
      if (typeof window !== 'undefined') {
        window.removeEventListener('pagehide', sendBeaconLeave);
        window.removeEventListener('beforeunload', sendBeaconLeave);
      }
      for (const stop of onChangeUnsubs) stop();
      onChangeUnsubs.clear();
      post('leave');
    },
  };
}

// =================================================================
//  cache - self-busting sessionStorage / localStorage helper
//
//  A pre-paint cache (a sessionStorage key) whose version is hardcoded
//  goes stale on a deploy that does not bump it: the page ships a new
//  sidebar and the browser paints the OLD cached one. Tie the version
//  to the bundle instead.
//
//  bm.cache.namespaced(name, version) returns a 4-method client whose
//  storage key includes the version. On version change, the old key
//  reads as miss (it's there but invisible) and a subsequent write
//  lands at the new key - the old entry GCs naturally when storage
//  pressure hits, or you can call .purgeOld() to evict eagerly.
//
//  Usage:
//    const shell = bm.cache.namespaced('shell', staticAssetVersion);
//    shell.get();              // → cached value or undefined
//    shell.set(html);          // store
//    shell.clear();            // current-version only
//    shell.purgeOld();         // drop every prior version of this name
// =================================================================

function makeCacheNamespace(storage, name, version) {
  if (!storage || typeof name !== 'string' || !name) return null;
  const ver = String(version || 'v0');
  const key = `bm:${name}:${ver}`;
  const prefix = `bm:${name}:`;
  return {
    name, version: ver,
    get() {
      try { return storage.getItem(key) ?? undefined; } catch { return undefined; }
    },
    set(value) {
      try { storage.setItem(key, String(value)); } catch {}
    },
    clear() {
      try { storage.removeItem(key); } catch {}
    },
    purgeOld() {
      try {
        for (let i = storage.length - 1; i >= 0; i--) {
          const k = storage.key(i);
          if (k && k.startsWith(prefix) && k !== key) storage.removeItem(k);
        }
      } catch {}
    },
  };
}

const cache = {
  /** Session-scoped self-busting cache. Survives the tab but not the
   * browser process. The right choice for "pre-paint the shell" and
   * other this-session ephemera. */
  namespaced(name, version) {
    if (typeof sessionStorage === 'undefined') return null;
    return makeCacheNamespace(sessionStorage, name, version);
  },
  /** Persistent self-busting cache. Survives reloads + browser
   * restarts. Use for "remember the user's last filter" - anything
   * useful across sessions but invalidatable per-deploy. */
  persistent(name, version) {
    if (typeof localStorage === 'undefined') return null;
    return makeCacheNamespace(localStorage, name, version);
  },
};

// =================================================================
//  store - small app-state primitive (Zustand-shaped, no dependency)
// =================================================================

function shallowEqualObject(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  const ak = Object.keys(a), bk = Object.keys(b);
  if (ak.length !== bk.length) return false;
  for (const k of ak) if (!Object.is(a[k], b[k])) return false;
  return true;
}

function resolveStoreCache(persist) {
  if (!persist || !persist.name) return null;
  const kind = persist.storage === 'persistent' ? 'persistent' : 'namespaced';
  return cache[kind](persist.name, persist.version || 'v0');
}

export function createStore(initialState = {}, opts = {}) {
  const base = (initialState && typeof initialState === 'object') ? initialState : {};
  const persist = opts.persist || opts.cache;
  const storage = resolveStoreCache(persist);
  let state = base;
  if (storage) {
    try {
      const raw = storage.get();
      if (raw) {
        // Persisted blobs live in localStorage/sessionStorage and are therefore
        // attacker-controllable on the client. We only accept a plain object and
        // merge it over base; this is not a trust boundary (the server remains
        // authoritative), but it prevents a malformed/non-object blob from
        // replacing state wholesale or injecting a non-object root.
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          state = { ...base, ...parsed };
        }
      }
    } catch {}
  }
  const initial = { ...state };
  const subs = new Set();

  // Each subscriber's listener receives (nextSlice, oldSlice). The previous
  // value passed to listeners is the subscriber's own previously-observed slice
  // (which, for the default whole-state selector, IS the prior whole state), so
  // notify() needs no separate `prev` argument.
  const notify = () => {
    subs.forEach((sub) => {
      let nextSlice;
      try { nextSlice = sub.selector(state); } catch (e) { console.warn('[bm.store] selector threw:', e); return; }
      if (!sub.equal(nextSlice, sub.slice)) {
        const oldSlice = sub.slice;
        sub.slice = nextSlice;
        try { sub.listener(nextSlice, oldSlice); } catch (e) { console.warn('[bm.store] listener threw:', e); }
      }
    });
  };

  const persistState = () => {
    if (!storage) return;
    try { storage.set(JSON.stringify(state)); } catch {}
  };

  return {
    get: () => state,
    set(patch) {
      let next = (typeof patch === 'function') ? patch(state) : patch;
      if (next == null) return state;
      // State is contractually a Record<string, any>; object patches merge
      // shallowly. A patch (including a function result) that is an array or
      // other non-object would replace the whole state and break that contract,
      // so we reject it with a warning instead of silently clobbering state.
      if (typeof next !== 'object' || Array.isArray(next)) {
        console.warn('[bm.store] set() ignored a non-object patch; state must be a plain object');
        return state;
      }
      next = { ...state, ...next };
      if (Object.is(next, state) || shallowEqualObject(next, state)) return state;
      state = next;
      persistState();
      notify();
      return state;
    },
    subscribe(selector, listener, equal = Object.is) {
      if (typeof listener !== 'function') {
        listener = selector;
        selector = (s) => s;
      }
      if (typeof selector !== 'function' || typeof listener !== 'function') {
        throw new Error('bm.createStore().subscribe(selector, listener) requires a listener');
      }
      const sub = { selector, listener, equal, slice: selector(state) };
      subs.add(sub);
      return () => subs.delete(sub);
    },
    reset(nextState) {
      state = nextState && typeof nextState === 'object' ? { ...nextState } : { ...initial };
      persistState();
      notify();
      return state;
    },
  };
}

// =================================================================
//  query - key-based fetch/mutation cache for app data
// =================================================================

function stableStringify(value) {
  if (value == null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(stableStringify).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + stableStringify(value[k])).join(',') + '}';
}

function queryKey(key) {
  return typeof key === 'string' ? key : stableStringify(key);
}

const _queryCache = new Map();
const _queryTableKeys = new Map();
let _queryLiveStop = null;
// Live-invalidation tuning. The '*' SSE subscription fires for every CRUD event
// on every table the app has read, including the client's own writes, so we
// coalesce invalidations per-table over a short window to avoid a refetch
// storm under chatty fan-out. Refetch-on-live is opt-out via _queryLiveConfig.
const _queryLiveConfig = { refetch: true, debounceMs: 50 };
const _queryLiveTimers = new Map();

function queryEntry(key) {
  const k = queryKey(key);
  if (!_queryCache.has(k)) {
    _queryCache.set(k, { key: k, rawKey: key, data: undefined, error: null, updatedAt: 0, promise: null, revision: 0, rollbackOwner: null, fetcher: null, staleTime: 0, subs: new Set() });
  }
  return _queryCache.get(k);
}

function notifyQuery(e) {
  e.subs.forEach((fn) => { try { fn({ data: e.data, error: e.error, updatedAt: e.updatedAt, pending: !!e.promise }); } catch (err) { console.warn('[bm.query] subscriber threw:', err); } });
}

// A fetcher may not support cancellation. Let its caller settle normally, but
// revoke its right to publish data/errors or clear a newer request's pending state.
function supersedeQueryFetch(e) {
  e.revision++;
  e.promise = null;
}

function resetSessionQueries() {
  if (_queryLiveStop) _queryLiveStop();
  _queryTableKeys.clear();
  const entries = [..._queryCache.values()];
  // Clear every entry before notifying: a subscriber may read another key.
  // Retain entries/subscriptions so old promises cannot find a fresh entry and
  // existing views can render the empty state before requesting their new data.
  for (const e of entries) {
    supersedeQueryFetch(e);
    e.rollbackOwner = null;
    e.data = undefined;
    e.error = null;
    e.updatedAt = 0;
    e.fetcher = null;
    e.staleTime = 0;
  }
  for (const e of entries) notifyQuery(e);
}

function setQueryValue(e, data, owner = null) {
  supersedeQueryFetch(e);
  e.rollbackOwner = owner;
  if (owner) owner.revision = e.revision;
  e.data = data;
  e.error = null;
  e.updatedAt = Date.now();
  notifyQuery(e);
  return data;
}

function rememberTableKey(tableName, key) {
  if (!tableName) return;
  const k = queryKey(key);
  if (!_queryTableKeys.has(tableName)) _queryTableKeys.set(tableName, new Set());
  _queryTableKeys.get(tableName).add(k);
}

// The key a table read is cached under, and the request it sends. One
// function answers both bm.query.table and bm.query.tableKey, so a subscriber
// to tableKey(name, opts) reads the entry table(name, opts) writes.
function defaultReadKey(spec) {
  return ['query', spec];
}

function tableRead(tableName, opts) {
  // Separate client control options (which never affect the server result)
  // from the server-affecting query spec. Only the spec may influence the
  // cache key, otherwise two identical reads that differ only in staleTime/
  // force/live/background would fragment into distinct cache entries and
  // defeat dedupe. background marks the request as polling (fetch honours
  // it); it is never sent in the query.
  const { staleTime, staleMs, force, live, background, key, ...serverOpts } = opts || {};
  const spec = { ...serverOpts, table: tableName };
  // The default is read()'s ['query', spec] key shape, so that a
  // bm.query.table('posts') and bm.query.read({ table: 'posts' }) targeting
  // identical rows collapse onto one shared cache entry.
  return { spec, key: key || defaultReadKey(spec), control: { staleTime, staleMs, force, live, background } };
}

function ensureQueryLiveInvalidation() {
  if (_queryLiveStop || typeof live !== 'function' || typeof EventSource === 'undefined') return;
  const stop = live('*', (ev) => {
    if (!ev || (!ev.table && ev.action !== 'refresh')) return;
    // Private/member-of events may hide the table name. That refresh hint
    // covers every registered live query, but not unrelated custom caches.
    const table = ev.table || '';
    if (_queryLiveTimers.has('') || _queryLiveTimers.has(table)) return;
    // A generic refresh subsumes already queued table-specific refreshes.
    if (!table) {
      for (const timer of _queryLiveTimers.values()) clearTimeout(timer);
      _queryLiveTimers.clear();
    }
    const t = setTimeout(() => {
      _queryLiveTimers.delete(table);
      const opts = { refetch: _queryLiveConfig.refetch, background: true };
      if (table) query.invalidateTable(table, opts);
      else {
        const keys = new Set([..._queryTableKeys.values()].flatMap(keys => [...keys]));
        query.invalidate((_raw, stable) => keys.has(stable), opts);
      }
    }, _queryLiveConfig.debounceMs);
    if (typeof t.unref === 'function') t.unref();
    _queryLiveTimers.set(table, t);
  });
  // Expose a teardown so callers/tests can stop the page-lifetime subscription.
  _queryLiveStop = () => {
    try { if (typeof stop === 'function') stop(); } catch {}
    for (const t of _queryLiveTimers.values()) clearTimeout(t);
    _queryLiveTimers.clear();
    _queryLiveStop = null;
  };
}

export const query = {
  key: queryKey,
  stableStringify,
  get(key) {
    return queryEntry(key).data;
  },
  set(key, data) {
    return setQueryValue(queryEntry(key), data);
  },
  subscribe(key, fn) {
    if (typeof fn !== 'function') throw new Error('bm.query.subscribe(key, fn) requires a function');
    const e = queryEntry(key);
    e.subs.add(fn);
    fn({ data: e.data, error: e.error, updatedAt: e.updatedAt, pending: !!e.promise });
    return () => e.subs.delete(fn);
  },
  async fetch(key, fetcher, opts = {}) {
    if (typeof fetcher !== 'function') throw new Error('bm.query.fetch(key, fetcher) requires a fetcher');
    const e = queryEntry(key);
    const staleTime = Number(opts.staleTime || opts.staleMs || 0);
    if (!opts.force && e.data !== undefined && staleTime > 0 && Date.now() - e.updatedAt < staleTime) return e.data;
    // If a fetch is already in flight, return it without clobbering e.fetcher/
    // e.staleTime: a concurrent caller with a different fetcher must not have
    // its fetcher attached to data it didn't produce, or a later refetch(key)
    // would run the wrong fetcher.
    if (e.promise) return e.promise;
    e.fetcher = fetcher;
    e.staleTime = staleTime;
    const revision = e.revision;
    const pending = Promise.resolve()
      .then(opts.background ? () => inBackground(fetcher) : fetcher)
      .then((data) => {
        if (e.revision === revision) {
          e.revision++;
          e.rollbackOwner = null;
          e.data = data;
          e.error = null;
          e.updatedAt = Date.now();
        }
        return data;
      })
      .catch((err) => {
        if (e.revision === revision) {
          e.revision++;
          e.error = err;
        }
        throw err;
      })
      .finally(() => {
        if (e.promise === pending) {
          e.promise = null;
          notifyQuery(e);
        }
      });
    e.promise = pending;
    notifyQuery(e);
    return pending;
  },
  async refetch(key, opts = {}) {
    const e = queryEntry(key);
    if (!e.fetcher) return e.data;
    return query.fetch(e.rawKey, e.fetcher, { force: true, staleTime: e.staleTime, background: !!opts.background });
  },
  invalidate(match, opts = {}) {
    const keys = [];
    // For a non-function match we support exact-key matching plus structural
    // array-prefix matching: ['user'] matches ['user', 1] but NOT ['users'].
    // We deliberately avoid raw string startsWith on the stable-stringified key
    // because that produces false positives (e.g. {a:1} matching {a:1,b:2}, or
    // ['user'] matching ['username']). Array-prefix is predictable for the
    // ['query', spec] key shape used here and for an app's own array keys.
    const matchExact = typeof match !== 'function' ? queryKey(match) : null;
    const matchPrefix = (typeof match !== 'function' && Array.isArray(match)) ? match : null;
    const isArrayPrefix = (prefix, raw) => {
      if (!Array.isArray(raw) || raw.length < prefix.length) return false;
      for (let i = 0; i < prefix.length; i++) {
        if (stableStringify(prefix[i]) !== stableStringify(raw[i])) return false;
      }
      return true;
    };
    const predicate = typeof match === 'function'
      ? match
      : (raw, stable) => stable === matchExact || (matchPrefix !== null && isArrayPrefix(matchPrefix, raw));
    for (const [stable, e] of _queryCache.entries()) {
      if (!predicate(e.rawKey, stable)) continue;
      supersedeQueryFetch(e);
      e.rollbackOwner = null;
      e.updatedAt = 0;
      keys.push(stable);
      notifyQuery(e);
      if (opts.refetch && e.fetcher) query.refetch(e.rawKey, { background: !!opts.background }).catch(() => {});
    }
    return keys;
  },
  // The key bm.query.table(tableName, opts) caches under, for subscribe/get/
  // set/invalidate/mutate: opts.key when the caller names one, otherwise the
  // key derived from the request.
  tableKey(tableName, opts = {}) {
    return tableRead(tableName, opts).key;
  },
  async read(spec, opts = {}) {
    if (!spec || !spec.table) throw new Error('bm.query.read({ table, ... }) requires table');
    const key = opts.key || defaultReadKey(spec);
    if (opts.live !== false) {
      rememberTableKey(spec.table, key);
      ensureQueryLiveInvalidation();
    }
    return query.fetch(key, async () => {
      const r = await api.post('/api/_query', spec);
      return Array.isArray(r) ? r : (r.rows || []);
    }, opts);
  },
  table(tableName, opts = {}) {
    // Forward every client control option (staleTime/staleMs/force/live/
    // background) so none are silently dropped.
    const { spec, key, control } = tableRead(tableName, opts);
    return query.read(spec, { ...control, key });
  },
  invalidateTable(tableName, opts = {}) {
    const keys = _queryTableKeys.get(tableName);
    if (!keys) return [];
    return query.invalidate((_raw, stable) => keys.has(stable), opts);
  },
  async mutate(opts = {}) {
    const authRevision = _authRevision;
    if (typeof opts.request !== 'function') throw new Error('bm.query.mutate({ request }) requires request');
    const keys = Array.isArray(opts.keys) ? opts.keys : (opts.key ? [opts.key] : []);
    // Snapshot the full prior entry (data + updatedAt + error), not just data,
    // so a failed mutation can be restored exactly without stamping a fresh
    // updatedAt or clearing a pre-existing error the way set() would.
    const snapshots = [...new Map(keys.map(key => [queryKey(key), key])).values()].map((key) => {
      const e = queryEntry(key);
      return { key, data: e.data, updatedAt: e.updatedAt, error: e.error,
        revision: e.revision, previous: e.rollbackOwner, state: 'pending', applied: false };
    });
    try {
      if (typeof opts.apply === 'function') {
        for (const snap of snapshots) {
          const data = opts.apply(snap.data, snap.key);
          snap.applied = true;
          setQueryValue(queryEntry(snap.key), data, snap);
        }
      }
      const result = await opts.request();
      if (authRevision !== _authRevision) return result;
      for (const snap of snapshots) {
        snap.state = 'succeeded';
        snap.previous = null;
        const e = queryEntry(snap.key);
        if (e.rollbackOwner === snap) e.rollbackOwner = null;
      }
      if (opts.invalidate) query.invalidate(opts.invalidate, { refetch: opts.refetch !== false });
      return result;
    } catch (err) {
      if (authRevision !== _authRevision) throw err;
      for (const snap of snapshots) snap.state = 'failed';
      for (const snap of snapshots) {
        const e = queryEntry(snap.key);
        // A later set, fetch, invalidation or edit owns its state. Neither a
        // default nor an application rollback may overwrite that newer work.
        if (snap.applied ? e.rollbackOwner !== snap : e.revision !== snap.revision) continue;
        // A newer failed edit may have snapshotted another pending edit. Skip
        // ancestors that also failed; restore a still-pending ancestor's
        // ownership so it can unwind if its own request subsequently fails.
        let prior = snap;
        while (prior.previous && prior.previous.state === 'failed') prior = prior.previous;
        const owner = prior.previous?.state === 'pending' ? prior.previous : null;
        if (typeof opts.rollback === 'function') {
          const data = opts.rollback(prior.data, err, snap.key);
          // The callback itself may publish a newer cache value.
          if (snap.applied ? e.rollbackOwner !== snap : e.revision !== snap.revision) continue;
          // A read begun after the optimistic edit can still supply its
          // authoritative result. Rolling back data must not cancel that read.
          if (!e.promise) supersedeQueryFetch(e);
          e.rollbackOwner = owner;
          if (owner) owner.revision = e.revision;
          e.data = data;
          e.updatedAt = Date.now();
          notifyQuery(e);
        } else if (snap.applied) {
          // Preserve the original timestamp and error, including stale state.
          if (!e.promise) supersedeQueryFetch(e);
          e.rollbackOwner = owner;
          if (owner) owner.revision = e.revision;
          e.data = prior.data;
          e.updatedAt = prior.updatedAt;
          if (e.error === null) e.error = prior.error;
          notifyQuery(e);
        }
      }
      throw err;
    }
  },
};

// =================================================================
//  A new version of the app - for pages that stay open for hours
//
//   const stop = bm.onNewVersion(() => showBanner('A new version is ready. Reload?'));
//
// Compares the version in the page's own /static/*.js?v= addresses with GET
// /_internal/version when the tab comes into view and while it stays there,
// at most once every five minutes. cb runs once per new version in a tab,
// also across reloads: a page that a cache keeps old does not loop. Returns
// an unsubscribe.
// =================================================================
const VERSION_CHECK_MS = 5 * 60 * 1000;

export function onNewVersion(cb) {
  if (typeof cb !== 'function') throw new Error('bm.onNewVersion(callback) requires a function');
  const script = document.querySelector('script[src^="/static/"][src*="?v="]');
  let current = script ? script.getAttribute('src').split('?v=')[1] : '';
  let last = 0;
  const told = (version) => {
    try {
      if (sessionStorage.getItem('bm:new-version') === version) return true;
      sessionStorage.setItem('bm:new-version', version);
    } catch { /* no storage: `current` still keeps it to once per page */ }
    return false;
  };
  const check = async () => {
    if (document.visibilityState === 'hidden' || Date.now() - last < VERSION_CHECK_MS) return;
    last = Date.now();
    let version;
    try {
      const res = await fetch('/_internal/version', { credentials: 'same-origin', cache: 'no-store', headers: { 'X-Benmore-Background': '1' } });
      version = res.ok ? (await res.json()).version : '';
    } catch { return; }
    if (!version || !timer) return;
    const changed = current && version !== current;
    current = version;
    if (changed && !told(version)) cb(version);
  };
  let timer = setInterval(check, VERSION_CHECK_MS + 1000);
  document.addEventListener('visibilitychange', check);
  check();
  return () => {
    clearInterval(timer);
    timer = 0;
    document.removeEventListener('visibilitychange', check);
  };
}

const bm = {
  api, auth, users, table, live, room, onNewVersion,
  flows, workflow, aggregate, aggregates, jobs,
  notifications, push, upload, audit, permissions, signedUrl,
  t, mfa, webrtc, broadcast, markdown, markdownBatch, presence, cache,
  createStore, query, html, raw, captureError, captureMessage, setTag,
};
export default bm;

// Optional global for plain-JS pages without an import map.
if (typeof window !== 'undefined') window.bm = bm;

// =================================================================
//  Same-origin error reporting. Context stays bounded and excludes URL
//  queries and form contents; the app scrubs it again before export.
// =================================================================
const errorTags = Object.create(null),
  errorCrumbs = [],
  errorSent = [];
const errorTagRE = /^[a-z0-9_.]{1,32}$/,
  errorRequestIDRE = /^[0-9a-f]{8,32}$/;

function validErrorTags(input) {
  const out = Object.create(null);
  if (!input || typeof input !== 'object') return out;
  for (const [key, value] of Object.entries(input)) {
    if (Object.keys(out).length >= 10) break;
    if (errorTagRE.test(key) && typeof value === 'string' && Array.from(value).length <= 200) out[key] = value;
  }
  return out;
}

export function setTag(key, value) {
  if (typeof key !== 'string' || !errorTagRE.test(key) || typeof value !== 'string' || Array.from(value).length > 200) return;
  if (!Object.hasOwn(errorTags, key) && Object.keys(errorTags).length >= 10) return;
  errorTags[key] = value;
}

function errorPath(value) {
  try {
    return new URL(value, typeof location === 'undefined' ? 'https://invalid.example' : location.href).pathname;
  } catch {
    return '';
  }
}

function addErrorCrumb(type, message, data) {
  errorCrumbs.push({
    timestamp: new Date(Date.now()).toISOString(),
    type,
    message: String(message).slice(0, 300),
    ...(data ? { data } : {}),
  });
  if (errorCrumbs.length > 30) errorCrumbs.shift();
}

function postError(payload) {
  if (typeof fetch !== 'function') return;
  try {
    const now = Date.now();
    while (errorSent.length && errorSent[0].time <= now - 600000) errorSent.shift();
    const top = (payload.stack || '').split('\n').find((line) => /^\s*at\s/.test(line) || /@.*:\d+/.test(line)) || payload.source || '';
    // A local warning must not hide a later error/fatal occurrence.
    const key = (payload.level || 'error') + '|' + payload.message + '|' + top;
    if (errorSent.length >= 25 || errorSent.some((item) => item.key === key)) return;
    errorSent.push({ time: now, key });
    const body = {
      ...payload,
      url: typeof location === 'undefined' ? '' : errorPath(location.href),
      // A browser a script drives (a test run, a bot) says so.
      tags: validErrorTags({ ...payload.tags, ...errorTags, ...(typeof navigator !== 'undefined' && navigator.webdriver ? { automated: 'true' } : {}) }),
      breadcrumbs: errorCrumbs.slice(),
    };
    Promise.resolve(
      fetch('/api/_errors', {
        method: 'POST',
        // A report is not activity: a background refetch that keeps failing
        // must not hold an idle session open (auth.idle_timeout).
        headers: { 'Content-Type': 'application/json', 'X-Benmore-Background': '1' },
        body: JSON.stringify(body),
        keepalive: true,
        credentials: 'same-origin',
      }),
    ).catch(() => {});
  } catch (_) {} // Reporting must never create another failure.
}

function errorPayload(err) {
  return {
    message: String(err?.message || (typeof err === 'string' ? err : 'Unknown error')).slice(0, 2000),
    stack: typeof err?.stack === 'string' ? err.stack.slice(0, 8000) : '',
    ...(typeof err?.status === 'number' ? { status: err.status } : {}),
    ...(errorRequestIDRE.test(err?.body?.request_id || '') ? { request_id: err.body.request_id } : {}),
  };
}

export function captureError(err, options = {}) {
  try {
    postError({ ...errorPayload(err), kind: 'manual', level: 'error', tags: options?.tags });
  } catch (_) {}
}

export function captureMessage(message, level = 'error') {
  try {
    postError({
      kind: 'message',
      message: String(message).slice(0, 2000),
      level: ['warning', 'error', 'fatal'].includes(level) ? level : 'error',
    });
  } catch (_) {}
}

function captureRequest(method, path, status, started, requestID, err) {
  try {
    if (typeof location === 'undefined') return;
    const url = new URL(path, location.href);
    if (url.origin !== location.origin || url.pathname === '/api/_errors') return;
    const cleanPath = url.pathname;
    addErrorCrumb('http', method + ' ' + cleanPath, {
      method,
      path: cleanPath.slice(0, 300),
      status,
      ms: Math.max(0, Date.now() - started),
    });
    if (err?.name === 'AbortError') return; // the page cancelled it
    if (status >= 500 || err)
      postError({
        kind: 'http',
        level: err && pageLeaving ? 'warning' : 'error',
        message: method + ' ' + cleanPath + (!err ? ' ' + status : pageLeaving ? ' request cut off by leaving the page' : ' network failure'),
        ...(err ? { tags: { reason: String(err.name || 'Error') } } : {}),
        method,
        path: cleanPath,
        status,
        ...(errorRequestIDRE.test(requestID || '') ? { request_id: requestID } : {}),
      });
  } catch (_) {}
}

// True from the moment the page starts to go away: a browser fails the
// requests it cuts off then as network errors. It clears when the page is
// shown again, or after two seconds when the visitor stayed.
let pageLeaving = false,
  pageLeavingTimer;

// What browsers and their extensions raise by themselves, not the app.
function errorNoise(message, name, where) {
  return (
    name === 'AbortError' ||
    /^(Uncaught )?(ResizeObserver loop|(AbortError: )?Transition was skipped)/.test(message) ||
    /\b(chrome|moz|safari-web)-extension:\/\//.test(where)
  );
}

if (typeof window !== 'undefined') {
  // What failed before this module ran (static_html.go earlyErrorScript).
  const early = window.__bmEarly;
  window.__bmEarly = null;
  for (const entry of Array.isArray(early) ? early : []) {
    if (!errorNoise(entry.message, entry.name, entry.stack + ' ' + entry.source)) postError(entry);
  }
  const leaving = (on) => {
    clearTimeout(pageLeavingTimer);
    pageLeaving = on;
    if (on) pageLeavingTimer = setTimeout(() => leaving(false), 2000);
  };
  window.addEventListener('beforeunload', () => leaving(true));
  window.addEventListener('pagehide', () => leaving(true));
  window.addEventListener('pageshow', () => leaving(false));
  window.addEventListener('error', (e) => {
    // Resource-load errors (img/script 404s) have no .message - skip them.
    if (!e || !e.message) return;
    if (errorNoise(String(e.message), e.error?.name, (e.error?.stack || '') + ' ' + (e.filename || ''))) return;
    postError({
      kind: 'error',
      message: String(e.message).slice(0, 2000),
      stack: e.error && e.error.stack ? String(e.error.stack).slice(0, 8000) : '',
      source: e.filename || '',
      line: e.lineno || 0,
      col: e.colno || 0,
    });
  });
  window.addEventListener('unhandledrejection', (e) => {
    const r = e && e.reason;
    try {
      if (errorNoise(String(r?.message || r), r?.name, String(r?.stack || ''))) return;
      postError({ ...errorPayload(r), kind: 'unhandledrejection' });
    } catch (_) {}
  });
  for (const name of ['pushState', 'replaceState']) {
    const original = window.history?.[name];
    if (typeof original !== 'function') continue;
    window.history[name] = function (...args) {
      const result = original.apply(this, args);
      addErrorCrumb('navigation', errorPath(window.location.href));
      return result;
    };
  }
  window.addEventListener('popstate', () => addErrorCrumb('navigation', errorPath(window.location.href)));
  for (const name of ['error', 'warn']) {
    const original = console[name];
    console[name] = function (...args) {
      try {
        const message = args
          .map((arg) => {
            try {
              return typeof arg === 'string' ? arg : JSON.stringify(arg);
            } catch {
              return '[unserializable]';
            }
          })
          .join(' ')
          .slice(0, 300);
        addErrorCrumb('console', message, { level: name });
      } catch (_) {}
      return original.apply(this, args);
    };
  }
  window.document?.addEventListener(
    'click',
    (e) => {
      const target = e.target;
      if (!target || typeof target.getAttribute !== 'function') return;
      addErrorCrumb('click', target.getAttribute('data-testid') || String(target.tagName || '') + (target.id ? '#' + target.id : ''));
    },
    true,
  );
}
