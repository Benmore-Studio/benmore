import bm from './bm.js';

let failures = 0, serial = 0;
const ok = (v, message) => { if (!v) { failures++; console.error('FAIL:', message); } };
async function section(name, fn) { try { await fn(); } catch (e) { failures++; console.error('FAIL:', name, e); } }
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };
const response = (data, status = 200, html = false) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'Content-Type': html ? 'text/html' : 'application/json' }), text: async () => html ? data : JSON.stringify(data), json: async () => data });
globalThis.document = { querySelector: () => ({ content: 'synthetic-csrf' }) };
let actor = 'alpha', handler = null, reads = 0;
globalThis.fetch = async (path, init) => {
  if (handler) { const result = handler(path, init); if (result !== undefined) return result; }
  if (path === '/api/_auth/profile') return response({ id: actor === 'alpha' ? 1 : 2, email: actor });
  if (path === '/api/_query') { reads++; return response({ rows: [{ id: actor === 'alpha' ? 1 : 2, title: actor + ' private' }] }); }
  if (path === '/logout') return response({ ok: true });
  if (path === '/login' || path === '/signup') return response({ ok: true, user: { id: actor === 'alpha' ? 1 : 2 } });
  return response({ ok: true });
};
const key = () => ['auth-boundary', ++serial];
async function switchAccount() { actor = actor === 'alpha' ? 'beta' : 'alpha'; await bm.auth.signIn(actor, 'synthetic-password'); }

await section('successful sign-in evicts cached private table results', async () => {
  actor = 'alpha'; await bm.auth.signIn(actor, 'synthetic-password');
  const options = { columns: ['id', 'title'], staleTime: 60000, live: false };
  const before = reads;
  const first = await bm.query.table('private_tasks', options);
  await switchAccount();
  const second = await bm.query.table('private_tasks', options);
  ok(first[0].id === 1 && second[0].id === 2 && reads === before + 2, 'new account received the previous account’s staleTime cache');
});

await section('logout clears subscriptions without removing them', async () => {
  const k = key(), states = []; bm.query.set(k, ['private']);
  const stop = bm.query.subscribe(k, s => states.push(s));
  await bm.auth.signOut();
  ok(bm.query.get(k) === undefined && states.at(-1).data === undefined && !states.at(-1).pending, 'logout retained private subscribed data');
  bm.query.set(k, ['new']);
  ok(states.at(-1).data[0] === 'new', 'auth reset lost the existing subscription');
  stop();
});

await section('refused auth and unfinished challenges preserve the current session', async () => {
  await bm.auth.signIn(actor, 'synthetic-password');
  const current = await bm.auth.me(), k = key(); bm.query.set(k, 'current');
  for (const path of ['/login', '/signup', '/logout', '/api/_switch_group']) {
    handler = p => p === path ? response({ error: 'refused' }, 403) : undefined;
    let rejected = false;
    try { if (path === '/login') await bm.auth.signIn('other', 'wrong'); else if (path === '/signup') await bm.auth.signUp({ email: 'other' }); else if (path === '/logout') await bm.auth.signOut(); else await bm.api.post(path, { group_id: 'other' }); } catch { rejected = true; }
    ok(rejected && bm.query.get(k) === 'current' && (await bm.auth.me())?.id === current.id, 'refused ' + path + ' changed or misreported the session');
  }
  handler = p => p === '/login' ? response({ ok: true, otp_required: true, redirect: '/verify-otp' }) : undefined;
  ok(await bm.auth.signIn('other', 'proof') === null && bm.query.get(k) === 'current', 'OTP challenge evicted a still-current session or claimed login success');
  handler = null;
});

await section('signup, MFA completion, and tenant switching reset scoped state', async () => {
  for (const operation of [
    async () => bm.auth.signUp({ email: actor, password: 'synthetic-password' }),
    async () => { handler = p => p === '/api/_auth/mfa/verify' ? response({ status: 'mfa_enabled', token: 'synthetic-token', user_id: 2 }) : undefined; return bm.mfa.verify('000000'); },
    async () => { handler = p => p === '/api/_switch_group' ? response('<html>new group</html>', 200, true) : undefined; return bm.api.post('/api/_switch_group', { group_id: 2 }); },
    async () => bm.api.post('/api/_groups/create', { name: 'new workspace' }),
    async () => { handler = p => p === '/verify-mfa' ? response('<html>signed in</html>', 200, true) : undefined; return bm.api.post('/verify-mfa', { code: '000000' }); },
    async () => { handler = p => p === '/verify-otp' ? response('<html>signed in</html>', 200, true) : undefined; return bm.api.post('/verify-otp', { code: '000000' }); },
  ]) { const k = key(); bm.query.set(k, 'private'); await operation(); ok(bm.query.get(k) === undefined, 'session/tenant completion kept private cache'); handler = null; }
  const k = key(); bm.query.set(k, 'same-session');
  handler = p => p === '/api/_auth/mfa/verify' ? response({ status: 'mfa_enabled' }) : undefined;
  await bm.mfa.verify('000000');
  ok(bm.query.get(k) === 'same-session', 'ordinary MFA enrollment was mistaken for a new session'); handler = null;
});

await section('passkey session success resets but an OTP continuation does not', async () => {
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: { get: async () => ({ id: 'synthetic', type: 'public-key', rawId: new ArrayBuffer(1), response: { clientDataJSON: new ArrayBuffer(1), authenticatorData: new ArrayBuffer(1), signature: new ArrayBuffer(1), userHandle: null } }) } } });
  const k = key();
  for (const completed of [false, true]) {
    bm.query.set(k, 'private');
    handler = p => p === '/api/_auth/passkeys/login/options' ? response({ challenge: 'AA' }) : p === '/api/_auth/passkeys/login' ? response(completed ? { user: { id: 2 } } : { otp_required: true }) : undefined;
    const user = await bm.auth.passkey.signIn();
    ok(completed ? user.id === 2 && bm.query.get(k) === undefined : user === null && bm.query.get(k) === 'private', 'passkey completion and pending challenge semantics diverged');
  }
  handler = null;
});

await section('impersonation and act-as scopes reset only on successful changes', async () => {
  for (const [method, path, result] of [
    ['POST', '/api/_auth/impersonate', { token: 'synthetic-token', user_id: 2 }],
    ['POST', '/api/_auth/end-impersonation', { status: 'restored' }],
    ['POST', '/api/_auth/act_as', { status: 'acting_as', acting_as_group: '2' }],
    ['DELETE', '/api/_auth/act_as', { status: 'cleared' }],
  ]) for (const success of [false, true]) {
    const k = key(); bm.query.set(k, 'prior-scope');
    handler = p => p === path ? response(success ? result : { error: 'refused' }, success ? 200 : 403) : undefined;
    let rejected = false;
    try { if (method === 'DELETE') await bm.api.delete(path); else await bm.api.post(path, {}); } catch { rejected = true; }
    ok(success ? !rejected && bm.query.get(k) === undefined : rejected && bm.query.get(k) === 'prior-scope', method + ' ' + path + ' misclassified scope change');
    handler = null;
  }
  const k = key(); bm.query.set(k, 'same-scope');
  await bm.api.get('/api/_auth/act_as');
  ok(bm.query.get(k) === 'same-scope', 'act-as status read cleared the cache');
});

await section('pending old reads cannot publish data or errors after an auth change', async () => {
  for (const reject of [false, true]) {
    const k = key(), pending = deferred();
    const old = bm.query.fetch(k, () => pending.promise).catch(e => e.message); await Promise.resolve();
    await switchAccount();
    ok(bm.query.get(k) === undefined, 'auth change retained a pending old query');
    if (reject) pending.reject(new Error('old-account-error')); else pending.resolve('old-private');
    await old;
    let state; const stop = bm.query.subscribe(k, s => state = s); stop();
    ok(state.data === undefined && state.error === null && !state.pending, 'old read repopulated new-session state');
  }
});

await section('old mutation settlement cannot restore or invalidate a new session', async () => {
  for (const kind of ['default', 'custom', 'unapplied', 'success']) for (const publishNew of [false, true]) {
    const k = key(), pending = deferred(); let rollbackCalls = 0;
    bm.query.set(k, 'old-private');
    const opts = { key: k, request: () => pending.promise, invalidate: k, refetch: false };
    if (kind !== 'unapplied') opts.apply = () => 'old-optimistic';
    if (kind === 'custom' || kind === 'unapplied') opts.rollback = value => { rollbackCalls++; return value; };
    const old = bm.query.mutate(opts).catch(e => e.message);
    await switchAccount(); if (publishNew) bm.query.set(k, 'new-private');
    if (kind === 'success') pending.resolve({ ok: true }); else pending.reject(new Error('old write refused'));
    await old;
    let state; const stop = bm.query.subscribe(k, s => state = s); stop();
    ok(state.data === (publishNew ? 'new-private' : undefined) && (publishNew ? state.updatedAt > 0 : state.updatedAt === 0) && rollbackCalls === 0, 'old ' + kind + ' mutation crossed the auth boundary');
  }
});

await section('explicit session refresh clears cached scopes and supersedes profile reads', async () => {
  const k = key(); bm.query.set(k, 'old-private');
  const oldProfile = deferred();
  handler = p => p === '/api/_auth/profile' ? oldProfile.promise : undefined;
  const old = bm.auth.refreshMe(); await Promise.resolve();
  ok(bm.query.get(k) === undefined, 'refreshMe retained old scoped queries');
  handler = null; await switchAccount();
  const current = await bm.auth.me(); oldProfile.resolve(response({ id: 99, email: 'old' })); await old;
  ok((await bm.auth.me()).id === current.id, 'old pending profile repopulated the auth cache');
});

await section('live subscribers rebind and queued old events are ignored', async () => {
  const connections = [];
  globalThis.EventSource = class { constructor(path) { this.path = path; this.handlers = {}; this.closed = false; connections.push(this); } addEventListener(name, fn) { this.handlers[name] = fn; } close() { this.closed = true; } };
  const events = []; const stop = bm.live('private_tasks', e => events.push(e));
  const old = connections.at(-1); await switchAccount(); const current = connections.at(-1);
  old.handlers.change({ data: JSON.stringify({ table: 'private_tasks', id: 1 }) });
  current.handlers.change({ data: JSON.stringify({ table: 'private_tasks', id: 2 }) });
  ok(old !== current && old.closed && events.length === 1 && events[0].id === 2, 'old-session live events reached new-session listeners');
  await bm.auth.signOut();
  ok(current.closed, 'logout left its authenticated EventSource open'); stop();
  const anonymousStop = bm.live('public_table', () => {});
  ok(connections.at(-1) !== current && !connections.at(-1).closed, 'new public subscription could not reconnect after logout'); anonymousStop();
});

await section('in a page, a sign-in that still needs the emailed code goes to the code page', async () => {
  const went = [];
  globalThis.location = { origin: 'https://app.example.test', search: '?next=%2Fprojects%2F7', assign: (u) => went.push(u) };
  try {
    for (const [path, call] of [
      ['/api/_auth/passkeys/login', () => bm.auth.passkey.signIn()],
      ['/login', () => bm.auth.signIn('other', 'proof')],
      ['/signup', () => bm.auth.signUp({ email: 'other', password: 'proof' })],
    ]) {
      const k = key(); bm.query.set(k, 'current'); went.length = 0;
      handler = p => p === '/api/_auth/passkeys/login/options' ? response({ challenge: 'AA' }) : p === path ? response({ ok: true, otp_required: true, redirect: '/verify-otp' }) : undefined;
      let settled = false;
      call().then(() => { settled = true; }, () => { settled = true; });
      for (let i = 0; i < 20 && !went.length; i++) await new Promise((r) => setTimeout(r, 0));
      await new Promise((r) => setTimeout(r, 5));
      ok(went.length === 1 && went[0] === '/verify-otp?next=%2Fprojects%2F7', path + ' did not go to the code page with next: ' + JSON.stringify(went));
      ok(!settled, path + ' resolved, so the caller would redirect away from the code page');
      ok(bm.query.get(k) === 'current', path + ' code step evicted the current session');
    }
    // An MFA sign-in answers {mfa_required} or, for a role that must enroll,
    // {mfa_setup_required}; both go to their page, never resolve, keep the session.
    for (const [step, page] of [['mfa_required', '/verify-mfa'], ['mfa_setup_required', '/mfa-setup']]) {
      const k = key(); bm.query.set(k, 'current'); went.length = 0;
      handler = p => p === '/login' ? response({ ok: true, [step]: true, redirect: page }) : undefined;
      let settled = false;
      bm.auth.signIn('other', 'proof').then(() => { settled = true; }, () => { settled = true; });
      for (let i = 0; i < 20 && !went.length; i++) await new Promise((r) => setTimeout(r, 0));
      await new Promise((r) => setTimeout(r, 5));
      ok(went.length === 1 && went[0] === page + '?next=%2Fprojects%2F7', step + ' did not go to ' + page + ': ' + JSON.stringify(went));
      ok(!settled && bm.query.get(k) === 'current', step + ' resolved or evicted the current session');
    }
    handler = p => p === '/login' ? response({ ok: true, user: { id: 2 } }) : undefined; went.length = 0;
    const user = await bm.auth.signIn('other', 'proof');
    ok(user && user.id === 2 && went.length === 0, 'a completed sign-in navigated or lost its user');
    handler = p => p === '/login' ? response({ ok: true, otp_required: true, redirect: '//evil.example/x' }) : undefined; went.length = 0;
    ok(await bm.auth.signIn('other', 'proof') === null && went.length === 0, 'a cross-origin step was followed');
  } finally { delete globalThis.location; handler = null; }
});

await section('me() answers null for a signed-out session only, and forgets a failure', async () => {
  const profile = (status, error) => { handler = p => p === '/api/_auth/profile' ? response(status === 200 ? { id: 1 } : { error }, status) : undefined; };
  for (const [status, error] of [[429, 'rate limit exceeded'], [500, 'server error'], [502, 'bad gateway'], [403, 'forbidden']]) {
    await bm.auth.signIn(actor, 'synthetic-password'); // empties the cached profile
    profile(status, error);
    let thrown = null;
    try { await bm.auth.me(); } catch (e) { thrown = e; }
    ok(thrown && thrown.status === status, 'a ' + status + ' was taken for signed out');
    profile(200);
    ok((await bm.auth.me())?.id === 1, 'the ' + status + ' was remembered');
  }
  for (const [status, error] of [[401, 'authentication required'], [404, 'user not found'], [403, 'password_change_required'], [403, 'mfa_enrollment_required']]) {
    handler = null; await bm.auth.signIn(actor, 'synthetic-password');
    profile(status, error);
    ok(await bm.auth.me() === null, status + ' ' + error + ' did not answer null');
    profile(200);
    ok(await bm.auth.me() === null, 'the signed-out answer was not remembered');
  }
  handler = null;
});

await section('a tab loaded for one organization never writes in another', async () => {
  const seen = [], events = [];
  let tenant = 'acme é', moved = 0;
  globalThis.window = { dispatchEvent: e => { events.push([e.type, e.detail]); return true; }, addEventListener() {} };
  handler = (path, init) => {
    if (path === '/api/_auth/profile') return response({ id: 1, group_id: tenant });
    const sent = new Headers(init.headers).get('X-Benmore-Tenant');
    seen.push([init.method, path, sent]);
    if (sent !== null && decodeURIComponent(sent) !== tenant) { moved++; return response({ error: 'tenant_changed', code: 'tenant_changed', message: 'Reload the page', group_id: tenant }, 409); }
    return undefined;
  };
  const last = () => seen.at(-1)[2];
  const refused = async (fn) => { try { await fn(); } catch (e) { return e; } return null; };
  try {
    await bm.auth.signIn(actor, 'synthetic-password');
    await bm.api.post('/api/notes', {});
    ok(last() === null, 'a page that never read its profile named a tenant');
    await bm.auth.me();
    for (const write of [() => bm.api.post('/api/notes', {}), () => bm.table('notes').update(1, {}), () => bm.table('notes').delete(1), () => bm.upload(new Blob(['x']))]) {
      ok(await refused(write) === null && last() === encodeURIComponent(tenant), 'a write did not name its tenant');
    }
    await bm.api.get('/api/notes'); ok(last() === null, 'a read named a tenant');
    for (const path of ['/api/_auth/act_as', '/api/_switch_group', '/logout', '/api/_query', 'https://other.example/x']) {
      await bm.api.raw.post(path, {}); ok(last() === null, path + ' named a tenant');
      await bm.auth.refreshMe();
    }
    // Another tab switches: every write is refused, a second press included.
    tenant = 'bolt';
    const k = key(); bm.query.set(k, 'acme rows');
    for (let i = 0; i < 3; i++) {
      const e = await refused(i === 1 ? () => bm.upload(new Blob(['x'])) : () => bm.api.post('/api/notes', {}));
      ok(e && e.status === 409 && e.code === 'tenant_changed' && e.message === 'Reload the page', 'write ' + i + ' was not refused: ' + e);
    }
    ok(moved === 3 && bm.query.get(k) === undefined, 'the refusal kept the old organization’s rows');
    ok(events.length === 1 && events[0][0] === 'bm:tenant-changed' && events[0][1].group_id === 'bolt', 'window events ' + JSON.stringify(events));
    // The page reads its profile again: it is a page of the new tenant.
    ok((await bm.auth.me()).group_id === 'bolt' && await refused(() => bm.api.post('/api/notes', {})) === null && last() === 'bolt', 'the page stayed refused after reading its profile');
    // The page's own switch needs no re-read.
    await bm.api.post('/api/_switch_group', { group_id: 'cube' }); tenant = 'cube';
    ok(await refused(() => bm.api.post('/api/notes', {})) === null, 'the page’s own switch refused its next write');
    // The same with plain fetch, which only the browser's timings show.
    await bm.auth.me();
    const timings = [], real = performance.getEntriesByName;
    globalThis.location = { href: 'https://app.example/board' };
    performance.getEntriesByName = (name, type) => timings.filter(e => e.name === name && type === 'resource');
    try {
      timings.push({ name: 'https://app.example/api/_switch_group', startTime: 0 }); // before the profile was read
      await bm.api.post('/api/notes', {}); ok(last() === 'cube', 'an older switch took the tenant off a write');
      timings.push({ name: 'https://app.example/api/_switch_group', startTime: performance.now() }); tenant = 'dune';
      ok(await refused(() => bm.api.post('/api/notes', {})) === null && last() === null, 'the page’s own plain fetch switch refused its next write');
      await bm.auth.refreshMe(); await bm.api.post('/api/notes', {});
      ok(last() === 'dune', 'the page did not name the tenant it then read');
    } finally { performance.getEntriesByName = real; delete globalThis.location; }
  } finally { delete globalThis.window; handler = null; }
});

await section('session_changed drops the profile and keeps the tenant the page was loaded for', async () => {
  const connections = [], events = [];
  let profile = { id: 1, group_id: 'acme', role: 'staff' }, sent = null;
  globalThis.window = { dispatchEvent: e => { events.push(e.type); return true; }, addEventListener() {} };
  globalThis.EventSource = class { constructor() { this.handlers = {}; connections.push(this); } addEventListener(name, fn) { this.handlers[name] = fn; } close() {} };
  handler = (path, init) => { if (path === '/api/_auth/profile') return response(profile); sent = new Headers(init.headers).get('X-Benmore-Tenant'); return undefined; };
  try {
    await bm.auth.signIn(actor, 'synthetic-password');
    const stop = bm.live('notes', () => {});
    bm.live('notes', () => {}); // the bus may predate this section
    if (!connections.length) await bm.auth.signIn(actor, 'synthetic-password');
    await bm.auth.me();
    profile = { id: 1, group_id: 'bolt', role: 'lead' };
    const source = connections.at(-1);
    source.handlers.session_changed({ data: '{}' }); source.handlers.session_changed({ data: '{}' });
    await new Promise(r => setTimeout(r, 80));
    ok(events.length === 1 && events[0] === 'bm:session-changed', 'two frames of one change announced ' + JSON.stringify(events));
    await bm.api.post('/api/notes', {});
    ok(sent === 'acme', 'the event moved the page to the other tenant by itself: ' + sent);
    ok((await bm.auth.me()).role === 'lead', 'the profile stayed cached');
    source.handlers.session_changed({ data: '{}' });
    await new Promise(r => setTimeout(r, 80));
    ok(events.length === 1, 'a replaced stream announced a change');
    stop();
  } finally { delete globalThis.window; delete globalThis.EventSource; handler = null; }
});

if (failures) { console.error(failures + ' auth cache failures'); process.exit(1); }
console.log('all bm auth cache assertions passed');
