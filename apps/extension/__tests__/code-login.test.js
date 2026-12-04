import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createHash, webcrypto } from 'node:crypto';

// "Sign in with a CLI code": the `threatcrush login` link flow, run by the
// background worker and ending in the same token record OAuth uses.

const START = {
  request_id: '7b7c1f6e-9f0b-4b61-9a4b-0d1f6f2f3a11',
  user_code: 'ABCD-EFGH',
  verification_url: 'https://threatcrush.com/cli/login?request=7b7c1f6e-9f0b-4b61-9a4b-0d1f6f2f3a11',
  expires_at: new Date(Date.now() + 600_000).toISOString(),
  interval: 3,
};
const SESSION = { access_token: 'jwt-1', refresh_token: 'r-1', expires_at: 2_000_000_000 };
const noSleep = { sleep: async () => {} };

let store;
let calls;
let routes;

const json = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const made = (path) => calls.filter((c) => c.path === path);
const sent = (call) => JSON.parse(call.init.body);

beforeEach(() => {
  vi.resetModules();
  if (!globalThis.crypto?.subtle) vi.stubGlobal('crypto', webcrypto);
  store = {};
  calls = [];
  routes = { 'POST /api/auth/cli/start': () => json(200, START) };
  global.chrome = {
    storage: {
      local: {
        get: vi.fn(async (key) => (key in store ? { [key]: store[key] } : {})),
        set: vi.fn(async (items) => Object.assign(store, items)),
        remove: vi.fn(async (keys) => {
          for (const k of [].concat(keys)) delete store[k];
        }),
      },
    },
  };
  global.fetch = vi.fn(async (url, init = {}) => {
    const u = new URL(url);
    calls.push({ path: u.pathname, init });
    const handler = routes[`${init.method || 'GET'} ${u.pathname}`];
    return handler ? handler(u, init) : json(200, {});
  });
});

const load = () => import('../src/lib/code-login.js');

describe('Sign in with a CLI code', () => {
  it('shows the code, waits while it is pending, then signs in', async () => {
    const answers = [json(202, { error: 'authorization_pending' }), json(200, { user: { id: 'u1', email: 'ops@acme.test' }, session: SESSION })];
    routes['POST /api/auth/cli/token'] = () => answers.shift();
    const { startCodeSignIn, resumeCodeSignIn, getCodeSignIn } = await load();

    const code = await startCodeSignIn();
    expect(code).toEqual({ userCode: 'ABCD-EFGH', verificationUrl: START.verification_url, expiresAt: Date.parse(START.expires_at), error: null });
    expect(await getCodeSignIn()).toEqual(code);

    // The request is bound to an S256 challenge; the verifier stays in storage, out of what the popup gets.
    const { verifier } = store.codeSignIn;
    const start = sent(made('/api/auth/cli/start')[0]);
    expect(start.code_challenge_method).toBe('S256');
    expect(start.code_challenge).toBe(createHash('sha256').update(verifier).digest('base64url'));
    expect(JSON.stringify(code)).not.toContain(verifier);

    expect(await resumeCodeSignIn(noSleep)).toBe(true);
    expect(made('/api/auth/cli/token').map(sent)).toEqual(Array(2).fill({ request_id: START.request_id, code_verifier: verifier }));
    expect(store.oauthTokens).toEqual({ kind: 'session', access_token: 'jwt-1', refresh_token: 'r-1', expires_at: 2_000_000_000_000 });
    expect(store.oauthUser).toEqual({ id: 'u1', email: 'ops@acme.test' });
    expect(await getCodeSignIn()).toBeNull();
  });

  it('is picked up again by a worker the browser restarted', async () => {
    routes['POST /api/auth/cli/token'] = () => json(200, { user: { id: 'u1', email: 'ops@acme.test' }, session: SESSION });
    await (await load()).startCodeSignIn();

    vi.resetModules(); // the worker's memory is gone; storage is not
    expect(await (await load()).resumeCodeSignIn(noSleep)).toBe(true);
    expect(store.oauthTokens.access_token).toBe('jwt-1');
  });

  it('says why a denied code failed and stays signed out', async () => {
    routes['POST /api/auth/cli/token'] = () => json(400, { error: 'access_denied' });
    const { startCodeSignIn, resumeCodeSignIn, getCodeSignIn, cancelCodeSignIn } = await load();

    await startCodeSignIn();
    expect(await resumeCodeSignIn(noSleep)).toBe(false);
    expect((await getCodeSignIn()).error).toMatch(/denied/);
    expect(store.oauthTokens).toBeUndefined();

    await cancelCodeSignIn();
    expect(await getCodeSignIn()).toBeNull();
  });

  it('keeps waiting through a rate limit or a deploy', async () => {
    const answers = [json(429, {}), json(503, {}), json(200, { user: { id: 'u1', email: 'ops@acme.test' }, session: SESSION })];
    routes['POST /api/auth/cli/token'] = () => answers.shift();
    const { startCodeSignIn, resumeCodeSignIn } = await load();

    await startCodeSignIn();
    expect(await resumeCodeSignIn(noSleep)).toBe(true);
    expect(made('/api/auth/cli/token')).toHaveLength(3);
  });

  it('stops polling a code that was cancelled', async () => {
    const { startCodeSignIn, resumeCodeSignIn, cancelCodeSignIn } = await load();

    await startCodeSignIn();
    expect(await resumeCodeSignIn({ sleep: () => cancelCodeSignIn() })).toBe(false);
    expect(made('/api/auth/cli/token')).toHaveLength(0);
  });

  it('gives up on a code that expired', async () => {
    routes['POST /api/auth/cli/start'] = () => json(200, { ...START, expires_at: new Date(Date.now() - 1000).toISOString() });
    const { startCodeSignIn, resumeCodeSignIn } = await load();

    await startCodeSignIn();
    expect(await resumeCodeSignIn(noSleep)).toBe(false);
    expect(store.codeSignIn.error).toMatch(/expired/);
    expect(made('/api/auth/cli/token')).toHaveLength(0);
  });
});

describe('a CLI-code session', () => {
  const stale = () => {
    store.oauthTokens = { kind: 'session', access_token: 'jwt-1', refresh_token: 'r-1', expires_at: Date.now() + 5_000 };
  };

  it('is refreshed at /api/auth/refresh, not the OAuth token endpoint', async () => {
    routes['POST /api/auth/refresh'] = () => json(200, { session: { access_token: 'jwt-2', refresh_token: 'r-2', expires_at: 2_000_000_000 } });
    stale();
    const { getAccessToken } = await import('../src/lib/oauth.js');

    expect(await getAccessToken()).toBe('jwt-2');
    expect(sent(made('/api/auth/refresh')[0])).toEqual({ refresh_token: 'r-1' });
    expect(made('/api/oauth/token')).toHaveLength(0);
    expect(store.oauthTokens).toEqual({ kind: 'session', access_token: 'jwt-2', refresh_token: 'r-2', expires_at: 2_000_000_000_000 });
  });

  it('signs out when its refresh token is refused', async () => {
    routes['POST /api/auth/refresh'] = () => json(401, { error: 'Session expired. Sign in again.' });
    stale();
    const { getAccessToken } = await import('../src/lib/oauth.js');

    expect(await getAccessToken()).toBeNull();
    expect(store.oauthTokens).toBeUndefined();
  });

  it('is forgotten on sign-out without calling the OAuth revoke endpoint', async () => {
    stale();
    const { signOut, isSignedIn } = await import('../src/lib/oauth.js');

    await signOut();

    expect(await isSignedIn()).toBe(false);
    expect(made('/api/oauth/revoke')).toHaveLength(0);
  });
});
