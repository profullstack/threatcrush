import { beforeEach, describe, expect, it, vi } from 'vitest';
const START = {
  device_code: 'secret-device-code',
  user_code: 'ABCD-EFGH',
  verification_uri: 'https://threatcrush.com/oauth/device',
  verification_uri_complete: 'https://threatcrush.com/oauth/device?user_code=ABCD-EFGH',
  expires_in: 600,
  interval: 5,
};
const TOKENS = { access_token: 'access', refresh_token: 'refresh', scope: 'extension', expires_in: 3600 };
const noSleep = { sleep: async () => {} };

let store;
let calls;
let routes;

const json = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const made = (path) => calls.filter((c) => c.path === path);
const sent = (call) => JSON.parse(call.init.body);

beforeEach(() => {
  vi.resetModules();
  store = {};
  calls = [];
  routes = {
    'POST /api/oauth/device': () => json(200, START),
    'GET /api/auth/me': () => json(200, { profile: { id: 'u1', email: 'ops@acme.test' } }),
  };
  global.chrome = {
    tabs: { create: vi.fn().mockResolvedValue({ id: 1 }) },
    action: { openPopup: vi.fn() },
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

describe('OAuth device sign-in', () => {
  it('opens a prefilled tab, keeps the device secret out of the URL and finishes with a read-only grant', async () => {
    const answers = [json(400, { error: 'authorization_pending' }), json(200, TOKENS)];
    routes['POST /api/oauth/token'] = () => answers.shift();
    const { startCodeSignIn, resumeCodeSignIn, getCodeSignIn } = await load();

    const code = await startCodeSignIn();
    expect(Object.fromEntries(calls[0].init.body)).toEqual({ client_id: 'tc_browser_extension', scope: 'extension' });
    expect(chrome.tabs.create).toHaveBeenCalledWith({ url: START.verification_uri_complete });
    expect(code).toMatchObject({ userCode: START.user_code, verificationUrl: START.verification_uri_complete });
    expect(await getCodeSignIn()).toEqual(code);
    expect(JSON.stringify(code)).not.toContain(START.device_code);

    expect(await resumeCodeSignIn(noSleep)).toBe(true);
    expect(made('/api/oauth/token').map((c) => Object.fromEntries(c.init.body))).toEqual(Array(2).fill({
      client_id: 'tc_browser_extension', grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: START.device_code,
    }));
    expect(store.oauthTokens).toMatchObject({ kind: 'oauth', access_token: 'access', refresh_token: 'refresh', client_id: 'tc_browser_extension' });
    expect(store.oauthUser).toEqual({ id: 'u1', email: 'ops@acme.test' });
    expect(await getCodeSignIn()).toBeNull();
    expect(chrome.action.openPopup).toHaveBeenCalledOnce();
  });

  it('survives a worker restart and runs only one poll loop', async () => {
    routes['POST /api/oauth/token'] = () => json(200, TOKENS);
    await (await load()).startCodeSignIn();
    vi.resetModules();
    const { resumeCodeSignIn } = await load();
    const first = resumeCodeSignIn(noSleep);
    expect(resumeCodeSignIn(noSleep)).toBe(first);
    expect(await first).toBe(true);
    expect(made('/api/oauth/token')).toHaveLength(1);
  });

  it.each([
    [400, { error: 'access_denied' }, /denied/],
    [400, { error: 'expired_token' }, /expired/],
    [400, { error: 'invalid_grant' }, /no longer valid/],
    [200, { ...TOKENS, scope: 'mcp' }, /failed/],
    [200, { session: TOKENS }, /failed/],
  ])('stops and discards the secret on %j %j', async (status, data, message) => {
    routes['POST /api/oauth/token'] = () => json(status, data);
    const { startCodeSignIn, resumeCodeSignIn, getCodeSignIn } = await load();
    await startCodeSignIn();
    expect(await resumeCodeSignIn(noSleep)).toBe(false);
    expect((await getCodeSignIn()).error).toMatch(message);
    expect(store.oauthTokens).toBeUndefined();
    expect(store.codeSignIn.deviceCode).toBeUndefined();
  });

  it('respects the poll interval, slow_down, rate limits and network backoff', async () => {
    const answers = [json(400, { error: 'slow_down' }), json(429, {}), json(503, {}), json(200, TOKENS)];
    routes['POST /api/oauth/token'] = () => answers.shift();
    const { startCodeSignIn, resumeCodeSignIn } = await load();
    await startCodeSignIn();
    const waits = [];
    expect(await resumeCodeSignIn({ sleep: async (ms) => waits.push(ms) })).toBe(true);
    expect(waits).toEqual([5000, 10000, 15000, 30000]);
  });

  it('ignores a successful poll that was cancelled in flight', async () => {
    const { startCodeSignIn, resumeCodeSignIn, cancelCodeSignIn } = await load();
    routes['POST /api/oauth/token'] = async () => {
      await cancelCodeSignIn();
      return json(200, TOKENS);
    };
    await startCodeSignIn();
    expect(await resumeCodeSignIn(noSleep)).toBe(false);
    expect(store.oauthTokens).toBeUndefined();
    expect(store.codeSignIn).toBeUndefined();
  });

  it('does not poll past expiry, even if the worker was asleep', async () => {
    const { startCodeSignIn, resumeCodeSignIn } = await load();
    await startCodeSignIn();
    store.codeSignIn.expiresAt = Date.now() - 1;
    expect(await resumeCodeSignIn(noSleep)).toBe(false);
    expect(store.codeSignIn.error).toMatch(/expired/);
    expect(made('/api/oauth/token')).toHaveLength(0);
  });

  it('refuses an unexpected approval URL', async () => {
    routes['POST /api/oauth/device'] = () => json(200, { ...START, verification_uri_complete: 'https://other.test/' });
    await expect((await load()).startCodeSignIn()).rejects.toThrow();
    expect(chrome.tabs.create).not.toHaveBeenCalled();
    expect(store.codeSignIn).toBeUndefined();
  });

  it('clears a request when the browser cannot open the tab', async () => {
    chrome.tabs.create.mockRejectedValue(new Error('Tab blocked'));
    await expect((await load()).startCodeSignIn()).rejects.toThrow(/approval tab/);
    expect(store.codeSignIn).toBeUndefined();
  });

  it('uses browser OAuth + PKCE with older servers, never a password or full-account CLI grant', async () => {
    routes['POST /api/oauth/device'] = () => json(404, {});
    routes['POST /api/oauth/register'] = () => json(201, { client_id: 'tc_client_1' });
    expect(await (await load()).startCodeSignIn()).toBeNull();
    const url = new URL(chrome.tabs.create.mock.calls[0][0].url);
    expect(url.pathname).toBe('/oauth/authorize');
    expect(url.searchParams.get('scope')).toBe('extension');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(store.codeSignIn).toBeUndefined();
    expect(calls.every((c) => c.path.startsWith('/api/oauth/'))).toBe(true);
  });
});

describe('a legacy CLI-code session', () => {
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
