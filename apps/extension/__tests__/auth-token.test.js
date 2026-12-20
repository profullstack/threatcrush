import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createHash, webcrypto } from 'node:crypto';

// "Sign in with ThreatCrush": OAuth against threatcrush.com, tokens in
// chrome.storage.local, shared by the popup and the background worker.

const ORIGIN = 'https://threatcrush.com';
const REDIRECT = `${ORIGIN}/oauth/extension/callback`;

let store;
let calls;
let routes;

const json = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });

function install() {
  store = {};
  calls = [];
  routes = {};
  global.chrome = {
    storage: {
      local: {
        get: vi.fn(async (key) => (key in store ? { [key]: store[key] } : {})),
        set: vi.fn(async (items) => Object.assign(store, items)),
        remove: vi.fn(async (keys) => {
          for (const k of [].concat(keys)) delete store[k];
        }),
      },
      onChanged: { addListener: vi.fn() },
    },
    tabs: { create: vi.fn(async ({ url }) => ({ id: 7, url })), remove: vi.fn(async () => {}) },
    runtime: { sendMessage: vi.fn() },
  };
  global.fetch = vi.fn(async (url, init = {}) => {
    const u = new URL(url);
    calls.push({ url: String(url), path: u.pathname, init });
    const handler = routes[`${init.method || 'GET'} ${u.pathname}`];
    return handler ? handler(u, init) : json(200, {});
  });
}

const form = (init) => Object.fromEntries(new URLSearchParams(init.body));
const signedIn = (extra = {}) => {
  store.oauthTokens = { access_token: 'tc_oat_a', refresh_token: 'tc_ort_a', expires_at: Date.now() + 3600_000, client_id: 'tc_client_1', ...extra };
};

beforeEach(() => {
  vi.resetModules();
  if (!globalThis.crypto?.subtle) vi.stubGlobal('crypto', webcrypto);
  install();
});

describe('sign in', () => {
  it('registers once, opens the consent page with PKCE and the extension scope', async () => {
    routes['POST /api/oauth/register'] = () => json(201, { client_id: 'tc_client_1' });
    const { beginSignIn } = await import('../src/lib/oauth.js');

    await beginSignIn();

    const reg = JSON.parse(calls.find((c) => c.path === '/api/oauth/register').init.body);
    expect(reg).toMatchObject({ redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none' });
    const opened = new URL(chrome.tabs.create.mock.calls[0][0].url);
    expect(opened.origin + opened.pathname).toBe(`${ORIGIN}/oauth/authorize`);
    const q = Object.fromEntries(opened.searchParams);
    expect(q).toMatchObject({ response_type: 'code', client_id: 'tc_client_1', redirect_uri: REDIRECT, code_challenge_method: 'S256', scope: 'extension' });
    // The challenge is the S256 of the verifier kept for the exchange.
    expect(q.code_challenge).toBe(createHash('sha256').update(store.oauthPending.verifier).digest('base64url'));
    expect(q.state).toBe(store.oauthPending.state);

    await beginSignIn();
    expect(calls.filter((c) => c.path === '/api/oauth/register')).toHaveLength(1);
  });

  it('registers again when the server no longer knows the client', async () => {
    store.oauthClient = { client_id: 'tc_client_gone', origin: ORIGIN };
    routes['GET /api/oauth/authorize'] = () => json(400, { error: 'invalid_client' });
    routes['POST /api/oauth/register'] = () => json(201, { client_id: 'tc_client_2' });
    const { beginSignIn } = await import('../src/lib/oauth.js');

    await beginSignIn();

    expect(new URL(chrome.tabs.create.mock.calls[0][0].url).searchParams.get('client_id')).toBe('tc_client_2');
  });

  it('trades the code and verifier for tokens, caches the user and closes the tab', async () => {
    store.oauthPending = { state: 'st', verifier: 'v'.repeat(64), client_id: 'tc_client_1', startedAt: Date.now() };
    routes['POST /api/oauth/token'] = () => json(200, { access_token: 'tc_oat_a', refresh_token: 'tc_ort_a', expires_in: 3600 });
    routes['GET /api/auth/me'] = () => json(200, { profile: { id: 'u1', email: 'me@example.com' } });
    const { completeSignIn } = await import('../src/lib/oauth.js');

    const result = await completeSignIn(`${REDIRECT}?code=abc&state=st&iss=${ORIGIN}`, 7);

    expect(result).toMatchObject({ handled: true, signedIn: true });
    expect(form(calls.find((c) => c.path === '/api/oauth/token').init)).toEqual({
      grant_type: 'authorization_code', code: 'abc', redirect_uri: REDIRECT, client_id: 'tc_client_1', code_verifier: 'v'.repeat(64),
    });
    expect(store.oauthTokens).toMatchObject({ access_token: 'tc_oat_a', refresh_token: 'tc_ort_a' });
    expect(store.oauthUser).toEqual({ id: 'u1', email: 'me@example.com' });
    expect(store.oauthPending).toBeUndefined();
    expect(chrome.tabs.remove).toHaveBeenCalledWith(7);
  });

  it('ignores a callback nobody asked for, or with another state', async () => {
    const { completeSignIn } = await import('../src/lib/oauth.js');
    expect(await completeSignIn(`${REDIRECT}?code=abc&state=st`, 7)).toEqual({ handled: false });
    store.oauthPending = { state: 'mine', verifier: 'v', client_id: 'c', startedAt: Date.now() };
    expect(await completeSignIn(`${REDIRECT}?code=abc&state=theirs`, 7)).toEqual({ handled: false });
    expect(await completeSignIn(`${ORIGIN}/oauth/extension/callback-evil?code=abc&state=mine`, 7)).toEqual({ handled: false });
    expect(calls).toHaveLength(0);
    expect(store.oauthTokens).toBeUndefined();
  });

  it('reports a denied sign-in and stays signed out', async () => {
    store.oauthPending = { state: 'st', verifier: 'v', client_id: 'c', startedAt: Date.now() };
    const { completeSignIn } = await import('../src/lib/oauth.js');
    const result = await completeSignIn(`${REDIRECT}?error=access_denied&state=st`, 7);
    expect(result).toMatchObject({ signedIn: false });
    expect(store.oauthError).toMatch(/cancelled/i);
    expect(store.oauthTokens).toBeUndefined();
  });
});

describe('API auth', () => {
  it('sends the access token with API requests', async () => {
    signedIn();
    const { getUsageStats } = await import('../src/lib/api.js');
    await getUsageStats();
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe('Bearer tc_oat_a');
  });

  it('sends no Authorization header when signed out', async () => {
    const { getUsageStats } = await import('../src/lib/api.js');
    await getUsageStats();
    expect(fetch.mock.calls[0][1].headers).not.toHaveProperty('Authorization');
  });

  it('refreshes an expired token first, and stores the rotated pair', async () => {
    signedIn({ expires_at: Date.now() - 1000 });
    routes['POST /api/oauth/token'] = () => json(200, { access_token: 'tc_oat_b', refresh_token: 'tc_ort_b', expires_in: 3600 });
    const { getUsageStats } = await import('../src/lib/api.js');

    await getUsageStats();

    expect(form(calls[0].init)).toMatchObject({ grant_type: 'refresh_token', refresh_token: 'tc_ort_a' });
    expect(calls[1].init.headers.Authorization).toBe('Bearer tc_oat_b');
    expect(store.oauthTokens).toMatchObject({ access_token: 'tc_oat_b', refresh_token: 'tc_ort_b' });
  });

  it('retries once with a fresh token when the API answers 401', async () => {
    signedIn();
    routes['GET /api/usage'] = (_u, init) => (init.headers.Authorization === 'Bearer tc_oat_b' ? json(200, { ok: 1 }) : json(401, { error: 'Not authenticated' }));
    routes['POST /api/oauth/token'] = () => json(200, { access_token: 'tc_oat_b', refresh_token: 'tc_ort_b', expires_in: 3600 });
    const { getUsageStats } = await import('../src/lib/api.js');
    expect(await getUsageStats()).toEqual({ ok: 1 });
  });

  it('signs out when the grant was disconnected on the site', async () => {
    signedIn({ expires_at: Date.now() - 1000 });
    store.oauthUser = { id: 'u1', email: 'me@example.com' };
    routes['POST /api/oauth/token'] = () => json(400, { error: 'invalid_grant' });
    const { getAuthToken } = await import('../src/lib/api.js');
    expect(await getAuthToken()).toBeNull();
    expect(store.oauthTokens).toBeUndefined();
    expect(store.oauthUser).toBeUndefined();
  });

  it('stays signed in when a refresh fails because the network is down', async () => {
    signedIn({ expires_at: Date.now() - 1000 });
    routes['POST /api/oauth/token'] = () => json(503, {});
    const { getAuthToken } = await import('../src/lib/api.js');
    await expect(getAuthToken()).rejects.toThrow(/reach/i);
    expect(store.oauthTokens.refresh_token).toBe('tc_ort_a');
  });
});

describe('auth store', () => {
  it('needs no build-time configuration: signed out, with no error', async () => {
    const { useAuthStore } = await import('../src/store/auth.js');
    await useAuthStore.getState().initialize();
    expect(useAuthStore.getState()).toMatchObject({ loading: false, user: null, error: null, pending: false });
  });

  it('shows the stored user, and asks the worker to start a sign-in', async () => {
    signedIn();
    store.oauthUser = { id: 'u1', email: 'me@example.com' };
    const { useAuthStore } = await import('../src/store/auth.js');
    await useAuthStore.getState().initialize();
    expect(useAuthStore.getState().user).toEqual({ id: 'u1', email: 'me@example.com' });

    chrome.runtime.sendMessage.mockResolvedValue({ ok: true });
    await useAuthStore.getState().login();
    expect(chrome.runtime.sendMessage).toHaveBeenCalledWith({ type: 'OAUTH_START' });
  });

  it('a slow revocation cannot clear a subsequent device sign-in', async () => {
    signedIn();
    const { promise, resolve } = Promise.withResolvers();
    routes['POST /api/oauth/revoke'] = () => promise;
    const { useAuthStore } = await import('../src/store/auth.js');
    const done = useAuthStore.getState().logout();
    await vi.waitFor(() => expect(store.oauthTokens).toBeUndefined());
    const code = { userCode: 'ABCD-EFGH' };
    useAuthStore.setState({ code });
    resolve(json(200, {}));
    await done;
    expect(useAuthStore.getState().code).toEqual(code);
  });

  it('logout revokes the grant and forgets it', async () => {
    signedIn();
    const { useAuthStore } = await import('../src/store/auth.js');
    await useAuthStore.getState().logout();
    expect(form(calls.find((c) => c.path === '/api/oauth/revoke').init)).toEqual({ token: 'tc_ort_a' });
    expect(store.oauthTokens).toBeUndefined();
    expect(useAuthStore.getState().user).toBeNull();
  });
});
