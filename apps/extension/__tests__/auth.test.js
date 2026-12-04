import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const REDIRECT = 'https://aliammdpcdlkhiafogababjkgmhdinmm.chromiumapp.org/oauth';

let local;
let session;
/** Handlers by "METHOD /path": each returns [status, body]. */
let routes;
let calls;

function area(store) {
  return {
    get: vi.fn(async (key) => (key in store ? { [key]: store[key] } : {})),
    set: vi.fn(async (items) => Object.assign(store, items)),
    remove: vi.fn(async (key) => {
      delete store[key];
    }),
  };
}

const bodyOf = (init) => {
  if (!init?.body) return {};
  if (init.body instanceof URLSearchParams) return Object.fromEntries(init.body);
  return JSON.parse(init.body);
};

beforeEach(() => {
  vi.resetModules();
  local = {};
  session = {};
  routes = {};
  calls = [];
  global.chrome = {
    storage: { local: area(local), session: area(session) },
    identity: {
      getRedirectURL: (path) => `https://aliammdpcdlkhiafogababjkgmhdinmm.chromiumapp.org/${path}`,
      // Approve: send the browser back with a code and the state it was given.
      launchWebAuthFlow: vi.fn(async ({ url }) => {
        const state = new URL(url).searchParams.get('state');
        return `${REDIRECT}?code=the-code&state=${state}&iss=https%3A%2F%2Fthreatcrush.com`;
      }),
    },
  };
  global.fetch = vi.fn(async (url, init = {}) => {
    const u = new URL(url);
    const key = `${init.method || 'GET'} ${u.pathname}`;
    const call = { key, query: Object.fromEntries(u.searchParams), body: bodyOf(init), headers: init.headers || {} };
    calls.push(call);
    const handler = routes[key];
    if (!handler) throw new Error(`unexpected request: ${key}`);
    const [status, body] = handler(call);
    return { ok: status >= 200 && status < 300, status, json: async () => body };
  });
});

const load = () => import('../src/lib/auth.js');
const made = (key) => calls.filter((c) => c.key === key);

/** The server side of a sign-in that is approved. */
function serveOAuth() {
  routes['POST /api/oauth/register'] = () => [201, { client_id: 'tc_client_1' }];
  routes['POST /api/oauth/token'] = ({ body }) =>
    body.grant_type === 'authorization_code'
      ? [200, { access_token: 'tc_oat_1', refresh_token: 'tc_ort_1', expires_in: 3600, scope: 'account:read' }]
      : [200, { access_token: 'tc_oat_2', refresh_token: 'tc_ort_2', expires_in: 3600, scope: 'account:read' }];
  routes['GET /api/auth/me'] = () => [200, { profile: { email: 'ops@acme.test' } }];
}

describe('PKCE and the authorization request', () => {
  it('derives the S256 challenge from the verifier', async () => {
    const { pkce } = await load();
    const { verifier, challenge } = await pkce();
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
    expect(challenge).toBe(createHash('sha256').update(verifier).digest('base64url'));
  });

  it('asks for account:read with PKCE S256', async () => {
    const { authorizeUrl } = await load();
    const u = new URL(authorizeUrl({ clientId: 'c', redirectUri: REDIRECT, challenge: 'x'.repeat(43), state: 's' }));
    expect(u.origin + u.pathname).toBe('https://threatcrush.com/oauth/authorize');
    expect(Object.fromEntries(u.searchParams)).toMatchObject({
      response_type: 'code',
      client_id: 'c',
      redirect_uri: REDIRECT,
      code_challenge_method: 'S256',
      scope: 'account:read',
      state: 's',
    });
  });

  it('takes the code only when state matches', async () => {
    const { codeFromRedirect } = await load();
    expect(codeFromRedirect(`${REDIRECT}?code=abc&state=s`, 's')).toBe('abc');
    expect(() => codeFromRedirect(`${REDIRECT}?code=abc&state=other`, 's')).toThrow(/did not match/);
    expect(() => codeFromRedirect(`${REDIRECT}?error=access_denied&state=s`, 's')).toThrow(/cancelled/);
    expect(() => codeFromRedirect(`${REDIRECT}?error=invalid_scope&error_description=nope&state=s`, 's')).toThrow(/nope/);
  });
});

describe('Sign in with ThreatCrush (OAuth 2.1)', () => {
  it('registers, authorizes with PKCE, and stores the tokens', async () => {
    serveOAuth();
    const { signInOAuth, getAuthToken } = await load();

    const auth = await signInOAuth();

    expect(made('POST /api/oauth/register')[0].body).toMatchObject({
      redirect_uris: [REDIRECT],
      token_endpoint_auth_method: 'none',
    });
    const asked = new URL(chrome.identity.launchWebAuthFlow.mock.calls[0][0].url).searchParams;
    const exchange = made('POST /api/oauth/token')[0].body;
    expect(exchange).toMatchObject({ grant_type: 'authorization_code', code: 'the-code', redirect_uri: REDIRECT, client_id: 'tc_client_1' });
    // The verifier sent to the token endpoint is the one behind the challenge that was authorized.
    expect(createHash('sha256').update(exchange.code_verifier).digest('base64url')).toBe(asked.get('code_challenge'));

    expect(auth).toMatchObject({ kind: 'oauth', access: 'tc_oat_1', refresh: 'tc_ort_1', clientId: 'tc_client_1', user: { email: 'ops@acme.test' } });
    expect(local.auth).toEqual(auth);
    expect(await getAuthToken()).toBe('tc_oat_1');
  });

  it('reuses its client id, and registers again only when the server no longer knows it', async () => {
    serveOAuth();
    let known = true;
    routes['GET /api/oauth/authorize'] = () => (known ? [200, { client: { name: 'x' } }] : [400, { error: 'invalid_client' }]);
    const { signInOAuth } = await load();

    await signInOAuth();
    await signInOAuth();
    expect(made('POST /api/oauth/register')).toHaveLength(1);

    known = false;
    await signInOAuth();
    expect(made('POST /api/oauth/register')).toHaveLength(2);
  });

  it('reports a closed sign-in window as cancelled and stores nothing', async () => {
    serveOAuth();
    chrome.identity.launchWebAuthFlow.mockRejectedValueOnce(new Error('The user did not approve access.'));
    const { signInOAuth } = await load();

    await expect(signInOAuth()).rejects.toThrow(/cancelled/);
    expect(local.auth).toBeUndefined();
  });

  it('says to use a CLI code where the browser has no identity API', async () => {
    delete chrome.identity;
    const { canUseOAuth, signInOAuth } = await load();
    expect(canUseOAuth()).toBe(false);
    await expect(signInOAuth()).rejects.toThrow(/CLI code/);
  });
});

describe('keeping the token fresh', () => {
  const stale = (extra = {}) => ({
    kind: 'oauth',
    access: 'tc_oat_1',
    refresh: 'tc_ort_1',
    clientId: 'tc_client_1',
    expiresAt: Date.now() + 5_000,
    user: { email: 'ops@acme.test' },
    ...extra,
  });

  it('rotates an OAuth token that is about to expire', async () => {
    serveOAuth();
    local.auth = stale();
    const { getAuthToken } = await load();

    expect(await getAuthToken()).toBe('tc_oat_2');
    expect(made('POST /api/oauth/token')[0].body).toMatchObject({ grant_type: 'refresh_token', refresh_token: 'tc_ort_1', client_id: 'tc_client_1' });
    expect(local.auth).toMatchObject({ access: 'tc_oat_2', refresh: 'tc_ort_2', user: { email: 'ops@acme.test' } });
  });

  it('refreshes a CLI-code session through /api/auth/refresh', async () => {
    routes['POST /api/auth/refresh'] = () => [200, { session: { access_token: 'jwt-2', refresh_token: 'r-2', expires_at: 2_000_000_000 } }];
    local.auth = stale({ kind: 'session', access: 'jwt-1', refresh: 'r-1' });
    const { getAuthToken } = await load();

    expect(await getAuthToken()).toBe('jwt-2');
    expect(made('POST /api/auth/refresh')[0].body).toEqual({ refresh_token: 'r-1' });
    expect(local.auth).toMatchObject({ kind: 'session', access: 'jwt-2', refresh: 'r-2', expiresAt: 2_000_000_000_000 });
  });

  it('signs out when the refresh token is refused', async () => {
    routes['POST /api/oauth/token'] = () => [400, { error: 'invalid_grant' }];
    local.auth = stale();
    const { getAuthToken } = await load();

    expect(await getAuthToken()).toBeNull();
    expect(local.auth).toBeUndefined();
  });

  it('keeps the sign-in when the server cannot be reached', async () => {
    routes['POST /api/oauth/token'] = () => [503, {}];
    local.auth = stale();
    const { getAuthToken } = await load();

    expect(await getAuthToken()).toBe('tc_oat_1');
    expect(local.auth).toMatchObject({ refresh: 'tc_ort_1' });
  });

  it('does not sign out the loser of a refresh race', async () => {
    // Another page rotated the token while this refresh was in flight, so ours is refused.
    routes['POST /api/oauth/token'] = () => {
      local.auth = stale({ access: 'tc_oat_other', refresh: 'tc_ort_other', expiresAt: Date.now() + 3600_000 });
      return [400, { error: 'invalid_grant' }];
    };
    local.auth = stale();
    const { getAuthToken } = await load();

    expect(await getAuthToken()).toBe('tc_oat_other');
    expect(local.auth).toMatchObject({ refresh: 'tc_ort_other' });
  });
});

describe('Sign in with a CLI code', () => {
  const START = {
    request_id: '7b7c1f6e-9f0b-4b61-9a4b-0d1f6f2f3a11',
    user_code: 'ABCD-EFGH',
    verification_url: 'https://threatcrush.com/cli/login?request=7b7c1f6e-9f0b-4b61-9a4b-0d1f6f2f3a11',
    expires_at: new Date(Date.now() + 600_000).toISOString(),
    interval: 3,
  };
  const noSleep = { sleep: async () => {} };

  it('shows the code, waits while pending, then stores the session', async () => {
    routes['POST /api/auth/cli/start'] = () => [200, START];
    const answers = [
      [202, { error: 'authorization_pending' }],
      [200, { user: { id: 'u1', email: 'ops@acme.test' }, session: { access_token: 'jwt-1', refresh_token: 'r-1', expires_at: 2_000_000_000 } }],
    ];
    routes['POST /api/auth/cli/token'] = () => answers.shift();
    const { startCodeSignIn, resumeCodeSignIn, getPendingSignIn } = await load();

    const pending = await startCodeSignIn();
    expect(pending).toEqual({ userCode: 'ABCD-EFGH', verificationUrl: START.verification_url, expiresAt: Date.parse(START.expires_at), error: null });
    // The request was bound to an S256 challenge whose verifier never leaves storage.
    const sent = made('POST /api/auth/cli/start')[0].body;
    expect(sent.code_challenge_method).toBe('S256');
    expect(createHash('sha256').update(session.pendingSignIn.verifier).digest('base64url')).toBe(sent.code_challenge);
    const { verifier } = session.pendingSignIn;
    expect(JSON.stringify(pending)).not.toContain(verifier);

    expect(await resumeCodeSignIn(noSleep)).toBe(true);
    expect(made('POST /api/auth/cli/token')).toHaveLength(2);
    expect(made('POST /api/auth/cli/token')[0].body).toEqual({ request_id: START.request_id, code_verifier: verifier });
    expect(local.auth).toMatchObject({ kind: 'session', access: 'jwt-1', refresh: 'r-1', user: { email: 'ops@acme.test' } });
    expect(await getPendingSignIn()).toBeNull();
  });

  it('a worker that was stopped picks the pending request up again', async () => {
    routes['POST /api/auth/cli/start'] = () => [200, START];
    routes['POST /api/auth/cli/token'] = () => [200, { user: { email: 'ops@acme.test' }, session: { access_token: 'jwt-1', refresh_token: 'r-1' } }];
    await (await load()).startCodeSignIn();

    vi.resetModules(); // the worker restarts: memory is gone, session storage is not
    expect(await (await load()).resumeCodeSignIn(noSleep)).toBe(true);
    expect(local.auth).toMatchObject({ access: 'jwt-1' });
  });

  it('shows why a denied code failed and stays signed out', async () => {
    routes['POST /api/auth/cli/start'] = () => [200, START];
    routes['POST /api/auth/cli/token'] = () => [400, { error: 'access_denied' }];
    const { startCodeSignIn, resumeCodeSignIn, getPendingSignIn, cancelCodeSignIn } = await load();

    await startCodeSignIn();
    expect(await resumeCodeSignIn(noSleep)).toBe(false);
    expect((await getPendingSignIn()).error).toMatch(/denied/);
    expect(local.auth).toBeUndefined();

    await cancelCodeSignIn();
    expect(await getPendingSignIn()).toBeNull();
  });

  it('stops polling a code that was cancelled', async () => {
    routes['POST /api/auth/cli/start'] = () => [200, START];
    const { startCodeSignIn, resumeCodeSignIn, cancelCodeSignIn } = await load();

    await startCodeSignIn();
    expect(await resumeCodeSignIn({ sleep: () => cancelCodeSignIn() })).toBe(false);
    expect(made('POST /api/auth/cli/token')).toHaveLength(0);
  });
});

describe('sign out', () => {
  it('forgets the tokens and ends the OAuth grant', async () => {
    routes['POST /api/oauth/revoke'] = () => [200, {}];
    local.auth = { kind: 'oauth', access: 'tc_oat_1', refresh: 'tc_ort_1', clientId: 'tc_client_1' };
    const { signOut, getAuthToken } = await load();

    await signOut();

    expect(await getAuthToken()).toBeNull();
    expect(made('POST /api/oauth/revoke')[0].body).toMatchObject({ token: 'tc_ort_1' });
  });
});

describe('API requests', () => {
  it('carry the access token', async () => {
    routes['GET /api/orgs'] = () => [200, { organizations: [] }];
    local.auth = { kind: 'oauth', access: 'tc_oat_1', refresh: 'tc_ort_1', expiresAt: Date.now() + 3600_000 };
    const { listOrganizations } = await import('../src/lib/api.js');

    await listOrganizations();

    expect(made('GET /api/orgs')[0].headers.Authorization).toBe('Bearer tc_oat_1');
  });

  it('send no Authorization header when signed out', async () => {
    routes['GET /api/orgs'] = () => [401, { error: 'Not authenticated' }];
    const { listOrganizations } = await import('../src/lib/api.js');

    await expect(listOrganizations()).rejects.toThrow(/Not authenticated/);
    expect(made('GET /api/orgs')).toHaveLength(1);
    expect(made('GET /api/orgs')[0].headers).not.toHaveProperty('Authorization');
  });

  it('refresh once and retry when the token is refused', async () => {
    serveOAuth();
    routes['GET /api/orgs'] = ({ headers }) =>
      headers.Authorization === 'Bearer tc_oat_2' ? [200, { organizations: [{ id: 'o1' }] }] : [401, { error: 'Not authenticated' }];
    local.auth = { kind: 'oauth', access: 'tc_oat_1', refresh: 'tc_ort_1', clientId: 'tc_client_1', expiresAt: Date.now() + 3600_000 };
    const { listOrganizations } = await import('../src/lib/api.js');

    expect(await listOrganizations()).toEqual({ organizations: [{ id: 'o1' }] });
    expect(made('GET /api/orgs')).toHaveLength(2);
    expect(made('POST /api/oauth/token')).toHaveLength(1);
  });
});
