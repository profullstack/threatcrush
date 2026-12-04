/**
 * Sign-in for the extension. Two ways, both ending in one record under `auth`
 * in chrome.storage.local, which the popup and the background worker share:
 *
 *   OAuth 2.1 (default)  dynamic client registration at threatcrush.com, then
 *                        the authorization code flow with PKCE S256 through
 *                        the browser's identity API. The token is granted
 *                        `account:read`: it reads your organizations,
 *                        detections and attack map, and cannot change anything.
 *   CLI code             the same link login as `threatcrush login`: a short
 *                        code you approve at threatcrush.com. For browsers
 *                        with no identity API (Safari).
 *
 * No password is typed into the extension and no key is baked into the build.
 * Sign-in runs in the background worker: the popup closes as soon as another
 * window takes focus, and would take a half-finished sign-in with it.
 */

export const APP_URL = (import.meta.env?.VITE_APP_URL || 'https://threatcrush.com').replace(/\/+$/, '');
export const SCOPE = 'account:read';
export const CLIENT_NAME = 'ThreatCrush browser extension';

const AUTH_KEY = 'auth';
const CLIENT_KEY = 'oauthClient';
const PENDING_KEY = 'pendingSignIn';
/** Refresh this long before the access token expires. */
const REFRESH_EARLY_MS = 60_000;

// ─── Pure helpers (unit tested) ───

export function b64url(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function randomString(bytes = 32) {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** PKCE S256: a verifier and its challenge. */
export async function pkce() {
  const verifier = randomString(48);
  const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  return { verifier, challenge };
}

export function authorizeUrl({ clientId, redirectUri, challenge, state, scope = SCOPE }) {
  const q = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state,
    scope,
  });
  return `${APP_URL}/oauth/authorize?${q}`;
}

/** The code from the redirect the authorization server sent back, after checking state. */
export function codeFromRedirect(url, state) {
  const p = new URL(url).searchParams;
  if (p.get('error') === 'access_denied') throw new Error('Sign-in was cancelled.');
  if (p.get('error')) throw new Error(`Sign-in was refused: ${p.get('error_description') || p.get('error')}`);
  if (p.get('state') !== state) throw new Error('The sign-in answer did not match the request.');
  const code = p.get('code');
  if (!code) throw new Error('The sign-in answer had no code.');
  return code;
}

/** Does this access token need replacing before it is used? */
export function isStale(auth, now = Date.now()) {
  return Boolean(auth?.expiresAt) && auth.expiresAt - now < REFRESH_EARLY_MS;
}

// ─── Storage ───

const local = () => globalThis.chrome?.storage?.local;
/** In memory, cleared when the browser exits: where a sign-in in progress lives. */
const session = () => globalThis.chrome?.storage?.session || local();

export async function getAuth() {
  const s = local();
  return s ? (await s.get(AUTH_KEY))[AUTH_KEY] || null : null;
}

async function setAuth(auth) {
  await local().set({ [AUTH_KEY]: auth });
}

/** Run `fn` while no other extension page or worker is refreshing. */
function exclusive(fn) {
  const locks = globalThis.navigator?.locks;
  return locks?.request ? locks.request('threatcrush-auth', fn) : fn();
}

async function postJson(path, body) {
  const res = await fetch(`${APP_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { res, data: await res.json().catch(() => ({})) };
}

async function postForm(path, body) {
  const res = await fetch(`${APP_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(body),
  });
  return { res, data: await res.json().catch(() => ({})) };
}

// ─── Keeping the token fresh ───

/**
 * Trade the refresh token for a new pair. Both kinds rotate the refresh token,
 * so the answer is 'dead' only when the server refused it; a network error or
 * a 5xx is 'unavailable' and the sign-in is kept.
 */
async function exchangeRefresh(auth) {
  let out;
  try {
    out =
      auth.kind === 'oauth'
        ? await postForm('/api/oauth/token', {
            grant_type: 'refresh_token',
            refresh_token: auth.refresh,
            client_id: auth.clientId || '',
          })
        : await postJson('/api/auth/refresh', { refresh_token: auth.refresh });
  } catch {
    return { outcome: 'unavailable' };
  }
  const { res, data } = out;
  if (res.status === 429 || res.status >= 500) return { outcome: 'unavailable' };
  if (auth.kind === 'oauth') {
    if (!res.ok || !data.access_token || !data.refresh_token) return { outcome: 'dead' };
    return {
      outcome: 'refreshed',
      auth: {
        ...auth,
        access: data.access_token,
        refresh: data.refresh_token,
        expiresAt: Date.now() + (data.expires_in ?? 3600) * 1000,
      },
    };
  }
  const s = data.session;
  if (!res.ok || !s?.access_token || !s.refresh_token) return { outcome: 'dead' };
  return {
    outcome: 'refreshed',
    auth: {
      ...auth,
      access: s.access_token,
      refresh: s.refresh_token,
      expiresAt: s.expires_at ? s.expires_at * 1000 : Date.now() + 3600_000,
    },
  };
}

/**
 * A usable access token, or null when signed out. Refreshes a token that is
 * about to expire (or, with `force`, one the API just refused).
 *
 * The popup and the worker can both notice the same stale token. The lock
 * makes them take turns, and whoever goes second finds the token already
 * replaced; where locks are missing, a refused refresh re-reads storage before
 * concluding the sign-in is over, because rotation means the loser of that
 * race is always refused.
 */
export async function getAuthToken({ force = false } = {}) {
  const auth = await getAuth();
  if (!auth?.access) return null;
  if (!force && !isStale(auth)) return auth.access;
  if (!auth.refresh) return auth.access;

  return exclusive(async () => {
    const current = await getAuth();
    if (!current?.access) return null;
    // Someone else refreshed while we waited.
    if (current.access !== auth.access && !isStale(current)) return current.access;

    const result = await exchangeRefresh(current);
    if (result.outcome === 'refreshed') {
      await setAuth(result.auth);
      return result.auth.access;
    }
    if (result.outcome === 'dead') {
      const latest = await getAuth();
      if (latest?.refresh && latest.refresh !== current.refresh) return latest.access;
      await local().remove(AUTH_KEY);
      return null;
    }
    return current.access;
  });
}

// ─── Who is signed in ───

async function fetchEmail(access) {
  try {
    const res = await fetch(`${APP_URL}/api/auth/me`, { headers: { Authorization: `Bearer ${access}` } });
    if (!res.ok) return null;
    const { profile } = await res.json();
    return profile?.email || null;
  } catch {
    return null;
  }
}

// ─── OAuth 2.1 ───

const identityApi = () => globalThis.browser?.identity || globalThis.chrome?.identity;

/** True where "Sign in with ThreatCrush" can open its window (not Safari). */
export function canUseOAuth() {
  return typeof identityApi()?.launchWebAuthFlow === 'function';
}

async function registerClient(redirectUri) {
  const { res, data } = await postJson('/api/oauth/register', {
    client_name: CLIENT_NAME,
    client_uri: APP_URL,
    redirect_uris: [redirectUri],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
  });
  if (!res.ok || !data.client_id) {
    throw new Error(`Could not register with threatcrush.com: ${data.error_description || data.error || res.status}`);
  }
  await local().set({ [CLIENT_KEY]: { clientId: data.client_id, redirectUri } });
  return data.client_id;
}

/**
 * This install's client id for `redirectUri`, registering on first use. The
 * saved one is checked against the server first: a client it no longer knows
 * would otherwise leave the person looking at an error page in the sign-in
 * window with no way forward.
 */
async function oauthClient(redirectUri, challenge) {
  const saved = (await local().get(CLIENT_KEY))[CLIENT_KEY];
  if (saved?.clientId && saved.redirectUri === redirectUri) {
    const q = new URLSearchParams({
      response_type: 'code',
      client_id: saved.clientId,
      redirect_uri: redirectUri,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      scope: SCOPE,
    });
    const res = await fetch(`${APP_URL}/api/oauth/authorize?${q}`).catch(() => null);
    // Only a definite "unknown client" re-registers; anything else keeps the saved id.
    if (!res || res.status !== 400) return saved.clientId;
  }
  return registerClient(redirectUri);
}

export async function signInOAuth() {
  const identity = identityApi();
  if (!canUseOAuth()) throw new Error('This browser cannot open the sign-in window. Use a CLI code instead.');
  const redirectUri = identity.getRedirectURL('oauth');
  const { verifier, challenge } = await pkce();
  const clientId = await oauthClient(redirectUri, challenge);
  const state = randomString(16);

  let back;
  try {
    back = await identity.launchWebAuthFlow({
      url: authorizeUrl({ clientId, redirectUri, challenge, state }),
      interactive: true,
    });
  } catch {
    // The window was closed, or the browser refused to open it.
    throw new Error('Sign-in was cancelled.');
  }
  const code = codeFromRedirect(back, state);

  const { res, data } = await postForm('/api/oauth/token', {
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    client_id: clientId,
    code_verifier: verifier,
  });
  if (!res.ok || !data.access_token) {
    throw new Error(`Sign-in did not finish: ${data.error_description || data.error || res.status}`);
  }
  const auth = {
    kind: 'oauth',
    access: data.access_token,
    refresh: data.refresh_token || null,
    clientId,
    expiresAt: Date.now() + (data.expires_in ?? 3600) * 1000,
    user: { email: await fetchEmail(data.access_token) },
  };
  await setAuth(auth);
  return auth;
}

// ─── CLI code (the `threatcrush login` link flow) ───

/** The sign-in waiting for approval, without its secret: what the popup shows. */
function publicPending(p) {
  if (!p) return null;
  return { userCode: p.userCode, verificationUrl: p.verificationUrl, expiresAt: p.expiresAt, error: p.error || null };
}

async function readPending() {
  return (await session().get(PENDING_KEY))[PENDING_KEY] || null;
}

export async function getPendingSignIn() {
  const p = await readPending();
  if (p && !p.error && p.expiresAt <= Date.now()) {
    await session().remove(PENDING_KEY);
    return null;
  }
  return publicPending(p);
}

export async function cancelCodeSignIn() {
  await session().remove(PENDING_KEY);
}

/** Step 1: open a request and return the code to approve at threatcrush.com. */
export async function startCodeSignIn() {
  const { verifier, challenge } = await pkce();
  const { res, data } = await postJson('/api/auth/cli/start', {
    code_challenge: challenge,
    code_challenge_method: 'S256',
    device_name: 'Browser extension',
  });
  if (!res.ok || !data.request_id || !data.verification_url || !data.user_code) {
    throw new Error(data.error || `Could not start the code sign-in (${res.status})`);
  }
  const pending = {
    requestId: data.request_id,
    verifier,
    userCode: data.user_code,
    verificationUrl: data.verification_url,
    expiresAt: Date.parse(data.expires_at) || Date.now() + 10 * 60_000,
    intervalMs: Math.max(1, data.interval || 3) * 1000,
  };
  await session().set({ [PENDING_KEY]: pending });
  return publicPending(pending);
}

const CODE_ERRORS = {
  access_denied: 'The sign-in was denied in the browser.',
  expired_token: 'The code expired before it was approved.',
  invalid_grant: 'That code is no longer valid. Start again.',
};

let polling = null;

async function pollOnce(p) {
  let out;
  try {
    out = await postJson('/api/auth/cli/token', { request_id: p.requestId, code_verifier: p.verifier });
  } catch {
    return 'wait';
  }
  const { res, data } = out;
  if (res.ok && data.session?.access_token) {
    await setAuth({
      kind: 'session',
      access: data.session.access_token,
      refresh: data.session.refresh_token || null,
      expiresAt: data.session.expires_at ? data.session.expires_at * 1000 : Date.now() + 3600_000,
      user: { email: data.user?.email || null },
    });
    await session().remove(PENDING_KEY);
    return 'done';
  }
  // 202 is "not approved yet"; a rate limit or a deploy in progress also waits.
  if (res.status === 202 || data.error === 'authorization_pending' || res.status === 429 || res.status >= 500) return 'wait';
  await session().set({ [PENDING_KEY]: { ...p, error: CODE_ERRORS[data.error] || data.error || `Sign-in failed (${res.status})` } });
  return 'failed';
}

/**
 * Step 2: poll until approved, denied or expired. The request is kept in
 * session storage, so a worker the browser stopped mid-wait picks it up again
 * (call this at worker start-up and whenever the popup asks for the status).
 * Resolves true once signed in.
 */
export function resumeCodeSignIn({ sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  polling ??= (async () => {
    for (;;) {
      const p = await readPending();
      if (!p || p.error) return false;
      if (p.expiresAt <= Date.now()) {
        await session().set({ [PENDING_KEY]: { ...p, error: CODE_ERRORS.expired_token } });
        return false;
      }
      await sleep(p.intervalMs);
      // Cancelled, or replaced by a newer request, while we slept.
      const still = await readPending();
      if (!still || still.requestId !== p.requestId) continue;
      const step = await pollOnce(p);
      if (step === 'done') return true;
      if (step === 'failed') return false;
    }
  })().finally(() => {
    polling = null;
  });
  return polling;
}

// ─── Sign out ───

export async function signOut() {
  const auth = await getAuth();
  await local().remove(AUTH_KEY);
  await session().remove(PENDING_KEY);
  // Ends the whole grant, so it also leaves Account → Connected apps.
  if (auth?.kind === 'oauth' && (auth.refresh || auth.access)) {
    await postForm('/api/oauth/revoke', { token: auth.refresh || auth.access, client_id: auth.clientId || '' }).catch(() => {});
  }
}
