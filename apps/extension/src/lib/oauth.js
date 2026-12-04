/**
 * "Sign in with ThreatCrush": OAuth 2.1 against threatcrush.com (authorization
 * code + PKCE S256, public client, rotating refresh tokens). The extension
 * holds no password and no Supabase key, so there is nothing to configure at
 * build time.
 *
 *   1. register once per install (RFC 7591, POST /api/oauth/register);
 *   2. open threatcrush.com/oauth/authorize in a tab: the user signs in there
 *      (or already is) and allows the read-only `extension` scope;
 *   3. the site redirects that tab to /oauth/extension/callback?code=…; the
 *      background worker sees the URL (host permission), trades the code and
 *      the PKCE verifier for tokens, and closes the tab.
 *
 * Everything lives in chrome.storage.local so the popup and the background
 * worker share one sign-in. Server side: apps/web/src/lib/mcp-oauth.ts.
 *
 * The other way in is a CLI code (lib/code-login.js). It ends in the same
 * token record with `kind: 'session'`, which is refreshed at /api/auth/refresh
 * instead of the OAuth token endpoint.
 */

const API_URL = (import.meta.env.VITE_APP_URL || 'https://threatcrush.com').replace(/\/+$/, '');

export const SCOPE = 'extension';
export const REDIRECT_URI = `${API_URL}/oauth/extension/callback`;

export const CLIENT_KEY = 'oauthClient';
export const TOKENS_KEY = 'oauthTokens';
export const PENDING_KEY = 'oauthPending';
export const USER_KEY = 'oauthUser';
export const ERROR_KEY = 'oauthError';

/** A sign-in tab left open longer than this is abandoned. Codes live 5 minutes server side. */
const PENDING_TTL_MS = 15 * 60 * 1000;
/** Refresh this long before the access token expires. */
const EXPIRY_SKEW_MS = 60 * 1000;

const get = async (key) => (await chrome.storage.local.get(key))[key] ?? null;
const set = (key, value) => chrome.storage.local.set({ [key]: value });
const remove = (...keys) => chrome.storage.local.remove(keys);

// ─── PKCE ───

function base64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomString(bytes = 32) {
  return base64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function challengeFor(verifier) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

// ─── Client registration ───

async function registerClient() {
  const res = await fetch(`${API_URL}/api/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'ThreatCrush browser extension',
      client_uri: 'https://threatcrush.com',
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.client_id) {
    throw new Error(data.error_description || 'Could not reach ThreatCrush to start sign-in.');
  }
  const client = { client_id: data.client_id, origin: API_URL };
  await set(CLIENT_KEY, client);
  return client;
}

/** This install's client id, registering on first use (or after the build's origin changed). */
async function ensureClient() {
  const client = await get(CLIENT_KEY);
  return client?.client_id && client.origin === API_URL ? client : registerClient();
}

function authorizeParams(clientId, challenge, state) {
  return new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    scope: SCOPE,
    state,
  });
}

// ─── Sign in ───

/**
 * Start a sign-in: opens the consent page in a new tab. Resolves once the tab
 * is open; the rest happens in completeSignIn when the tab comes back.
 */
export async function beginSignIn() {
  await remove(ERROR_KEY);
  const verifier = randomString(48);
  const state = randomString(16);
  const challenge = await challengeFor(verifier);

  let client = await ensureClient();
  let params = authorizeParams(client.client_id, challenge, state);
  // A client the server no longer knows (registrations can be pruned) would
  // strand the user on an error page: check first and register again.
  const check = await fetch(`${API_URL}/api/oauth/authorize?${params}`, { cache: 'no-store' }).catch(() => null);
  if (!check) throw new Error('Could not reach ThreatCrush. Check your connection and try again.');
  if (check.status === 400) {
    client = await registerClient();
    params = authorizeParams(client.client_id, challenge, state);
  }

  await set(PENDING_KEY, { state, verifier, client_id: client.client_id, startedAt: Date.now() });
  const tab = await chrome.tabs.create({ url: `${API_URL}/oauth/authorize?${params}` });
  return { tabId: tab?.id ?? null };
}

/** True for the URL the consent page sends the sign-in tab back to. */
export function isCallbackUrl(url) {
  return typeof url === 'string' && (url === REDIRECT_URI || url.startsWith(`${REDIRECT_URI}?`));
}

async function fail(message) {
  await remove(PENDING_KEY);
  await set(ERROR_KEY, message);
  return { handled: true, signedIn: false, error: message };
}

/**
 * Finish the sign-in a callback URL belongs to. A callback nobody asked for
 * (no pending sign-in, or another `state`) is ignored: it cannot sign anyone
 * in, and without our PKCE verifier its code is useless anyway.
 */
export async function completeSignIn(url, tabId) {
  if (!isCallbackUrl(url)) return { handled: false };
  const q = new URL(url).searchParams;
  const pending = await get(PENDING_KEY);
  if (!pending || q.get('state') !== pending.state) return { handled: false };
  if (Date.now() - pending.startedAt > PENDING_TTL_MS) return fail('Sign-in took too long. Try again.');

  const error = q.get('error');
  if (error) {
    return fail(error === 'access_denied' ? 'Sign-in was cancelled.' : q.get('error_description') || `Sign-in failed (${error}).`);
  }
  const code = q.get('code');
  if (!code) return fail('Sign-in failed: no code came back.');

  let data;
  try {
    const res = await fetch(`${API_URL}/api/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        client_id: pending.client_id,
        code_verifier: pending.verifier,
      }),
    });
    data = await res.json().catch(() => ({}));
    if (!res.ok || !data.access_token) return fail(data.error_description || 'Sign-in failed. Try again.');
  } catch {
    return fail('Could not reach ThreatCrush to finish sign-in. Try again.');
  }

  await storeTokens(data, pending.client_id);
  await remove(PENDING_KEY, ERROR_KEY);
  await loadUser().catch(() => null);
  if (tabId != null) await chrome.tabs.remove(tabId).catch(() => {});
  // Show the result without making the user find the toolbar icon again.
  // Not every browser lets a worker open the popup; the icon still works.
  try {
    await chrome.action?.openPopup?.();
  } catch {
    /* no focused window, or the browser wants a click */
  }
  return { handled: true, signedIn: true };
}

// ─── Tokens ───

function storeTokens(data, clientId) {
  return set(TOKENS_KEY, {
    kind: 'oauth',
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    expires_at: Date.now() + (Number(data.expires_in) || 3600) * 1000,
    client_id: clientId,
  });
}

/** `expires_at` from the API is in seconds; ours is in milliseconds. */
function sessionRecord(session) {
  return {
    kind: 'session',
    access_token: session.access_token,
    refresh_token: session.refresh_token,
    expires_at: session.expires_at ? session.expires_at * 1000 : Date.now() + 3600 * 1000,
  };
}

/** Sign in with the session a CLI code was traded for (lib/code-login.js). */
export async function storeSession(session, user) {
  await set(TOKENS_KEY, sessionRecord(session));
  await remove(PENDING_KEY, ERROR_KEY);
  if (user?.email) await set(USER_KEY, { id: user.id ?? null, email: user.email });
  else await loadUser().catch(() => null);
}

/** Trade the refresh token for a new pair. Resolves `{ res, record }`; record is null when refused. */
async function exchangeRefresh(tokens) {
  if (tokens.kind === 'session') {
    const res = await fetch(`${API_URL}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: tokens.refresh_token }),
    });
    const { session } = await res.json().catch(() => ({}));
    return { res, record: res.ok && session?.access_token && session.refresh_token ? sessionRecord(session) : null };
  }
  const res = await fetch(`${API_URL}/api/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: tokens.client_id }),
  });
  const data = await res.json().catch(() => ({}));
  return {
    res,
    record:
      res.ok && data.access_token
        ? {
            kind: 'oauth',
            access_token: data.access_token,
            refresh_token: data.refresh_token,
            expires_at: Date.now() + (Number(data.expires_in) || 3600) * 1000,
            client_id: tokens.client_id,
          }
        : null,
  };
}

export async function isSignedIn() {
  return Boolean((await get(TOKENS_KEY))?.refresh_token);
}

/** One refresh at a time across the popup and the worker: refresh tokens rotate, so a second one would lose. */
function exclusive(fn) {
  return globalThis.navigator?.locks?.request ? navigator.locks.request('threatcrush-oauth-refresh', fn) : fn();
}

async function refresh(staleAccess) {
  return exclusive(async () => {
    const tokens = await get(TOKENS_KEY);
    if (!tokens?.refresh_token) return null;
    // Someone else refreshed while we waited for the lock.
    if (tokens.access_token !== staleAccess && tokens.expires_at - EXPIRY_SKEW_MS > Date.now()) return tokens.access_token;

    const { res, record } = await exchangeRefresh(tokens);
    if (record) {
      await set(TOKENS_KEY, record);
      return record.access_token;
    }
    if (res.status === 400 || res.status === 401) {
      // Another context may have rotated it without the lock (no Web Locks).
      const now = await get(TOKENS_KEY);
      if (now?.refresh_token && now.refresh_token !== tokens.refresh_token) return now.access_token;
      // The grant is over: expired, or disconnected under Account → Connected apps.
      await clearSession();
      return null;
    }
    throw new Error('Could not reach ThreatCrush.');
  });
}

/**
 * A live access token, refreshing it when it is about to expire. null when
 * signed out. Throws when a refresh is needed and the network is down: that
 * is not a sign-out.
 */
export async function getAccessToken({ force = false, stale = null } = {}) {
  const tokens = await get(TOKENS_KEY);
  if (!tokens?.refresh_token) return null;
  if (!force && tokens.expires_at - EXPIRY_SKEW_MS > Date.now()) return tokens.access_token;
  return refresh(force ? stale ?? tokens.access_token : null);
}

// ─── Who is signed in ───

/** Fetch the signed-in profile and cache `{ id, email }` for the popup. */
export async function loadUser() {
  const token = await getAccessToken();
  if (!token) return null;
  const res = await fetch(`${API_URL}/api/auth/me`, { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) return get(USER_KEY);
  const { profile } = await res.json();
  const user = { id: profile?.id ?? null, email: profile?.email ?? '' };
  await set(USER_KEY, user);
  return user;
}

export const getUser = () => get(USER_KEY);
export const getError = () => get(ERROR_KEY);
export const isPending = async () => {
  const pending = await get(PENDING_KEY);
  return Boolean(pending && Date.now() - pending.startedAt <= PENDING_TTL_MS);
};

// ─── Sign out ───

function clearSession() {
  return remove(TOKENS_KEY, USER_KEY, PENDING_KEY);
}

/** End the grant on the server (best effort) and forget it here. */
export async function signOut() {
  const tokens = await get(TOKENS_KEY);
  await clearSession();
  await remove(ERROR_KEY);
  // Only an OAuth grant has a revocation endpoint; a CLI-code session is just forgotten.
  if (tokens?.refresh_token && tokens.kind !== 'session') {
    await fetch(`${API_URL}/api/oauth/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: tokens.refresh_token }),
    }).catch(() => {});
  }
}
