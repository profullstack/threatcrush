/**
 * OAuth device authorization. The worker opens a prefilled approval URL and
 * keeps polling even after the popup closes. Only the user code leaves the
 * extension in a URL. A server without device grants still supports PKCE.
 */
import { API_URL, CODE_KEY, ERROR_KEY, PENDING_KEY, SCOPE, beginSignIn, finishSignIn } from './oauth.js';

const CLIENT_ID = 'tc_browser_extension';
const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';
const ERRORS = {
  access_denied: 'Sign-in was denied.',
  expired_token: 'The sign-in code expired. Start again.',
  invalid_grant: 'That code is no longer valid. Start again.',
};

const read = async () => (await chrome.storage.local.get(CODE_KEY))[CODE_KEY] ?? null;
const write = (value) => chrome.storage.local.set({ [CODE_KEY]: value });
export const cancelCodeSignIn = () => chrome.storage.local.remove(CODE_KEY);

async function post(path, params) {
  const res = await fetch(`${API_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: CLIENT_ID, ...params }),
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
  });
  return { res, data: await res.json().catch(() => ({})) };
}

/** Public state only. Ignore pending full-session CLI requests from old builds. */
export async function getCodeSignIn() {
  const p = await read();
  if (!p || p.requestId) return null;
  if (p.error || p.expiresAt <= Date.now()) return { error: p.error || ERRORS.expired_token };
  return { userCode: p.userCode, verificationUrl: p.verificationUrl, expiresAt: p.expiresAt };
}

export async function startCodeSignIn() {
  await chrome.storage.local.remove([PENDING_KEY, ERROR_KEY, CODE_KEY]);
  const { res, data } = await post('/api/oauth/device', { scope: SCOPE }).catch(() => {
    throw new Error('Could not reach ThreatCrush. Check your connection and try again.');
  });
  if (res.status === 404 || res.status === 405 || (res.status === 503 && data.error === 'temporarily_unavailable')) {
    await beginSignIn();
    return null;
  }
  const verificationUrl = `${API_URL}/oauth/device?user_code=${data.user_code}`;
  if (!res.ok || !data.device_code || !/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(data.user_code)
      || data.verification_uri_complete !== verificationUrl || !(data.expires_in > 0)) {
    throw new Error('Could not start sign-in. Try again.');
  }
  await write({
    deviceCode: data.device_code,
    userCode: data.user_code,
    verificationUrl,
    expiresAt: Date.now() + data.expires_in * 1000,
    intervalMs: Math.max(1, Number(data.interval) || 5) * 1000,
  });
  try {
    await chrome.tabs.create({ url: verificationUrl });
  } catch {
    await cancelCodeSignIn();
    throw new Error('Could not open the ThreatCrush approval tab. Try again.');
  }
  return getCodeSignIn();
}

let polling = null;

/** At most one poll loop, including after a worker restart or popup reopen. */
export function resumeCodeSignIn({ sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  polling ??= (async () => {
    for (;;) {
      const p = await read();
      if (!p?.deviceCode) return false;
      const remaining = p.expiresAt - Date.now();
      if (remaining <= 0) {
        await write({ error: ERRORS.expired_token });
        return false;
      }
      await sleep(Math.min(p.intervalMs, remaining));
      if ((await read())?.deviceCode !== p.deviceCode || Date.now() >= p.expiresAt) continue;

      const result = await post('/api/oauth/token', { grant_type: GRANT_TYPE, device_code: p.deviceCode }).catch(() => null);
      // Cancellation or a newer request can also arrive during the network round trip.
      if ((await read())?.deviceCode !== p.deviceCode || Date.now() >= p.expiresAt) continue;
      if (!result || result.res.status >= 500) {
        await write({ ...p, intervalMs: Math.min(60_000, p.intervalMs * 2) });
        continue;
      }
      const { res, data } = result;
      if (res.status === 429 || data.error === 'slow_down') {
        const retry = Number(res.headers?.get('Retry-After')) || 0;
        await write({ ...p, intervalMs: Math.max(p.intervalMs + 5000, retry * 1000) });
        continue;
      }
      if (data.error === 'authorization_pending') continue;
      if (res.ok && data.scope === SCOPE && data.access_token && data.refresh_token) {
        await finishSignIn(data, CLIENT_ID);
        return true;
      }
      await write({ error: ERRORS[data.error] || 'Sign-in failed. Start again.' });
      return false;
    }
  })().finally(() => {
    polling = null;
  });
  return polling;
}
