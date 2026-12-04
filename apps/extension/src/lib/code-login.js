/**
 * "Sign in with a CLI code": the same link login as `threatcrush login`
 * (apps/cli/src/core/link-login.js), for when the OAuth tab is not an option.
 *
 *   1. POST /api/auth/cli/start with a PKCE S256 challenge: a request id, a
 *      short code and a link to approve it;
 *   2. the user opens the link at threatcrush.com, checks the code matches the
 *      popup and approves;
 *   3. the background worker polls /api/auth/cli/token with the verifier and
 *      receives a session of its own, stored by lib/oauth.js.
 *
 * The pending request lives in chrome.storage.local, so the popup can show the
 * code after being reopened and a worker the browser stopped can resume.
 */

import { challengeFor, storeSession } from './oauth.js';

const API_URL = (import.meta.env?.VITE_APP_URL || 'https://threatcrush.com').replace(/\/+$/, '');

export const CODE_KEY = 'codeSignIn';

const ERRORS = {
  access_denied: 'The sign-in was denied in the browser.',
  expired_token: 'The code expired before it was approved.',
  invalid_grant: 'That code is no longer valid. Start again.',
};

const read = async () => (await chrome.storage.local.get(CODE_KEY))[CODE_KEY] ?? null;
const write = (value) => chrome.storage.local.set({ [CODE_KEY]: value });
const clear = () => chrome.storage.local.remove(CODE_KEY);

function randomVerifier() {
  let s = '';
  for (const b of crypto.getRandomValues(new Uint8Array(48))) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function post(path, body) {
  const res = await fetch(`${API_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { res, data: await res.json().catch(() => ({})) };
}

/** What the popup shows: the pending code without its verifier. */
export async function getCodeSignIn() {
  const p = await read();
  if (!p) return null;
  if (!p.error && p.expiresAt <= Date.now()) {
    await clear();
    return null;
  }
  return { userCode: p.userCode, verificationUrl: p.verificationUrl, expiresAt: p.expiresAt, error: p.error ?? null };
}

export const cancelCodeSignIn = () => clear();

/** Open a login request and return the code to approve. */
export async function startCodeSignIn() {
  const verifier = randomVerifier();
  let out;
  try {
    out = await post('/api/auth/cli/start', {
      code_challenge: await challengeFor(verifier),
      code_challenge_method: 'S256',
      device_name: 'Browser extension',
    });
  } catch {
    throw new Error('Could not reach ThreatCrush. Check your connection and try again.');
  }
  const { res, data } = out;
  if (!res.ok || !data.request_id || !data.verification_url || !data.user_code) {
    throw new Error(data.error || 'Could not start sign-in.');
  }
  const pending = {
    requestId: data.request_id,
    verifier,
    userCode: data.user_code,
    verificationUrl: data.verification_url,
    expiresAt: Date.parse(data.expires_at) || Date.now() + 10 * 60 * 1000,
    intervalMs: Math.max(1, Number(data.interval) || 3) * 1000,
  };
  await write(pending);
  return { userCode: pending.userCode, verificationUrl: pending.verificationUrl, expiresAt: pending.expiresAt, error: null };
}

/** One poll: 'done', 'wait' or 'failed'. */
async function poll(p) {
  let out;
  try {
    out = await post('/api/auth/cli/token', { request_id: p.requestId, code_verifier: p.verifier });
  } catch {
    return 'wait';
  }
  const { res, data } = out;
  if (res.ok && data.session?.access_token && data.session.refresh_token) {
    await storeSession(data.session, data.user);
    await clear();
    return 'done';
  }
  // 202 is "not approved yet"; a rate limit or a deploy in progress also waits.
  if (res.status === 202 || res.status === 429 || res.status >= 500) return 'wait';
  await write({ ...p, error: ERRORS[data.error] || 'Sign-in failed. Start again.' });
  return 'failed';
}

let polling = null;

/**
 * Poll the pending code until it is approved, denied or expired. One loop at a
 * time however often it is called. Resolves true once signed in, false when
 * there is nothing pending or it failed.
 */
export function resumeCodeSignIn({ sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  polling ??= (async () => {
    for (;;) {
      const p = await read();
      if (!p || p.error) return false;
      if (p.expiresAt <= Date.now()) {
        await write({ ...p, error: ERRORS.expired_token });
        return false;
      }
      await sleep(p.intervalMs);
      // Cancelled, or replaced by a newer code, while we slept.
      const now = await read();
      if (!now || now.requestId !== p.requestId) continue;
      const step = await poll(p);
      if (step === 'done') return true;
      if (step === 'failed') return false;
    }
  })().finally(() => {
    polling = null;
  });
  return polling;
}
