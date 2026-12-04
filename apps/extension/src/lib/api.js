/**
 * ThreatCrush API client for browser extension.
 * All data routes through our API — never direct to Supabase/CoinPayPortal.
 * Sign-in is OAuth with threatcrush.com (./oauth.js); requests here carry
 * that grant's access token, which is read-only (GET) on the account API.
 */

import { getAccessToken } from './oauth.js';

const API_URL = import.meta.env.VITE_APP_URL || 'https://threatcrush.com';

async function request(path, options = {}) {
  const send = (token) =>
    fetch(`${API_URL}${path}`, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...options.headers,
      },
    });

  const token = await getAccessToken();
  let res = await send(token);
  // The access token was rejected (revoked, or rotated by another context):
  // refresh once. A grant that is really over signs the extension out.
  if (res.status === 401 && token) {
    const fresh = await getAccessToken({ force: true, stale: token });
    if (fresh && fresh !== token) res = await send(fresh);
  }

  if (!res.ok) {
    const error = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(error.error || `API error: ${res.status}`);
  }

  return res.json();
}

/**
 * Access token of the signed-in account, or null when signed out. Throws when
 * the token needs a refresh and ThreatCrush cannot be reached.
 */
export function getAuthToken() {
  return getAccessToken();
}

// ─── Auth ───

export async function signup(email, phone, password, displayName, referralCode) {
  return request('/api/auth/signup', {
    method: 'POST',
    body: JSON.stringify({
      email,
      phone,
      password,
      display_name: displayName,
      referral_code: referralCode,
    }),
  });
}

export async function getProfile() {
  return request('/api/auth/me');
}

export async function updateProfile(updates) {
  return request('/api/auth/me', {
    method: 'PATCH',
    body: JSON.stringify(updates),
  });
}

export async function checkVerification() {
  return request('/api/auth/check');
}

// ─── Usage ───

export async function getUsageStats() {
  return request('/api/usage');
}

// ─── Modules ───

export async function getModules(params = {}) {
  const query = new URLSearchParams(params).toString();
  return request(`/api/modules${query ? `?${query}` : ''}`);
}

export async function getModule(slug) {
  return request(`/api/modules/${slug}`);
}

export async function installModule(slug) {
  return request(`/api/modules/${slug}/install`, { method: 'POST' });
}

// ─── Organizations ───

/** Organizations the signed-in user belongs to: `{ organizations: [{ id, name, slug, ... }] }`. */
export async function listOrganizations() {
  return request('/api/orgs');
}

/**
 * One page of an org's detections, newest `detected_at` first:
 * `{ detections, total }`, where `total` counts every match of the filters.
 */
export async function listDetections(orgId, params = {}) {
  const query = new URLSearchParams(params).toString();
  return request(`/api/orgs/${encodeURIComponent(orgId)}/detections${query ? `?${query}` : ''}`);
}

/**
 * The attack map: the signed-in user's servers across their orgs, or, signed
 * out, the public map of attacks on threatcrush.com itself.
 */
export async function getAttackMap({ signedIn, window = 60 } = {}) {
  if (signedIn) return request(`/api/attack-map?window=${window}`);
  const res = await fetch(`${API_URL}/api/attack-map/public?window=${window}`);
  if (!res.ok) throw new Error(`API error: ${res.status}`);
  return res.json();
}

// ─── Scanning ───

export async function scanUrl(url) {
  return request('/api/scan', {
    method: 'POST',
    body: JSON.stringify({ url }),
  });
}

/**
 * Run the code rules over a snippet.
 *
 * Server-side rather than bundling `@threatcrush/scan` into the extension.
 * The rule set is the product and it changes often; shipping it inside an
 * extension means every rule fix waits on a store review, and Chrome, Firefox
 * and Safari each review on their own schedule. The endpoint updates when the
 * web app deploys.
 *
 * `filename` is optional and only selects the language — the server never
 * opens it.
 */
export async function scanCode(content, { filename, language } = {}) {
  return request('/api/scan/code', {
    method: 'POST',
    body: JSON.stringify({
      content,
      ...(filename ? { filename } : {}),
      ...(language ? { language } : {}),
    }),
  });
}

export default {
  getAuthToken,
  signup,
  getProfile,
  updateProfile,
  checkVerification,
  getUsageStats,
  getModules,
  getModule,
  installModule,
  scanUrl,
  scanCode,
};
