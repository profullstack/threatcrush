/**
 * ThreatCrush Background Service Worker
 *
 * Polls the signed-in account for new detections (./detections.js), raises
 * notifications, and runs the local checks on the page in each tab
 * (./page-checks.js).
 *
 * The toolbar badge belongs to page checks: it is set per tab for the page on
 * screen. The account's detection count goes in the popup, the toolbar
 * tooltip and notifications instead, so one badge never means two things.
 */

import { scanUrl as apiScanUrl } from '../lib/api.js';
import {
  cancelCodeSignIn,
  getPendingSignIn,
  resumeCodeSignIn,
  signInOAuth,
  signOut,
  startCodeSignIn,
} from '../lib/auth.js';
import { scanTargetUrl } from '../lib/page-checks.js';
import { checkDetections, registerDetectionAlerts } from './detections.js';
import { checkTab, registerPageChecks } from './page-checks.js';

registerPageChecks();
registerDetectionAlerts();

// A code sign-in the browser stopped this worker in the middle of: keep waiting for it.
watchCodeSignIn();

/** Poll a pending code sign-in to its end, then load the account's alerts. */
function watchCodeSignIn() {
  resumeCodeSignIn()
    .then((signedIn) => signedIn && checkDetections())
    .catch((err) => console.warn('[ThreatCrush] Code sign-in failed:', err?.message || err));
}

/**
 * Sign-in runs here, not in the popup: the popup closes as soon as the sign-in
 * window or the approval tab takes focus.
 */
async function handleAuthMessage(message) {
  switch (message.type) {
    case 'SIGN_IN_OAUTH':
      await signInOAuth();
      checkDetections();
      return { ok: true };
    case 'SIGN_IN_CODE': {
      const pending = await startCodeSignIn();
      chrome.tabs.create({ url: pending.verificationUrl });
      watchCodeSignIn();
      return { ok: true, pending };
    }
    case 'SIGN_IN_STATUS':
      watchCodeSignIn();
      return { ok: true, pending: await getPendingSignIn() };
    case 'SIGN_IN_CANCEL':
      await cancelCodeSignIn();
      return { ok: true };
    case 'SIGN_OUT':
      await signOut();
      await checkDetections();
      return { ok: true };
    default:
      return null;
  }
}

const AUTH_MESSAGES = new Set(['SIGN_IN_OAUTH', 'SIGN_IN_CODE', 'SIGN_IN_STATUS', 'SIGN_IN_CANCEL', 'SIGN_OUT']);

const ALARM_NAME = 'threatcrush-event-check';
const DEFAULT_INTERVAL_MINUTES = 5;

chrome.runtime.onInstalled.addListener(async () => {
  // Keep the interval chosen in Options across updates.
  const { scanInterval } = await chrome.storage.local.get('scanInterval');
  await chrome.alarms.create(ALARM_NAME, {
    periodInMinutes: scanInterval || DEFAULT_INTERVAL_MINUTES,
  });
  await checkDetections();
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === ALARM_NAME) {
    await checkDetections();
  }
});

/**
 * Handle messages from popup/options
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (AUTH_MESSAGES.has(message.type)) {
    handleAuthMessage(message)
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: err?.message || String(err) }));
    return true;
  }

  if (message.type === 'GET_STATS') {
    checkDetections().then(sendResponse);
    return true; // async response
  }

  if (message.type === 'PAGE_CHECKS') {
    checkTab(message.tabId)
      .then(sendResponse)
      .catch((err) => sendResponse({ supported: false, error: err?.message || String(err), checks: [] }));
    return true;
  }

  if (message.type === 'SCAN_URL') {
    scanUrl(message.url).then(sendResponse);
    return true;
  }
});

/**
 * Server-side scan of a URL. Only runs when the user clicks "Scan with
 * ThreatCrush". Only the origin and path are sent; the query string and
 * fragment are dropped. The endpoint is public, so no sign-in is needed.
 */
async function scanUrl(url) {
  try {
    return await apiScanUrl(scanTargetUrl(url));
  } catch (err) {
    console.error('[ThreatCrush] Scan failed:', err);
    return { url, error: err.message };
  }
}
