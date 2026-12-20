import { create } from 'zustand';
import { getCodeSignIn } from '../lib/code-login';
import {
  CODE_KEY,
  ERROR_KEY,
  PENDING_KEY,
  TOKENS_KEY,
  USER_KEY,
  getError,
  getUser,
  isPending,
  isSignedIn,
  loadUser,
  signOut,
} from '../lib/oauth';

/**
 * Who is signed in. Sign-in is OAuth with threatcrush.com (lib/oauth.js): the
 * background worker runs it, because this popup closes the moment the sign-in
 * tab opens. The result lands in chrome.storage, which this store mirrors.
 */

/** Shown until the profile has been fetched once. */
const UNKNOWN_USER = { id: null, email: '' };

let watching = false;
let revision = 0;

export const useAuthStore = create((set, get) => ({
  user: null,
  loading: true,
  /** A sign-in tab is open and has not come back yet. */
  pending: false,
  starting: false,
  /** Device confirmation while the background worker waits for approval. */
  code: null,
  error: null,

  /** Read the stored sign-in and keep following it. */
  initialize: async () => {
    const sync = async () => {
      const current = ++revision;
      const signedIn = await isSignedIn();
      const snapshot = {
        user: signedIn ? (await getUser()) || UNKNOWN_USER : null,
        pending: signedIn ? false : await isPending(),
        code: signedIn ? null : await getCodeSignIn(),
        error: await getError(),
        loading: false,
      };
      if (current === revision) set(snapshot);
      return signedIn;
    };

    try {
      const signedIn = await sync();
      if (!watching) {
        watching = true;
        chrome.storage.onChanged.addListener((changes, area) => {
          if (area !== 'local') return;
          if ([TOKENS_KEY, USER_KEY, PENDING_KEY, ERROR_KEY, CODE_KEY].some((key) => key in changes)) sync();
        });
      }
      // A code on screen needs the worker waiting on it; the browser may have stopped it.
      if (get().code && !get().code.error) chrome.runtime.sendMessage({ type: 'CODE_WATCH' }).catch(() => {});
      // The email is cached at sign-in; fetch it if that request failed.
      if (signedIn && !get().user?.email) loadUser().catch(() => {});
    } catch (error) {
      console.error('[ThreatCrush] Auth init error:', error);
      set({ loading: false, error: error.message });
    }
  },

  /** Open "Sign in with ThreatCrush" in a tab. */
  login: async () => {
    if (get().starting) return;
    set({ error: null, starting: true });
    try {
      const response = await chrome.runtime.sendMessage({ type: 'OAUTH_START' });
      if (!response?.ok) set({ pending: false, error: response?.error || 'Could not start sign-in.' });
    } catch (error) {
      set({ pending: false, error: error?.message || 'Could not start sign-in.' });
    } finally {
      set({ starting: false });
    }
  },

  cancelCode: async () => {
    set({ code: null, error: null });
    await chrome.runtime.sendMessage({ type: 'CODE_CANCEL' }).catch(() => {});
  },

  logout: async () => {
    // Revocation can finish after a new login has started. Never clear the
    // new approval code when the previous account's request returns.
    ++revision;
    set({ user: null, pending: false, code: null, error: null });
    try {
      await signOut();
    } catch (error) {
      console.error('[ThreatCrush] Logout error:', error);
    }
  },
}));
