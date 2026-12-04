import { create } from 'zustand';
import { CODE_KEY, getCodeSignIn } from '../lib/code-login';
import {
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

export const useAuthStore = create((set, get) => ({
  user: null,
  loading: true,
  /** A sign-in tab is open and has not come back yet. */
  pending: false,
  /** A CLI code waiting for approval: { userCode, verificationUrl, expiresAt, error }. */
  code: null,
  error: null,

  /** Read the stored sign-in and keep following it. */
  initialize: async () => {
    const sync = async () => {
      const signedIn = await isSignedIn();
      set({
        user: signedIn ? (await getUser()) || UNKNOWN_USER : null,
        pending: signedIn ? false : await isPending(),
        code: signedIn ? null : await getCodeSignIn(),
        error: await getError(),
        loading: false,
      });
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
    set({ error: null, pending: true });
    try {
      const response = await chrome.runtime.sendMessage({ type: 'OAUTH_START' });
      if (!response?.ok) set({ pending: false, error: response?.error || 'Could not start sign-in.' });
    } catch (error) {
      set({ pending: false, error: error?.message || 'Could not start sign-in.' });
    }
  },

  /** Show a short code to approve at threatcrush.com, as `threatcrush login` does. */
  loginWithCode: async () => {
    set({ error: null });
    try {
      const response = await chrome.runtime.sendMessage({ type: 'CODE_START' });
      if (!response?.ok) set({ error: response?.error || 'Could not start sign-in.' });
    } catch (error) {
      set({ error: error?.message || 'Could not start sign-in.' });
    }
  },

  cancelCode: async () => {
    set({ code: null, error: null });
    await chrome.runtime.sendMessage({ type: 'CODE_CANCEL' }).catch(() => {});
  },

  logout: async () => {
    try {
      await signOut();
    } catch (error) {
      console.error('[ThreatCrush] Logout error:', error);
    }
    set({ user: null, pending: false, code: null, error: null });
  },
}));
