import { create } from 'zustand';
import { canUseOAuth, getAuth } from '../lib/auth';

/**
 * The popup's view of the sign-in. The record itself lives in
 * chrome.storage.local (lib/auth.js) and every sign-in runs in the background
 * worker, so this store only sends messages and mirrors storage: when the
 * worker finishes a sign-in after the popup was reopened, the storage listener
 * is what shows it.
 */

const userOf = (auth) => (auth?.access ? { email: auth.user?.email || null } : null);

async function ask(message) {
  const reply = await chrome.runtime.sendMessage(message);
  if (!reply?.ok) throw new Error(reply?.error || 'The extension did not answer. Try again.');
  return reply;
}

let listening = false;

export const useAuthStore = create((set, get) => ({
  user: null,
  loading: true,
  /** A sign-in button was pressed and has not answered yet. */
  busy: false,
  error: null,
  /** A CLI code waiting for approval: { userCode, verificationUrl, expiresAt, error }. */
  pending: null,
  oauthAvailable: canUseOAuth(),

  initialize: async () => {
    try {
      set({ user: userOf(await getAuth()), loading: false });
      if (!listening && chrome.storage?.onChanged) {
        listening = true;
        chrome.storage.onChanged.addListener((changes, area) => {
          if (area !== 'local' || !changes.auth) return;
          const user = userOf(changes.auth.newValue);
          set(user ? { user, pending: null, busy: false, error: null } : { user });
        });
      }
      if (!get().user) {
        const { pending } = await ask({ type: 'SIGN_IN_STATUS' });
        set({ pending: pending || null });
      }
    } catch (error) {
      console.error('[ThreatCrush] Auth init error:', error);
      set({ loading: false });
    }
  },

  /** OAuth 2.1: the worker opens threatcrush.com in a sign-in window. */
  login: async () => {
    set({ busy: true, error: null });
    try {
      await ask({ type: 'SIGN_IN_OAUTH' });
      set({ user: userOf(await getAuth()), busy: false });
    } catch (error) {
      set({ busy: false, error: error.message });
    }
  },

  /** A short code to approve at threatcrush.com, as `threatcrush login` does. */
  loginWithCode: async () => {
    set({ busy: true, error: null });
    try {
      const { pending } = await ask({ type: 'SIGN_IN_CODE' });
      set({ pending, busy: false });
    } catch (error) {
      set({ busy: false, error: error.message });
    }
  },

  /** Re-read a pending code (it may have been denied or have expired). */
  refreshPending: async () => {
    try {
      const { pending } = await ask({ type: 'SIGN_IN_STATUS' });
      set({ pending: pending || null });
    } catch {
      // The worker is restarting; the next tick asks again.
    }
  },

  cancelCode: async () => {
    set({ pending: null, error: null });
    await ask({ type: 'SIGN_IN_CANCEL' }).catch(() => {});
  },

  logout: async () => {
    set({ user: null, pending: null, error: null });
    try {
      await ask({ type: 'SIGN_OUT' });
    } catch (error) {
      console.error('[ThreatCrush] Logout error:', error);
    }
  },
}));
