import React, { useEffect } from 'react';
import { useAuthStore } from '../../store/auth';

const APP_URL = import.meta.env.VITE_APP_URL || 'https://threatcrush.com';

/** The code is on screen until it is approved; ask the worker whether it still stands. */
const STATUS_EVERY_MS = 3000;

function PendingCode({ pending }) {
  const { cancelCode, refreshPending } = useAuthStore();

  useEffect(() => {
    if (pending.error) return undefined;
    const timer = setInterval(refreshPending, STATUS_EVERY_MS);
    return () => clearInterval(timer);
  }, [pending.error, refreshPending]);

  if (pending.error) {
    return (
      <div className="w-full space-y-3 text-center">
        <div role="alert" className="p-2 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-400">
          {pending.error}
        </div>
        <button
          type="button"
          onClick={cancelCode}
          className="w-full py-2.5 border border-[#222] text-sm text-white rounded-lg hover:border-[#00ff41] transition-colors"
        >
          Start again
        </button>
      </div>
    );
  }

  return (
    <div className="w-full space-y-3 text-center">
      <p className="text-xs text-gray-400">
        A tab opened at threatcrush.com. Check it shows this code, then approve:
      </p>
      <p className="text-2xl font-mono font-bold tracking-widest text-[#00ff41]" aria-label="Sign-in code">
        {pending.userCode}
      </p>
      <a
        href={pending.verificationUrl}
        target="_blank"
        rel="noopener noreferrer"
        className="block w-full py-2.5 bg-[#00ff41] text-black font-semibold text-sm rounded-lg hover:bg-[#00e03a] transition-colors"
      >
        Open the approval page
      </a>
      <p className="text-[11px] text-gray-500">You can close this popup: sign-in finishes in the background.</p>
      <button type="button" onClick={cancelCode} className="text-xs text-gray-500 hover:text-white underline">
        Cancel
      </button>
    </div>
  );
}

export default function LoginForm() {
  const { login, loginWithCode, error, busy, pending, oauthAvailable } = useAuthStore();

  return (
    <div className="flex-1 flex flex-col items-center justify-center px-6 py-4">
      <div className="mb-6 text-center">
        <div className="text-4xl mb-2">⛨</div>
        <h1 className="text-xl font-bold text-white font-mono">ThreatCrush</h1>
        <p className="text-xs text-gray-500 mt-1">Sign in to see your detections and attack map</p>
      </div>

      {pending ? (
        <PendingCode pending={pending} />
      ) : (
        <div className="w-full space-y-3">
          {error && (
            <div role="alert" className="p-2 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-400">
              {error}
            </div>
          )}

          {oauthAvailable && (
            <div>
              <button
                type="button"
                onClick={login}
                disabled={busy}
                className="w-full py-2.5 bg-[#00ff41] text-black font-semibold text-sm rounded-lg hover:bg-[#00e03a] transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {busy ? 'Waiting for sign-in…' : 'Sign in with ThreatCrush'}
              </button>
              <p className="mt-1 text-[11px] text-gray-500">
                OAuth 2.1. You sign in at threatcrush.com; the extension can read your detections and attack map,
                and change nothing.
              </p>
            </div>
          )}

          <div>
            <button
              type="button"
              onClick={loginWithCode}
              disabled={busy}
              className={
                oauthAvailable
                  ? 'w-full py-2.5 border border-[#222] text-sm text-white rounded-lg hover:border-[#00ff41] transition-colors disabled:opacity-50 disabled:cursor-not-allowed'
                  : 'w-full py-2.5 bg-[#00ff41] text-black font-semibold text-sm rounded-lg hover:bg-[#00e03a] transition-colors disabled:opacity-50 disabled:cursor-not-allowed'
              }
            >
              Sign in with a CLI code
            </button>
            <p className="mt-1 text-[11px] text-gray-500">
              Same as <code className="text-gray-400">threatcrush login</code>: approve a short code at threatcrush.com.
            </p>
          </div>
        </div>
      )}

      <p className="mt-4 text-xs text-gray-500">
        Don't have an account?{' '}
        <a href={APP_URL} target="_blank" rel="noopener noreferrer" className="text-[#00ff41] hover:underline">
          Sign up at threatcrush.com
        </a>
      </p>
    </div>
  );
}
