import React from 'react';
import { useAuthStore } from '../../store/auth';

const APP_URL = import.meta.env.VITE_APP_URL || 'https://threatcrush.com';

/**
 * "Sign in with ThreatCrush": opens threatcrush.com in a tab, where the user
 * signs in and allows the extension (OAuth, lib/oauth.js). No password is
 * typed into the extension.
 */
/** A CLI code waiting to be approved at threatcrush.com, or why it failed. */
function CodeSignIn({ code, onCancel }) {
  if (code.error) {
    return (
      <div className="w-full space-y-3 text-center">
        <div role="alert" className="p-2 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-400">
          {code.error}
        </div>
        <button
          type="button"
          onClick={onCancel}
          className="w-full py-2.5 border border-[#222] text-sm text-white rounded-lg hover:border-[#00ff41] transition-colors"
        >
          Start again
        </button>
      </div>
    );
  }
  return (
    <div className="w-full space-y-3 text-center">
      <p className="text-xs text-gray-400">A tab opened at threatcrush.com. Check it shows this code, then approve:</p>
      <p className="text-2xl font-mono font-bold tracking-widest text-[#00ff41]" aria-label="Sign-in code">
        {code.userCode}
      </p>
      <a
        href={code.verificationUrl}
        target="_blank"
        rel="noopener noreferrer"
        className="block w-full py-2.5 bg-[#00ff41] text-black font-semibold text-sm rounded-lg hover:bg-[#00e03a] transition-colors"
      >
        Open the approval page
      </a>
      <p className="text-xs text-gray-500">You can close this popup: sign-in finishes in the background.</p>
      <button type="button" onClick={onCancel} className="text-xs text-gray-500 hover:text-white underline">
        Cancel
      </button>
    </div>
  );
}

export default function LoginForm() {
  const { login, loginWithCode, cancelCode, error, pending, code } = useAuthStore();

  return (
    <div className="flex-1 flex flex-col items-center justify-center px-6 py-4">
      <div className="mb-6 text-center">
        <div className="text-4xl mb-2">⛨</div>
        <h1 className="text-xl font-bold text-white font-mono">ThreatCrush</h1>
        <p className="text-xs text-gray-500 mt-1">Alerts for new detections on your servers</p>
      </div>

      {code ? (
        <CodeSignIn code={code} onCancel={cancelCode} />
      ) : (
      <div className="w-full space-y-3">
        {error && (
          <div role="alert" className="p-2 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-400">
            {error}
          </div>
        )}

        <button
          type="button"
          onClick={() => login()}
          className="w-full py-2.5 bg-[#00ff41] text-black font-semibold text-sm rounded-lg hover:bg-[#00e03a] transition-colors"
        >
          {pending ? 'Open sign-in again' : 'Sign in with ThreatCrush'}
        </button>

        <p className="text-xs text-gray-500 text-center">
          {pending
            ? 'Waiting for you to allow the extension on the threatcrush.com tab. This updates by itself.'
            : 'Opens threatcrush.com in a tab. The extension gets read-only access; your password stays on the site.'}
        </p>

        <button
          type="button"
          onClick={() => loginWithCode()}
          className="w-full py-2.5 border border-[#222] text-sm text-white rounded-lg hover:border-[#00ff41] transition-colors"
        >
          Sign in with a CLI code
        </button>
        <p className="text-xs text-gray-500 text-center">
          Same as <code className="text-gray-400">threatcrush login</code>: approve a short code at threatcrush.com.
        </p>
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
