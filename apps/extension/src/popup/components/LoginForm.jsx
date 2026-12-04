import React from 'react';
import { useAuthStore } from '../../store/auth';

const APP_URL = import.meta.env.VITE_APP_URL || 'https://threatcrush.com';

/**
 * "Sign in with ThreatCrush": opens threatcrush.com in a tab, where the user
 * signs in and allows the extension (OAuth, lib/oauth.js). No password is
 * typed into the extension.
 */
export default function LoginForm() {
  const { login, error, pending } = useAuthStore();

  return (
    <div className="flex-1 flex flex-col items-center justify-center px-6 py-4">
      <div className="mb-6 text-center">
        <div className="text-4xl mb-2">⛨</div>
        <h1 className="text-xl font-bold text-white font-mono">ThreatCrush</h1>
        <p className="text-xs text-gray-500 mt-1">Alerts for new detections on your servers</p>
      </div>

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
      </div>

      <p className="mt-4 text-xs text-gray-500">
        Don't have an account?{' '}
        <a href={APP_URL} target="_blank" rel="noopener noreferrer" className="text-[#00ff41] hover:underline">
          Sign up at threatcrush.com
        </a>
      </p>
    </div>
  );
}
