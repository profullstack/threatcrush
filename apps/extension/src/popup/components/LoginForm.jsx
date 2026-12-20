import React from 'react';
import { useAuthStore } from '../../store/auth';
import { API_URL } from '../../lib/oauth';

const primary = 'block w-full py-2.5 bg-[#00ff41] text-black font-semibold text-sm rounded-lg hover:bg-[#00e03a] disabled:opacity-60 transition-colors';

export default function LoginForm() {
  const { login, cancelCode, starting, error, pending, code } = useAuthStore();

  return (
    <div className="flex-1 flex flex-col items-center justify-center px-6 py-4 text-center">
      <div className="mb-6">
        <div className="text-4xl mb-2">⛨</div>
        <h1 className="text-xl font-bold text-white font-mono">ThreatCrush</h1>
        <p className="text-xs text-gray-400 mt-1">Alerts for new detections on your servers</p>
      </div>

      <div className="w-full space-y-3">
        {(code?.error || error) && (
          <div role="alert" className="p-2 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-400">
            {code?.error || error}
          </div>
        )}
        {code && !code.error ? (
          <>
            <p role="status" className="text-xs text-gray-400">
              Check that the code on threatcrush.com matches, then select Approve.
            </p>
            <p className="text-2xl font-mono font-bold tracking-widest text-[#00ff41]" aria-label="Sign-in code">
              {code.userCode}
            </p>
            <a href={code.verificationUrl} target="_blank" rel="noopener noreferrer" className={primary}>
              Reopen approval page
            </a>
            <p className="text-xs text-gray-400">You can close this popup while you approve.</p>
            <button type="button" onClick={cancelCode} className="text-xs text-gray-400 hover:text-white underline">
              Cancel
            </button>
          </>
        ) : (
          <>
            <button type="button" disabled={starting} onClick={login} className={primary}>
              {starting ? 'Opening ThreatCrush…' : code?.error ? 'Start again' : pending ? 'Open sign-in again' : 'Sign in with ThreatCrush'}
            </button>
            <p className="text-xs text-gray-400">
              {pending
                ? 'Waiting for approval in your ThreatCrush tab.'
                : 'Opens threatcrush.com in this browser. If you’re already signed in, just approve read-only access.'}
            </p>
          </>
        )}
      </div>
      <a href={`${API_URL}/auth/signup`} target="_blank" rel="noopener noreferrer" className="mt-5 text-xs text-[#00ff41] hover:underline">
        Create a ThreatCrush account
      </a>
    </div>
  );
}
