"use client";

import { useEffect, useState } from "react";
import Link from "next/link";

type View = { kind: "pending" } | { kind: "done" } | { kind: "error"; message: string } | { kind: "stray" };

export default function ExtensionCallback() {
  const [view, setView] = useState<View>({ kind: "pending" });

  useEffect(() => {
    const q = new URLSearchParams(window.location.search);
    const error = q.get("error");
    if (error) {
      setView({
        kind: "error",
        message: error === "access_denied" ? "You did not allow the extension to sign in." : q.get("error_description") || error,
      });
    } else if (q.get("code")) {
      setView({ kind: "done" });
    } else {
      setView({ kind: "stray" });
    }
    // The code is single use and already on its way to the extension: keep it out of the address bar and history.
    window.history.replaceState(null, "", window.location.pathname);
  }, []);

  return (
    <div className="min-h-screen bg-tc-darker flex items-center justify-center px-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <Link href="/" className="text-2xl font-bold text-tc-green glow-green font-mono">
            ⚡ ThreatCrush
          </Link>
          <h1 className="text-2xl font-bold text-white mt-4">Browser extension</h1>
        </div>
        <div className="bg-tc-card border border-tc-border rounded-xl p-6 space-y-3 text-sm">
          {view.kind === "pending" && <p className="text-tc-text-dim">Finishing sign-in…</p>}
          {view.kind === "done" && (
            <>
              <p className="text-white font-bold">You are signed in.</p>
              <p className="text-tc-text-dim">
                Open the ThreatCrush extension from your toolbar. You can close this tab; the extension usually closes it for
                you.
              </p>
            </>
          )}
          {view.kind === "error" && (
            <>
              <p role="alert" className="text-red-400">
                {view.message}
              </p>
              <p className="text-tc-text-dim">Open the extension and choose Sign in with ThreatCrush to try again.</p>
            </>
          )}
          {view.kind === "stray" && (
            <p className="text-tc-text-dim">
              This page finishes signing the ThreatCrush browser extension in. Start from the extension: open it and choose
              Sign in with ThreatCrush.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
