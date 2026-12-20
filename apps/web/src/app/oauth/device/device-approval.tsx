"use client";

import { QRCodeSVG } from "qrcode.react";
import { useEffect, useState } from "react";
import { authHeaders } from "@/lib/auth-client";
import { useAuth } from "@/lib/auth-context";
import { githubOAuthEnabled } from "@/lib/github-oauth";

const primary = "block text-center rounded-lg bg-tc-green text-black font-bold px-4 py-3 hover:bg-tc-green-dim disabled:opacity-50";

function normalize(value: string) {
  const code = value.toUpperCase().replace(/[\s-]/g, "");
  return /^[A-Z0-9]{8}$/.test(code) ? `${code.slice(0, 4)}-${code.slice(4)}` : "";
}

export default function DeviceApproval() {
  const { signedIn, loading, profile } = useAuth();
  const [code, setCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [decision, setDecision] = useState<boolean | null>(null);

  useEffect(() => {
    setCode(normalize(new URLSearchParams(window.location.search).get("user_code") || ""));
  }, []);

  async function decide(approve: boolean) {
    setBusy(true);
    setError("");
    try {
      const res = await fetch("/api/oauth/device/approve", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ user_code: code, approve }),
      });
      const data = await res.json();
      if (!res.ok || data.status !== (approve ? "approved" : "denied")) {
        throw new Error(data.error || "Could not save your decision.");
      }
      setDecision(approve);
      window.history.replaceState(null, "", window.location.pathname);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const next = `/oauth/device?user_code=${code}`;
  return (
    <main className="min-h-screen bg-tc-darker flex items-center justify-center px-4">
      <div className="w-full max-w-md bg-tc-card border border-tc-border rounded-xl p-6 space-y-4 text-sm text-tc-text">
        <p className="font-mono font-bold text-tc-green">ThreatCrush</p>
        <h1 className="text-2xl font-bold text-white">Connect your browser extension</h1>
        {error && <p role="alert" className="text-red-400">{error}</p>}
        {loading || code === null ? (
          <p>Checking your account…</p>
        ) : decision !== null ? (
          <p role="status">{decision ? "Approved. Return to the extension to see your account." : "Denied. This extension has no new access."}</p>
        ) : !code ? (
          <form className="space-y-4" onSubmit={(event) => {
            event.preventDefault();
            const value = normalize(String(new FormData(event.currentTarget).get("code")));
            if (!value) return setError("Check the eight characters shown in your extension.");
            setError("");
            setCode(value);
          }}>
            <label htmlFor="code">Enter the code shown in the ThreatCrush extension.</label>
            <input id="code" name="code" required maxLength={10} placeholder="ABCD-EFGH"
              className="w-full bg-tc-darker border border-tc-border rounded-lg px-4 py-3 font-mono uppercase" />
            <button className={primary}>Continue</button>
          </form>
        ) : (
          <>
            <p className="font-mono text-2xl tracking-widest text-tc-green">{code}</p>
            <p>Only approve if you started sign-in and this code matches the one in the extension’s Account tab.</p>
            {signedIn ? (
              <>
                <p>Allow the extension to read your profile, organizations, detections and attack map as <strong>{profile?.email}</strong>?</p>
                <p className="text-tc-text-dim">You can revoke access under Account → Connected apps.</p>
                <div className="flex gap-3">
                  <button disabled={busy} onClick={() => decide(true)} className={`flex-1 ${primary}`}>Approve</button>
                  <button disabled={busy} onClick={() => decide(false)} className="flex-1 border border-tc-border rounded-lg disabled:opacity-50">Deny</button>
                </div>
              </>
            ) : (
              <>
                <p>Already signed in on your phone? Scan to approve there.</p>
                <QRCodeSVG value={window.location.origin + next} size={156} marginSize={4} className="mx-auto" />
                <a href={`/api/v1/coinpay/oauth/start?next=${encodeURIComponent(next)}`} className={primary}>Sign in with CoinPay</a>
                {githubOAuthEnabled() && (
                  <a href={`/api/auth/github?next=${encodeURIComponent(next)}`} className="block text-center underline">Continue with GitHub</a>
                )}
                <a href={`/auth/login?next=${encodeURIComponent(next)}`} className="block text-center underline">Other sign-in options</a>
              </>
            )}
          </>
        )}
      </div>
    </main>
  );
}
