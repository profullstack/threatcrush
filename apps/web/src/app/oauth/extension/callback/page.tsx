import type { Metadata } from "next";
import ExtensionCallback from "./callback-client";

export const metadata: Metadata = {
  title: "Signed in — ThreatCrush extension",
  description: "The last step of signing the ThreatCrush browser extension in to your account.",
  robots: { index: false, follow: false },
};

// Where "Sign in with ThreatCrush" in the browser extension lands
// (extensionRedirectUri in lib/mcp-oauth.ts). The extension watches for this
// URL, trades the code for its tokens (PKCE: the code alone is worthless) and
// closes the tab, so this page is only seen for a moment, or when the
// extension is not there to pick the code up.
export default function ExtensionCallbackPage() {
  return <ExtensionCallback />;
}
