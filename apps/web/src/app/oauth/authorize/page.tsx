import type { Metadata } from "next";
import AuthorizeClient from "./authorize-client";

export const metadata: Metadata = {
  title: "Connect an app — ThreatCrush",
  description: "Allow an app (ChatGPT, Claude, the ThreatCrush browser extension, …) to use your ThreatCrush account.",
  robots: { index: false, follow: false },
};

export default function OAuthAuthorizePage() {
  return <AuthorizeClient />;
}
