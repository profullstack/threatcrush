import type { NextConfig } from "next";
import { join } from "node:path";

const securityHeaders = [
  {
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
  },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "SAMEORIGIN" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  },
  { key: "X-DNS-Prefetch-Control", value: "on" },
  {
    // TC-38: no CSP at all. Next.js inlines its bootstrap script and Tailwind
    // injects styles, so 'unsafe-inline' stays until this app moves to
    // nonce-based CSP — but object-src, base-uri, form-action and
    // frame-ancestors still close off real injection routes.
    //
    // The third-party hosts are exactly what app/layout.tsx loads on every
    // page: the robauto, datafa.st and crawlproof analytics scripts (crawlproof
    // may add its own careers.js), and Google Fonts (stylesheet + font files). Their
    // beacons and XHRs already fall under connect-src https:. real.clicks.pit.world serves the
    // quote-form widget (components/QuoteForm.tsx) and its stylesheet.
    key: "Content-Security-Policy",
    value: [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://robauto.ai https://datafa.st https://crawlproof.com https://cdn.jsdelivr.net https://real.clicks.pit.world",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://real.clicks.pit.world",
      "img-src 'self' data: blob: https:",
      "font-src 'self' data: https://fonts.gstatic.com",
      "connect-src 'self' https:",
      "frame-src 'self'",
      "frame-ancestors 'self'",
      "base-uri 'self'",
      "form-action 'self' https://pit.world",
      "object-src 'none'",
      "upgrade-insecure-requests",
    ].join("; "),
  },
];

const nextConfig: NextConfig = {
  output: "standalone",
  // `@threatcrush/scan` is an internal package: its `exports` resolve to
  // TypeScript source rather than a build output, so that the release workflow
  // — which builds the CLI alone — cannot publish a CLI referencing an
  // unbuilt dependency. Next.js does not transpile workspace sources by
  // default, so it is named here.
  transpilePackages: ["@threatcrush/agent-firewall", "@threatcrush/scan", "@threatcrush/av", "@threatcrush/attack-map", "@threatcrush/event-detail"],
  // Tell Next.js where the monorepo root is so standalone-mode tracing picks up
  // only the files that apps/web actually imports.
  outputFileTracingRoot: join(__dirname, "..", ".."),
  async headers() {
    return [
      {
        source: "/:path*",
        headers: securityHeaders,
      },
    ];
  },
  // /pricing is the price list with checkout again (it redirected to /hire,
  // the quote form, while nothing was on sale).
  async redirects() {
    return [
      // Guessed and old auth URLs: sign-up and sign-in live under /auth.
      // Not for a JSON POST: an MCP client that misses the advertised
      // registration_endpoint falls back to POST /register, and a 308 to an HTML
      // page breaks it ("Failed to parse JSON"). It gets a JSON 404 instead.
      {
        source: "/register",
        destination: "/auth/signup",
        permanent: true,
        missing: [{ type: "header", key: "content-type", value: ".*json.*" }],
      },
      { source: "/signup", destination: "/auth/signup", permanent: true },
      { source: "/sign-up", destination: "/auth/signup", permanent: true },
      { source: "/login", destination: "/auth/login", permanent: true },
    ];
  },
};

export default nextConfig;
