import type { Metadata } from "next";
import Link from "next/link";
import { SITE_URL } from "@/lib/blog";

export const metadata: Metadata = {
  title: "ThreatCrush CLI and daemon: install, commands, rules, modules",
  description:
    "Install the ThreatCrush CLI with one line (curl -fsSL https://threatcrush.com/install.sh | sh or npm i -g @profullstack/threatcrush). Run the daemon, read its detection rules, add modules like Link Watch and Spam Watch.",
  alternates: { canonical: "/cli" },
  openGraph: {
    title: "ThreatCrush CLI",
    description: "One-line install. A security daemon with detection rules, auto-defence and modules.",
    url: `${SITE_URL}/cli`,
    type: "website",
  },
};

const INSTALL = "curl -fsSL https://threatcrush.com/install.sh | sh";
const NPM = "npm i -g @profullstack/threatcrush";

const COMMANDS: Array<[string, string]> = [
  ["threatcrush init", "detect your services and write the daemon config"],
  ["threatcrush login", "link this box to your threatcrush.com organization"],
  ["sudo threatcrush start", "start the daemon (threatcrushd) as a system service"],
  ["threatcrush status", "daemon, modules, rules and auto-defence at a glance"],
  ["threatcrush monitor", "live event stream in the terminal"],
  ["threatcrush tui", "full-screen dashboard: events, bans, map"],
  ["threatcrush logs", "the daemon log"],
  ["threatcrush rules", "list the detection rules the daemon is running"],
  ["threatcrush scan [path]", "static code scan: secrets, injection, unsafe patterns"],
  ["threatcrush pentest <url>", "web app pentest: XSS, SQLi, SSRF, headers"],
  ["threatcrush host-scan", "audit this host: open ports, users, ssh config"],
  ["threatcrush av scan [path]", "CrushAV malware scan"],
  ["threatcrush harden", "hardening checks with fixes"],
  ["threatcrush modules", "list, install and remove daemon modules"],
  ["threatcrush abuse status", "what the abuse reporter has sent to AbuseIPDB / StopForumSpam"],
  ["threatcrush update", "update the CLI and restart the daemon"],
];

const RULES: Array<[string, string]> = [
  ["ssh-brute-force", "repeated SSH failures from one address"],
  ["web-scanner-detection", "an address walking 404s and known exploit paths"],
  ["paywall-hammering / paywall-scrape-distributed", "scrapers ignoring 402 paywalls, per address and as a swarm"],
  ["account-reset-burst / signup-probing", "password-reset waves and signup-form fuzzing"],
  [
    "forge-archive-crawl / forge-archive-crawl-distributed",
    "crawlers downloading zip/tar.gz archives of every commit from Forgejo, Gitea or GitLab, which fills the disk",
  ],
  ["port-scan-indicator", "one address probing many of your ports"],
];

const MODULES: Array<{ name: string; href?: string; paid?: string; text: string }> = [
  { name: "log-watcher", text: "tails nginx, Caddy and auth logs; every rule reads its events" },
  { name: "network-monitor", text: "listening ports, inbound scans, new outbound connections" },
  { name: "dns-monitor", text: "DNS answers and suspicious lookups" },
  { name: "abuse-reporter", text: "reports confirmed attackers to shared feeds, behind a strict evidence bar" },
  {
    name: "link-watch",
    href: "/link-watch",
    paid: "paid",
    text: "crawls your sites and alerts on every broken link and asset",
  },
  {
    name: "spam-watch",
    href: "/spam-watch",
    paid: "paid, billed hourly",
    text: "catches signup, comment and contact-form spammers: bursts, /24 account farms, link-stuffed posts, StopForumSpam hits",
  },
];

function Code({ children }: { children: string }) {
  return (
    <pre className="mt-3 overflow-x-auto rounded-lg border border-tc-border bg-tc-darker p-4 font-mono text-sm text-tc-green">
      {children}
    </pre>
  );
}

export default function CliPage() {
  return (
    <main className="min-h-screen bg-tc-darker pt-24 pb-20 text-tc-text">
      <div className="mx-auto max-w-5xl px-4 sm:px-6">
        <p className="font-mono text-sm tracking-wider text-tc-green">// CLI</p>
        <h1 className="mt-3 text-4xl font-bold text-white sm:text-5xl">The ThreatCrush CLI and daemon</h1>
        <p className="mt-4 max-w-2xl text-lg text-tc-text-dim">
          One install gives you the <code className="font-mono">threatcrush</code> command and{" "}
          <code className="font-mono">threatcrushd</code>, a daemon that reads your logs, runs detection rules and bans
          attackers at the firewall. Free and open source. Linux and macOS, Node.js 22.6 or newer.
        </p>

        <section className="mt-10 grid gap-6 md:grid-cols-2">
          <div className="rounded-2xl border border-tc-green/40 bg-tc-card p-6">
            <h2 className="text-xl font-bold text-white">Install in one line</h2>
            <Code>{INSTALL}</Code>
            <p className="mt-3 text-sm text-tc-text-dim">Installs Node.js if needed, then the CLI.</p>
          </div>
          <div className="rounded-2xl border border-tc-border bg-tc-card p-6">
            <h2 className="text-xl font-bold text-white">Or with npm</h2>
            <Code>{NPM}</Code>
            <p className="mt-3 text-sm text-tc-text-dim">
              Then <code className="font-mono">threatcrush init</code> and{" "}
              <code className="font-mono">sudo threatcrush start</code>.
            </p>
          </div>
        </section>

        <section className="mt-12">
          <h2 className="text-2xl font-bold text-white">Commands</h2>
          <div className="mt-4 overflow-x-auto rounded-2xl border border-tc-border bg-tc-card">
            <table className="w-full text-left text-sm">
              <tbody>
                {COMMANDS.map(([cmd, what]) => (
                  <tr key={cmd} className="border-b border-tc-border last:border-0">
                    <td className="whitespace-nowrap px-4 py-2 font-mono text-tc-green">{cmd}</td>
                    <td className="px-4 py-2 text-tc-text-dim">{what}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-sm text-tc-text-dim">
            <code className="font-mono">threatcrush help</code> lists every command. Full reference in the{" "}
            <Link href="/docs" className="text-tc-green underline">
              docs
            </Link>
            .
          </p>
        </section>

        <section className="mt-12">
          <h2 className="text-2xl font-bold text-white">The daemon</h2>
          <p className="mt-3 max-w-3xl text-tc-text-dim">
            <code className="font-mono">threatcrushd</code> tails your web and auth logs, turns each line into an event,
            and runs every event through the detection rules. A rule with a block remediation bans the source at the
            firewall (nftables, iptables or fail2ban), for minutes on a first offence and doubling after that. Verified search
            crawlers (Googlebot, bingbot) and your own addresses are never banned. Alerts go to email, Slack, Discord,
            SMS or webhooks, and to your dashboard on threatcrush.com when the box is linked.
          </p>
          <Code>{`# /etc/threatcrush/threatcrushd.conf
[remediation]
enabled = true
min_severity = "high"

[modules.log-watcher]
paths = ["/var/log/nginx/forge.access.log"]`}</Code>
        </section>

        <section className="mt-12">
          <h2 className="text-2xl font-bold text-white">Detection rules</h2>
          <p className="mt-3 max-w-3xl text-tc-text-dim">
            Dozens of rules ship free and on by default, plus the OWASP Core Rule Set for web requests. Rules that watch a
            distributed swarm count across every address and alert, because no single address is to blame. A few:
          </p>
          <ul className="mt-4 space-y-2 text-sm">
            {RULES.map(([id, what]) => (
              <li key={id} className="rounded-lg border border-tc-border bg-tc-card px-4 py-2">
                <span className="font-mono text-tc-green">{id}</span>
                <span className="text-tc-text-dim">: {what}</span>
              </li>
            ))}
          </ul>
          <p className="mt-4 max-w-3xl text-sm text-tc-text-dim">
            Running Forgejo or Gitea? When <span className="font-mono text-tc-green">forge-archive-crawl</span> fires, set{" "}
            <code className="font-mono">DISABLE_DOWNLOAD_SOURCE_ARCHIVES = true</code> under{" "}
            <code className="font-mono">[repository]</code> in app.ini, or rate-limit <code className="font-mono">/archive/</code>{" "}
            at your proxy.
          </p>
        </section>

        <section className="mt-12">
          <h2 className="text-2xl font-bold text-white">Modules</h2>
          <p className="mt-3 max-w-3xl text-tc-text-dim">
            Modules add detectors to the daemon. Built-in ones run by default; others install with{" "}
            <code className="font-mono">sudo threatcrush modules install &lt;path&gt;</code>. Browse more in the{" "}
            <Link href="/store" className="text-tc-green underline">
              store
            </Link>
            .
          </p>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            {MODULES.map((m) => (
              <div key={m.name} className="rounded-2xl border border-tc-border bg-tc-card p-5">
                <p className="font-mono text-tc-green">
                  {m.href ? (
                    <Link href={m.href} className="underline">
                      {m.name}
                    </Link>
                  ) : (
                    m.name
                  )}
                  {m.paid && <span className="ml-2 text-xs text-tc-text-dim">({m.paid})</span>}
                </p>
                <p className="mt-2 text-sm text-tc-text-dim">{m.text}</p>
              </div>
            ))}
          </div>
          <p className="mt-4 text-sm text-tc-text-dim">
            Prices for the paid modules are on the{" "}
            <Link href="/pricing" className="text-tc-green underline">
              pricing page
            </Link>
            .
          </p>
        </section>
      </div>
    </main>
  );
}
