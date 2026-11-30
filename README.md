<p align="center">
  <a href="https://threatcrush.com"><img src="https://threatcrush.com/logo.svg" alt="ThreatCrush" width="120" /></a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@profullstack/threatcrush"><img src="https://img.shields.io/npm/v/@profullstack/threatcrush?color=00ff41&style=flat-square&label=version" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/@profullstack/threatcrush"><img src="https://img.shields.io/npm/dm/@profullstack/threatcrush?color=00ff41&style=flat-square&label=downloads" alt="downloads" /></a>
  <a href="https://github.com/profullstack/threatcrush"><img src="https://img.shields.io/github/license/profullstack/threatcrush?color=00ff41&style=flat-square" alt="license" /></a>
  <a href="https://github.com/profullstack/threatcrush"><img src="https://img.shields.io/github/stars/profullstack/threatcrush?color=00ff41&style=flat-square" alt="stars" /></a>
  <a href="https://github.com/profullstack/threatcrush"><img src="https://img.shields.io/badge/github-profullstack%2Fthreatcrush-00ff41?style=flat-square&logo=github" alt="github" /></a>
  <img src="https://img.shields.io/node/v/@profullstack/threatcrush?color=00ff41&style=flat-square" alt="node" />
  <img src="https://img.shields.io/badge/platform-linux-00ff41?style=flat-square" alt="platform" />
</p>

<h1 align="center">
  <br>
  ThreatCrush
  <br>
</h1>

<h4 align="center">All-in-one security agent — monitor, detect, scan, and protect servers in real-time.</h4>

<p align="center">
  <img src="https://threatcrush.com/images/gallery-cli.png" alt="ThreatCrush CLI" width="48%" />
  <img src="https://threatcrush.com/images/gallery-tui.png" alt="ThreatCrush TUI" width="48%" />
</p>
<p align="center">
  <img src="https://threatcrush.com/images/gallery-desktop.png" alt="ThreatCrush Desktop" width="60%" />
</p>
<p align="center">
  <img src="https://threatcrush.com/images/gallery-mobile.png" alt="ThreatCrush Mobile" width="30%" />
</p>

<p align="center">
  <a href="https://threatcrush.com">Website</a> •
  <a href="#install">Install</a> •
  <a href="#usage">Usage</a> •
  <a href="#features">Features</a> •
  <a href="#modules">Modules</a> •
  <a href="https://github.com/profullstack/threatcrush">GitHub</a>
</p>

---

ThreatCrush is a security daemon that runs on your server, **reading your logs and watching inbound connections** for live attacks. It checks every nginx request against 96 OWASP CRS rules (paranoia level 1) + 4 ThreatCrush rules with CRS anomaly scoring, runs 31 detection rules over auth, web (including password-reset and signup abuse, and code-forge archive crawls), network and Postgres (Docker container log) events, auto-bans attackers, scans your codebase, spot-checks your URLs, and alerts you in real-time.

```
$ threatcrush monitor

2026-09-25 12:03:41 [INFO]    Starting foreground monitor...
2026-09-25 12:03:41 [INFO]    Monitoring 3 log source(s):
  ● ssh-guard      → /var/log/auth.log
  ● log-watcher    → /var/log/nginx/access.log
  ● log-watcher    → /var/log/syslog

  Press Ctrl+C to stop

2026-09-25 12:03:45 [CRITICAL] [log-watcher]  Attack detected [SQLI]: GET /api/users?id=1%20UNION%20SELECT%20password%20FROM%20users (185.43.21.8)
2026-09-25 12:03:46 [CRITICAL] [log-watcher]  Attack detected [PATH_TRAVERSAL]: GET /../../etc/passwd (185.43.21.8)
2026-09-25 12:03:47 [HIGH]     [ssh-guard]    Failed SSH login for root from 91.232.105.3 (91.232.105.3)
2026-09-25 12:03:48 [HIGH]     [ssh-guard]    Invalid SSH user attempt: admin123 from 103.77.88.99 (103.77.88.99)
2026-09-25 12:03:52 [LOW]      [log-watcher]  Client error 404: GET /wp-login.php (203.0.113.9)
```

`monitor` tails your logs in the foreground. The daemon (`threatcrush start`) adds the connection poller, DNS monitor, journald, the rule engine and auto-ban.

## Install

**Preferred install:**

```bash
curl -fsSL https://threatcrush.com/install.sh | sh
```

The CLI needs **Node.js 22.6 or newer**. The installer detects whether the machine is a server or desktop, uses your existing package manager when available, and on a machine with no Node.js sets up Node.js LTS with `mise`, adding mise's shims to `~/.profile` so new login shells find `threatcrush`. If it finds an older Node.js it stops without installing anything and tells you how to upgrade.

- **Linux server** → installs the CLI
- **Desktop (Linux, macOS, Windows)** → installs the CLI and points you to the desktop app, a separate download from [GitHub Releases](https://github.com/profullstack/threatcrush/releases/latest). The desktop app talks to a ThreatCrush daemon on the same machine; log monitoring and firewall bans need Linux.

After install, the blessed lifecycle commands are:

```bash
threatcrush update   # upgrades the installed bundle
threatcrush remove   # removes the installed bundle
```

Manual package-manager installs still work if you want them (Node.js 22.6+):

```bash
npm i -g @profullstack/threatcrush
pnpm add -g @profullstack/threatcrush
yarn global add @profullstack/threatcrush
bun add -g @profullstack/threatcrush
```

## Usage

```bash
threatcrush              # Get started
threatcrush monitor      # Watch nginx, auth & syslog for attacks (foreground)
threatcrush tui          # Interactive dashboard (htop for security)
threatcrush action-center # Fleet-wide detections, host health and queued actions (login required)
threatcrush scan ./src   # Scan code for vulnerabilities & secrets
threatcrush pentest URL  # Quick web security checks against a URL
threatcrush harden       # Check the host's SSH, firewall, updates and exposed ports
threatcrush harden --report cis --format md --no-upload # CIS-tagged evidence report (md, json or pdf)
threatcrush patches      # OS packages with a security update waiting, and the CVEs it fixes
threatcrush feeds        # The abuse.ch C2/malware list; `feeds check <ip|domain>` looks one up
threatcrush privileged   # Who can become root (uid 0, sudo groups, sudoers, SSH keys) and the sudo ledger
threatcrush init         # Auto-detect services, generate config
threatcrush status       # Show daemon status & loaded modules
threatcrush block IP     # Ban an IP at the firewall (unblock, blocklist, allowlist too)
threatcrush servers link # Send this server's detections to the cloud dashboard (next release)
threatcrush modules      # Manage security modules
threatcrush store        # Browse the module marketplace
threatcrush update       # Upgrade the CLI using the supported path
```

Full command reference: [threatcrush.com/docs](https://threatcrush.com/docs).

### Incident response

`threatcrush respond` contains an incident on one box or a fleet (`--hosts`):
kill an attacker's sessions and ban the address (`respond ip`), pull a stolen
key from every `authorized_keys` and shred private copies (`respond key`, with a
lockout guard), lock sshd down with validated drop-ins (`respond sshd --lockdown`)
and audit every authorized key (`respond keys-audit`). Dry run unless `--apply`.
See [apps/cli/README.md](apps/cli/README.md#incident-response-threatcrush-respond) for the runbook.

### Watchdog mode: was that attack a real hole?

A ban answers "who attacked", not "did it work". The daemon keeps every
attack it sees, so each one can be verified afterwards and, when it turns out
to be a hole, fixed in a PR. It is on by default; the dashboard header shows
`◉ WATCHDOG 42 · 3 answered` while it runs.

```bash
threatcrush watchdog                # what to triage, worst first
threatcrush watchdog show <id>      # samples, sources, status codes, a repro curl
threatcrush watchdog brief <id>     # Markdown hand-off for an issue, PR or agent
threatcrush watchdog mark <id> fp --note "static route, no DB"
threatcrush watchdog mark <id> fixed --pr https://github.com/org/repo/pull/123
```

Attacks are appended to `<state dir>/watchdog/attacks.jsonl` (rotated at 50 MB)
and grouped into findings by vhost, method, path and attack type, so ten
thousand scanner hits on one endpoint are one row. Findings sort by how the
target answered: **answered** (2xx: the app served the payload) first, then
**errored** (5xx: it crashed on it), then non-HTTP detections, redirects, and
**refused** (4xx) last. Refused and already-triaged findings are hidden unless
you pass `--all`. Verdicts live in `triage.json` next to the log.

A root daemon writes to `/var/lib/threatcrush/watchdog`, shared with the `adm`
group (the same group its socket trusts), so log readers can triage without
sudo. To turn it off or move it:

```toml
[watchdog]
enabled = false                 # default true
dir = "/srv/threatcrush/watchdog"  # then pass --dir to `threatcrush watchdog`
```

## Features

| Feature | Description |
|---------|-------------|
| 🔍 **Live Attack Detection** | Tails nginx, auth, syslog and journald, and polls inbound connections to the ports you serve. Detects SQLi, XSS, path traversal, RFI, SSH brute force, port scans, SYN floods, DNS tunneling. |
| 🛡️ **Code Security Scanner** | Scan a codebase for hardcoded secrets and risky code patterns; `--deps` checks lockfile versions against OSV.dev. Text, JSON or SARIF output. |
| 💥 **Pentest Checks** | `threatcrush pentest URL` spot-checks security headers, CSP, CORS, cookie flags, server banners, directory listings and error leaks, then probes for SQL errors, path traversal and unsafe HTTP methods. |
| 🔀 **Network Monitor** | Polls conntrack/`ss` every 5 s for inbound TCP connections to your listening ports. Flags port scans (10+ ports in 30 s) and SYN floods (50+ half-open from one source). No packet capture. |
| 🚫 **Automatic IP Bans** | Bans attacking IPs via nftables, iptables or fail2ban, with longer bans for repeat offenders. Allowlisted ranges and verified Google/Bing crawlers are never auto-banned. |
| 🔑 **Privileged Access** | The daemon snapshots who can become root every minute: uid-0 accounts, sudo/wheel/admin members, sudoers rules and every login account's `authorized_keys` (SHA256 fingerprints). A new uid-0 account is critical; a new sudo member, sudoers rule or SSH key is high. Every sudo command is logged locally from the journal (denied ones are medium), and an accepted SSH login from a country that user has never used raises a high alert. `threatcrush privileged` shows the current state and recent record. |
| 🧾 **File Integrity** | Opt-in local SHA-256 baselines for configured paths, with alerts on added, removed or changed files and critical alerts for changes to operator-provisioned canary files or mass changes. Contents stay local. Opt-in `contain_writer = "stop"` (or `"kill"`) freezes an unambiguous writer of a canary or mass change; off by default. |
| 🧬 **EDR (auditd or eBPF)** | Opt-in process detection for web-service shells/downloaders, execution from temporary or world-writable paths, and known miners. `threatcrush edr rules` prints narrow audit rules for review; it does not install them. `source = "ebpf"` (or `"auto"`) feeds the same rules from `bpftrace` where root and kernel BTF allow. |
| ☣️ **Threat Feeds** | The daemon pulls abuse.ch ThreatFox, URLhaus and Feodo hourly (~2,500 C2/payload IPs, ~30,000 malware domains), flags any outbound connection from this box to a listed IP (with the process) and any logged DNS lookup of a listed domain. `[threat_feeds] block = true` also drops egress to those IPs in its own nftables table (needs `[remediation]` in enforce mode). Cloudflare, public resolvers, private ranges and your allowlist are never listed. ThreatFox and URLhaus need a free abuse.ch Auth-Key (auth.abuse.ch) since abuse.ch retired its keyless exports: save it to a root-only file and set `[threat_feeds] auth_key_file` (or `ABUSECH_AUTH_KEY`); without one only Feodo is fetched and `threatcrush feeds` says which feeds are failing and why. To refuse the listed *domains* too, run `sudo threatcrush feeds resolver install` once (dnsmasq or unbound; systemd-resolved cannot) and set `[threat_feeds] block_domains = true`. |
| 🩹 **Patch Status** | `threatcrush patches` lists Debian/Ubuntu packages with a security update waiting (from `apt-get -s`, nothing is changed) and the CVEs each update fixes (OSV.dev). The daemon reports it daily; the fleet dashboard totals pending fixes across servers. |
| 🧱 **Hardening Checks** | `threatcrush harden` checks SSH password/root login, sshd weaknesses, automatic security updates, an active firewall, risky exposed ports and fail2ban. |
| 🔔 **Alerts** | Email, Slack, Discord, PagerDuty and webhook notifications when a threat is detected. |
| 📡 **Cloud Dashboard** | `threatcrush servers link` (next release) sends detections, hardening findings, bans and heartbeats to your organization's dashboard at threatcrush.com, where you can also queue bans. |
| ⚙️ **systemd Daemon** | Runs as a background service on your server. Auto-starts on boot, monitors 24/7. |
| 📊 **TUI Dashboard** | Interactive terminal dashboard — htop for security. |

## Modules

ThreatCrush uses a pluggable module system. Install from the marketplace or build your own:

```bash
threatcrush modules list                # List built-in and installed modules
threatcrush modules available           # List modules you can install
threatcrush modules install ssh-guard   # Install a module
threatcrush store search "firewall"     # Search marketplace
threatcrush store publish https://github.com/you/my-module  # Publish your own
```

### Built in

| Component | What it covers |
|-----------|----------------|
| `log-watcher` | nginx access log + syslog — 96 OWASP CRS rules (PL1: SQLi, XSS, path traversal, RFI, RCE, PHP/Java injection, SSRF, scanners) + 4 ThreatCrush rules (OS files in the path; PHPUnit, ThinkPHP and XWiki RCE probes) scored on every request |
| `ssh-guard` | auth.log / secure — failed logins, brute force, root logins, user enumeration |
| `user-journal` | journald — the systemd journal |
| `network-monitor` | Inbound connections to your listening ports — port scans, SYN floods |
| `dns-monitor` | Resolver logs (systemd-resolved, dnsmasq, bind, Pi-hole) — DNS tunneling, DGA detection |
| `threatcrush scan` | Vulnerabilities, secrets, GitHub Actions injection and remote-exec workflows, dependency CVEs (OSV.dev, with `--deps`) |
| `threatcrush scan --host` | Rootkit / host integrity scan: package file integrity, rkhunter, chkrootkit, hidden processes and kernel modules, `ld.so.preload`, SSH keys, Docker, recent persistence, SUID outside packages, datastore ports exposed past the firewall (incl. Docker DOCKER-USER), plaintext secrets on disk |
| `threatcrush pentest` | Header, CORS, cookie, SQL-error, path-traversal and HTTP-method checks |
| auto-defend | Bans via fail2ban, nftables or iptables |
| alerts | Slack, Discord, email, webhook, PagerDuty |

### Community Modules

Anyone can publish a module to the marketplace; publishing is free and listings go live after review. Browse what exists with `threatcrush store` or at [threatcrush.com/store](https://threatcrush.com/store).

Module ideas we would like to see (none of these exist yet):
- `docker-monitor` — Container escape detection
- `k8s-watcher` — Kubernetes cluster security
- `honeypot` — Deploy decoy services
- `geo-blocker` — Block traffic by country/ASN
- `compliance-reporter` — SOC2, HIPAA, PCI-DSS reports

## Configuration

```bash
threatcrush init                    # Auto-detect & generate config
threatcrush init --offline          # Same, without signing in (scripts, CI, containers)
```

Config lives at `/etc/threatcrush/threatcrushd.conf` with module configs in `/etc/threatcrush/threatcrushd.conf.d/`.

## Pricing

Contact us for pricing → [threatcrush.com/hire](https://threatcrush.com/hire)

## Browser Extension

Check the site you're on from your browser:

- **Chrome / Edge** — Chrome Web Store (coming soon)
- **Firefox** — Firefox Add-ons (coming soon)
- **Safari** — Coming soon

Page checks (HTTPS, security headers, CSP, clickjacking, mixed content, forms, cookie flags) run entirely in your browser. Signed in, the toolbar badge counts new detections for your organization. Until the store listings are live, sideload it from [`apps/extension`](apps/extension).

## Links

- 🌐 **Website:** [threatcrush.com](https://threatcrush.com)
- 📦 **npm:** [@profullstack/threatcrush](https://www.npmjs.com/package/@profullstack/threatcrush)
- 🐙 **GitHub:** [profullstack/threatcrush](https://github.com/profullstack/threatcrush)
- 🐛 **Issues:** [GitHub Issues](https://github.com/profullstack/threatcrush/issues)

## License

MIT © [Profullstack, Inc.](https://profullstack.com)
