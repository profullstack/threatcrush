# Auto-defence

ThreatCrush bans attacking addresses by itself, and the dashboard lets you add
and remove bans by hand. This is on by default.

## The ladder

ThreatCrush bans on the first detection, and every repeat offence doubles the
ban:

| Offence | 1  | 2   | 3   | 4   | 5      | 6      | 7      | 8       | 9       | 10     | 11     | 12+ |
|---------|----|-----|-----|-----|--------|--------|--------|---------|---------|--------|--------|-----|
| Ban     | 5m | 10m | 20m | 40m | 1h 20m | 2h 40m | 5h 20m | 10h 40m | 21h 20m | 1d 18h | 3d 13h | 7d  |

The first rung is `first_ban` (5m by default) and the ladder stops at
`max_ban` (7d by default). A first offence costs five minutes, so a false
positive is barely an incident, while a host that keeps coming back is at a day
by its ninth visit.

This replaced a Fibonacci ladder in minutes (1m, 2m, 3m, 5m …) that scanners
simply waited out: on dev1, 175 addresses were banned 1,430 times between them.

An offence counts towards the next ban for `strike_memory` (30d by default),
which is longer than `max_ban` on purpose: an address forgotten while it is
still banned would come back at the first rung. After that the address is
forgiven, so a recycled address is not punished for its predecessor's
behaviour.

Nothing is ever permanent. Every ban expires, which is what keeps a blocklist
from turning into an unreviewable accretion that eventually blocks something
important for a reason nobody remembers.

## What gets banned

Detections of severity `high` and above — SSH brute force, invalid users, and
web attacks from the access log. Routine 4xx noise is `low` and never triggers a
ban; a paywall returning 402 to thousands of crawlers is traffic, not an attack.

Every shipped rule that declares `remediation.action = "block"` is `high`, so
it bans at the default floor on its first firing. A test enforces this: the
scanner-volume and port-scan rules used to be `medium` and fired dozens of times
without banning anyone.

### SSH

`ssh-guard` reads sshd's failed, invalid-user and accepted logins from exactly
one place, chosen at startup:

| Host                                              | Source                                   |
|---------------------------------------------------|------------------------------------------|
| `/var/log/auth.log` or `/var/log/secure` readable | that file                                |
| neither (journald only: Fedora/RHEL, minimal Debian/Ubuntu, containers) | the system journal, `sshd` and `sshd-session` records |

Never both. On an rsyslog box every sshd line is in the auth log *and* the
journal; counting both would put each failed login in twice and halve every
SSH threshold — five attempts would ban at three. So while an auth log is
tailed, sshd's journal records stay out of the SSH rules (they still show as
`user-journal` lines in system mode). The choice is made once: install or
remove rsyslog and restart the daemon.

A journal record counts only if journald itself says root's `sshd` or
`sshd-session` process wrote it (`_UID=0`, `_COMM`). `SYSLOG_IDENTIFIER` is
whatever the sender claims, and `logger -t sshd "Failed password for root from
<address>"` from any local account must not ban that address.

In system mode (root) the journal is always readable. A user-mode daemon needs
the `adm`, `systemd-journal` or `wheel` group to read the system journal; without
it, and with no auth log, `ssh-guard` says so in `threatcrush status` instead of
running blind.

### SSH from Tor, stolen keys, planted keys

On 2026-10-26/27 an intruder logged in to one of our servers with a stolen
private key, from Tor exits, OVH, an NL hosting provider and Google Cloud, then
appended a key of their own (`ops-recovery-20261027`) to root's and the user's
`authorized_keys` and `authorized_keys2` and used it hundreds of times. None of
it was a failed login, so none of the SSH rules above fired. These do:

| Rule | Severity | What it means | Bans? |
|------|----------|---------------|-------|
| `ssh-from-tor` | critical | any sshd line naming a Tor exit: a connection, a failed or an **accepted** login | **yes**, at once, for `max_ban`, **even in `dry_run`** |
| `ssh-key-new-ip` | high | a key logged in from an address that key never used before (network named: Tor / CI / hosting / VPN / ISP) | no |
| `ssh-human-key-hosting-login` | high | a person's key (its `authorized_keys` comment is not automation) logged in from a hosting, cloud or VPN network | no |
| `priv-authorized-key-added` | critical (high if expected) | a key was added to any login account's `authorized_keys` or `authorized_keys2`, root included; message carries the fingerprint and comment | no |
| `ln-channel-close-burst` | critical | two or more Core Lightning channels left `CHANNELD_NORMAL` within 10 minutes (`ln-channel-close`, high, for one) | no |

Critical detections page on-call from the dashboard (incident SMS/call), and
from the box itself through `[alerts.smshub]` while it cannot reach the
dashboard.

**Tor.** The list is the Tor Project's bulk exit list
(<https://check.torproject.org/torbulkexitlist>), refreshed hourly and cached in
`/var/lib/threatcrush/tor-exits.txt`; `threatcrush tor` shows its size and age,
`threatcrush tor check <ip>` looks one up. A Tor exit is never remembered as an
operator address and a live session from one is not protected, which is what
used to make such a login unbannable. Our own addresses still are: the pinned
set below, `[remediation] protected` and the dashboard's Known IPs.

The ban is a setting, on by default:

```toml
[remediation]
block_tor_ssh = true          # false: alert (high) on SSH from Tor, never ban
```

Leave it out to follow the organization setting in the dashboard
(Organization settings, Auto-defence); a value in the config file wins over the
dashboard. Profullstack's own servers always run with it on.

**Expected keys.** Keys your own tooling adds (CI deploy keys) can be named so
their addition is `high` instead of a page:

```toml
[privileged]
expected_keys = ["github-actions-deploy@*", "SHA256:XFpNTjYTzFPV4s6VsmAhDhSKgj5OlVddbz6+6zzZS1w"]
key_login_watch = true        # ssh-key-new-ip and ssh-human-key-hosting-login
```

A key whose comment contains `threatcrush-selftest` raises a critical alert
labelled `[TEST]`: add and remove one to prove the page reaches you.

`ssh-key-new-ip` learns the last 30 days of key logins on first start (Tor
exits excluded) so existing habits do not alert. Networks are classified from
Team Cymru's IP-to-ASN DNS service (only accepted logins are looked up).

**Per-rule enforcement flags.** Any rule (shipped, or yours in
`/etc/threatcrush/rules.d`) may carry these in `remediation`:

| Flag | Effect |
|------|--------|
| `enforce_in_dry_run` | write the firewall rule even when `mode = "dry_run"` |
| `ban_on_login` | ban even though the line is a successful login (normally never grounds for a ban) |
| `override_operator_protection` | remembered operator addresses and live sessions do not protect the source; the pinned/configured allowlist still does |
| `max_ban` | ban for `max_ban` at once instead of starting at the bottom of the ladder |

`ssh-from-tor` sets all four. A ban written in `dry_run` this way is re-applied
after a restart like any enforced ban.

**Lightning.** On when a `cln.log` is found
(`/home/lightning/.lightning/cln.log`, `/root/.lightning/cln.log`, ...):

```toml
[lightning]
enabled = true
log_paths = ["/srv/cln/cln.log"]
```

### Web attacks

Every nginx request — its request line, User-Agent and Referer — is scored
against the OWASP Core Rule Set (v4.29.0, paranoia level 1): the rules whose
targets an access log records, ported by `scripts/build-crs-rules.mjs`. CRS
anomaly scoring applies: each matching rule adds its severity's points (CRITICAL
5, ERROR 4, WARNING 3, NOTICE 2), and a request is an attack when the total
reaches the threshold, 5 by default — one CRITICAL rule.

| Score                 | Event severity | Banned at the default `min_severity`? |
|-----------------------|----------------|---------------------------------------|
| below the threshold   | `low`          | no                                    |
| at the threshold      | `high`         | yes                                   |
| twice the threshold   | `critical`     | yes                                   |

Set `min_severity = "critical"` to ban only on two or more matching rules. Each
event carries `crs_score`, `crs_threshold`, `crs_rule_ids` and `attack_type`.

The shipped web detection rules match that `attack_type` on `high` and
`critical` events only, so a request below the threshold never trips them. Each
type CRS can report belongs to exactly one rule:

| `attack_type`                                 | Rule                     |
|-----------------------------------------------|--------------------------|
| `sqli`                                        | `web-sqli-attack`        |
| `path_traversal`                              | `web-path-traversal`     |
| `xss`                                         | `web-xss-attack`         |
| `scanner` (attack-tool User-Agent, 913100)    | `web-scanner-user-agent` |
| `rce`, `rfi`, `ssrf`, `php_injection`, `ssti` | `exploit-probe-pattern`  |

Every ported CRS rule, and ThreatCrush's own rule below, carries one of these
types, so a request that scores at all has one. They are `high` themselves:
under `min_severity = "critical"` they alert without banning, and a single
matching CRS rule is still not enough for a ban.

What an access log cannot show, these rules cannot see: request bodies,
cookies and other headers.

CRS's two libinjection rules run on libinjection itself (v4.0.0, BSD-3-Clause,
the version ModSecurity v3 builds against), compiled to WebAssembly and shipped
in the package: 942100 (`@detectSQLi`, on arguments, argument names, the
User-Agent and the Referer) and 941100 (`@detectXSS`, on arguments, argument
names and the User-Agent). They catch what no regex rule does, such as a bare
`1' OR 1=1` or `admin'--`. libinjection judges a value by its SQL token shape,
so a few ordinary strings look like SQLi to it, as they do under ModSecurity: a
number followed by `--` (`2019 -- 2020`, `10--20`) and a word followed by a
`/* … */` comment. Apostrophes, quotes and SQL words in prose (`O'Brien`,
`rock 'n' roll`, `"exact phrase"`, `where is george`, JSON) are not. A site
whose visitors search for number ranges written with `--` should set
`exclude_rules = [942100]`.

One rule of ThreatCrush's own is scored alongside CRS, the same way. It is not
CRS and is not counted as CRS; its id is in the local range (1–99,999), clear of
CRS's 900,000–999,999, and it carries the `threatcrush` tag.

| Rule  | Severity | `attack_type`    | Matches |
|-------|----------|------------------|---------|
| 10001 | CRITICAL | `path_traversal` | A request path that names an operating-system file: `GET /etc/passwd`, `/etc/ssh/id_rsa`, `/var/log/…`, `/c:/windows/system32/…` |

CRS checks its list of OS files (`lfi-os-files.data`, rule 930120) against query
arguments only, and checks the path only against its narrower
`restricted-files.data` (930130), which leaves the OS's own files out. So a bare
`GET /etc/passwd` scored nothing. 10001 applies `lfi-os-files.data` to the path
with 930120's decoding and normalisation (`%2f`, `..` and `\` are resolved
first), but only where the path *starts* with the listed file and the name ends
there: `/etc/passwd` and `/../../etc/passwd.bak` match; `/blog/etc/hosts`,
`/etc/initial-thoughts` and `/myetc/passwd` do not. Files that 930130 already
restricts in the path (`.env`, `.git/`, `/proc/…`) are left to 930130, so no
file scores twice. A path under an OS directory that also names a restricted
file, such as `/var/www/html/.env`, matches both rules and scores 10.

Measured on two weeks of a production host's access logs: 269 requests newly
reached the threshold (64 distinct paths, every one a probe for a config
backup, key, log or OS file), from 34 addresses that other requests had
already put over the threshold, so no address was newly banned. Switch it off
with `exclude_rules = [10001]`.

One ported rule is off by default, because with bans automatic it would ban
ordinary visitors:

| Rule   | Why it is off                                                                                                  |
|--------|----------------------------------------------------------------------------------------------------------------|
| 941130 | Matches `xhtml` in the request path, so every request for a `*.xhtml` page — JSF and other Java sites — scores as XSS. |

`exclude_rules` adds to that list; it does not replace it, so switching off a
rule of your own never switches 941130 back on. `include_rules` is the only way
to re-enable a default-off rule. A rule in both lists stays off.

```toml
[detection]
anomaly_threshold = 5         # CRS inbound threshold
exclude_rules = [942550]      # rule ids (CRS or ThreatCrush) to switch off, like SecRuleRemoveById
include_rules = [941130]      # default-off rules to switch back on
```

### Password resets, credential changes and signups (account takeover)

Modelled on the College Board breach of November 2026: a flaw in a signup page,
then password resets on many accounts from one device. Every one of those
requests answers 200, and a 200 that CRS does not score used to be dropped, so
no rule could count it. log-watcher now tags every `POST`, `PUT` or `PATCH` to
an account endpoint with `details.account_flow`, whatever it answered:

| `account_flow` | Paths (any prefix unless noted)                                                                                                                                                                                  |
|----------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `recovery`     | `forgot-password`, `reset-password`, `password/reset`, `change-password`, `change-email`, `request-password-reset`, better-auth `forget-password`, `account/recovery`, `recover`; Supabase `/auth/v1/recover`, `/otp`, `/magiclink`, `/user`; `wp-login.php?action=lostpassword\|rp\|resetpass` |
| `signup`       | `signup`, `sign-up`, `register`, `registration`, `create-account`, only after `api`, `v1`, `auth`, `account(s)`, `user(s)`, `member(s)`, `identity` or a locale, plus one optional word (`/register/professional`, `/api/auth/sign-up/email`); Supabase `/auth/v1/signup`; `wp-login.php?action=register`. `/api/nodes/register` is not a signup. |

The path of a tagged request is redacted before it is stored, shown or
uploaded: the querystring is dropped and any UUID or 16+ character segment with
a digit becomes `:token`, because an unused reset link is a credential. A
tagged request that answered 2xx/3xx is a `low` event (`Account recovery 200:
POST /reset-password/:token`); 4xx and 5xx keep their usual `Client error` /
`Server error` events, so `web-scanner-detection` still counts them.

| Rule                         | Counts                                         | Threshold      | Action |
|------------------------------|------------------------------------------------|----------------|--------|
| `account-reset-burst`        | `recovery` requests (or app reports) from one address | 10 in 15 min | ban    |
| `account-reset-distributed`  | `recovery` requests to one endpoint, every address    | 50 in 10 min | alert  |
| `signup-probing`             | `signup` submissions from one address                 | 20 in 10 min | ban    |
| `signup-server-errors`       | `signup` submissions answered 5xx, one address        | 5 in 10 min  | alert  |

An access log cannot see which account a reset was for. An app that can should
report each reset, password change, email change or MFA reset as a
`THREATCRUSH_DETECTION` line (below) with severity `low`, category
`app.password_reset`, `app.password_change`, `app.email_change`,
`app.account_recovery` or `app.mfa_reset`, and an opaque `account`;
`account-reset-burst` counts those with the nginx requests. After an alert,
list the accounts whose password or email changed in the window and send their
owners back through recovery: banning the address does not undo a reset it
already made.

### Your own rules

A rule in `/etc/threatcrush/rules.d/*.json` bans only if it sets
`"remediation": { "action": "block" }`. It cannot choose how long for: every
ban, whichever rule caused it, follows the ladder above. Rules used to carry
`remediation.ttl_seconds`; it has done nothing since the ladder arrived, so a
rule that still sets it loads as before, with one warning at load that the value
is ignored. Delete the key to silence it. `threatcrush block <ip> --ttl` is the
only way to pick a ban's length.

## What can never be banned

Enforced when the rule is written, not when the decision is made, so no detector
however wrong can cause a lockout:

- loopback, `127.0.0.0/8` and `::1`
- private ranges: `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fc00::/7`, `fe80::/10`
- the default gateway
- the SSH client that started the daemon
- anything in `[remediation] protected`

`threatcrush allowlist` prints the resolved list.

## The dashboard

`threatcrush monitor --tui`

- `tab` cycles focus: feed → top threats → banned
- `↑ ↓` scroll the feed, or move the selection in the two lists
- `b` bans the selected address, `u` unbans it
- a click selects a row and focuses its panel in one go

A banned source is marked `✖` in TOP THREATS, a protected one `⛊`. The BANNED
panel shows each ban's offence number and the time it has left.

Unbanning by hand also clears the address's strike history: you are overruling
the detection, so the next offence starts again at one minute rather than
resuming the ladder.

## Backends

Detected at startup, in order: **fail2ban** (if the server is running),
**nftables**, **iptables**. With none of them, bans are simulated and the
dashboard says so rather than implying the host is defended.

With fail2ban, ThreatCrush installs a `threatcrush` jail that deliberately
matches nothing — detection already happened here — and bans through
`fail2ban-client set threatcrush banip`. Expiry stays ours, because a jail has
one bantime and the ladder needs a different one per offender; the jail's own
bantime is only a backstop for a daemon that dies holding bans.

## Configuration

```toml
[remediation]
enabled = true
mode = "enforce"              # or "dry_run" to log without blocking
backend = "auto"              # auto | fail2ban | nftables | iptables
min_severity = "high"
first_ban = "5m"              # each repeat offence doubles it
max_ban = "7d"
strike_memory = "30d"
protected = ["203.0.113.7/32"]
protect_current_ssh_client = true
block_tor_ssh = true          # ban SSH from Tor exits at once, even in dry_run

[alerts.smshub]               # page a phone from the box when the dashboard is unreachable
enabled = true
api_key_env = "SMSHUB_ALERT_API_KEY"   # or api_key = "..."
min_severity = "critical"
fallback_only = true          # false: page from the box as well as from the dashboard

[docker_logs]                 # Postgres auth failures + app THREATCRUSH_DETECTION lines from containers
enabled = true                # default: on when /var/run/docker.sock exists
name_pattern = "supabase-db$"
image_pattern = "(^|/)postgres(:|@|$)"
app_detections = true         # containers may report attackers; banned like any other detection
app_name_pattern = ".*"       # which containers are trusted to report (name regex); default: all

[postgres_shell]              # a shell/LOLBin under postgres (COPY FROM PROGRAM): critical alert
enabled = true
poll_seconds = 3
kill = false                  # SIGKILL the spawned process tree (never postgres); needs CAP_KILL

[login_watch]                 # suspicious SUCCESSFUL ssh logins: Tor, privileged user, new /24
enabled = true
sensitive_users = ["root"]
sensitive_groups = ["sudo", "admin", "wheel", "docker"]
trusted_login_cidrs = []      # empty: every public login of a sensitive user alerts
first_seen = true
auto_response = false         # ban the address + kill that user's sshd sessions from it
```

If `threatcrushd.conf` stops parsing (a duplicated key, a section header with
a key on the same line), the daemon does not fall back to the defaults, which
have no `protected` list: it runs on the last copy that parsed
(`/var/lib/threatcrush/threatcrushd.conf.last-good`), logs `CONFIG ERROR` with
the TOML error, and raises a critical `daemon-config-invalid` alert.

## From the CLI

```sh
threatcrush blocklist            # what is banned, why, and for how long
threatcrush block 45.33.22.11    # ban by hand (climbs the ladder too)
threatcrush block 45.33.22.11 --ttl 2h
threatcrush unblock 45.33.22.11
threatcrush allowlist            # what can never be banned
```

Banning needs the daemon control token, which is readable by root (system mode)
or by the user running the daemon (user mode). Reading the blocklist does not:
anyone who can already query the daemon can see what it blocked.
