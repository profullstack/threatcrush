import type { DetectionRule, RuleMatch } from './engine.js';

/**
 * The web-attack rules match the structured CRS verdict log-watcher puts in
 * `details` (`attack_type`), not message text: the wording is for people and
 * already differs between `threatcrush monitor` and the daemon, which is how
 * these rules came to match nothing the daemon emitted.
 *
 * `attack_type` is also set on requests that scored below the CRS anomaly
 * threshold (a `low` "Suspicious …" or "Client error …" event), so each rule
 * also requires the severity log-watcher gives a request at the threshold
 * (`high`) or twice it (`critical`). The rules are `high`, not `critical`: a
 * rule must not escalate one matching CRS rule past what `min_severity =
 * "critical"` is documented to require (two).
 *
 * Every attack type the ported CRS table can emit is claimed by exactly one of
 * them. `attack_type` is never null on a `high`/`critical` event: every ported
 * rule credits a type, so a request that scores at all has one. CRS's
 * `attack-injection-generic` maps to `injection`, but every rule tagged with it
 * is tagged `attack-rce` or `attack-ssti` first and credits that instead.
 */
const AT_CRS_THRESHOLD: RuleMatch = { field: 'severity', operator: 'regex', value: '^(high|critical)$' };

/**
 * journal-watcher prefixes every line it emits with its syslog identifier, so
 * an sshd record reads "[sshd-session] fatal: userauth_pubkey: ...". That
 * prefix is how `ssh-preauth-rejected` claims these lines and how
 * `system-critical-error` declines them; both match on `message`, which is
 * always set, rather than on `details.process`, which is not.
 */
const SSHD_IDENT = String.raw`\[sshd(?:-session|-auth)?\]`;
export const SSHD_LINE = `^${SSHD_IDENT}`;
export const NOT_SSHD_LINE = `^(?!${SSHD_IDENT})`;

export const DEFAULT_RULES: DetectionRule[] = [
  {
    id: 'ssh-brute-force',
    title: 'SSH Brute Force Detected',
    description: 'Multiple failed SSH login attempts from the same source',
    version: '1.0.0',
    category: 'auth',
    severity: 'high',
    source_types: ['ssh-guard', 'auth'],
    match: {
      field: 'message',
      operator: 'regex',
      value: 'failed ssh login|invalid ssh user',
    },
    threshold: 5,
    window_seconds: 300,
    cooldown_seconds: 600,
    tags: ['ssh', 'brute-force', 'credential-stuffing'],
    remediation: {
      action: 'block',
      description: 'Block source IP',
    },
    enabled: true,
  },
  {
    id: 'ssh-success-after-failures',
    title: 'SSH Login Accepted',
    // Matches every accepted login, not only one after failures (the id is
    // kept for dashboards and incidents keyed on it). What came before it is
    // in the login's ssh_context: the failures in the window and whether they
    // came from the same address. With [ssh_context] on (the default) the
    // detection's severity is the context's verdict: a GitHub Actions deploy
    // with a forced-command key is low, an operator-expected CI key is info,
    // an unrestricted key from the internet stays critical. It declares no
    // remediation: banning the person who just logged in is never the answer.
    description: 'Successful SSH login (alert only — never grounds for a ban)',
    version: '1.1.0',
    category: 'auth',
    severity: 'critical',
    source_types: ['ssh-guard', 'auth'],
    match: {
      field: 'message',
      operator: 'contains',
      value: 'SSH login accepted',
    },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['ssh', 'compromise-indicator', 'ssh-login-verdict'],
    enabled: true,
  },
  {
    id: 'ssh-root-login',
    title: 'Root SSH Login Attempt',
    description: 'Direct root login via SSH detected',
    version: '1.0.0',
    category: 'auth',
    severity: 'high',
    source_types: ['ssh-guard', 'auth'],
    match: {
      field: 'message',
      operator: 'regex',
      // Attempts only. Matching `accepted` here meant a successful root login
      // banned the administrator who had just made it.
      //
      // Anchored to the start of an sshd failure ("Failed SSH login for root
      // from …" from classifySshAuth, or a raw "[sshd] Failed password for
      // root …" journal line). Unanchored, `failed.*\broot\b` matched any auth
      // event that said "failed" anywhere before "root": privilege-watch logs
      // every sudo as "sudo: <user> ran <command> as root", so a backup script
      // whose text read "the copy failed its integrity check" paged a
      // high-severity "Root SSH Login Attempt" against the admin's own account.
      value: '^(?:\\[[^\\]]*\\] )?failed (?:ssh login|password|publickey|keyboard-interactive\\S*|none) for (?:invalid user )?root\\b',
    },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['ssh', 'root-access'],
    remediation: {
      action: 'block',
      description: 'Block source IP attempting root login',
    },
    enabled: true,
  },
  {
    id: 'ssh-user-enumeration',
    title: 'SSH User Enumeration',
    description: 'Multiple SSH attempts with different usernames from same source',
    version: '1.0.0',
    category: 'auth',
    severity: 'high',
    source_types: ['ssh-guard', 'auth'],
    match: {
      field: 'message',
      operator: 'contains',
      value: 'Invalid SSH user',
    },
    threshold: 3,
    window_seconds: 120,
    cooldown_seconds: 600,
    tags: ['ssh', 'enumeration', 'reconnaissance'],
    remediation: {
      action: 'block',
      description: 'Block source IP performing user enumeration',
    },
    enabled: true,
  },
  {
    id: 'sudo-abuse',
    title: 'Sudo Authentication Failure',
    description: 'Repeated sudo authentication failures',
    version: '1.0.0',
    category: 'auth',
    severity: 'high',
    source_types: ['user-journal', 'system'],
    match: {
      field: 'message',
      operator: 'regex',
      value: 'sudo.*authentication failure|sudo.*incorrect password|sudo.*FAILED',
    },
    threshold: 3,
    window_seconds: 300,
    cooldown_seconds: 600,
    tags: ['sudo', 'privilege-escalation'],
    enabled: true,
  },
  {
    id: 'web-sqli-attack',
    title: 'SQL Injection Attack Detected',
    description: 'HTTP request with SQL injection patterns',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: { field: 'attack_type', operator: 'equals', value: 'sqli', and: [AT_CRS_THRESHOLD] },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['web', 'sqli', 'injection'],
    remediation: {
      action: 'block',
      description: 'Block source IP performing SQL injection',
    },
    enabled: true,
  },
  {
    id: 'web-path-traversal',
    title: 'Path Traversal Attack Detected',
    description: 'HTTP request with path traversal patterns',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: { field: 'attack_type', operator: 'equals', value: 'path_traversal', and: [AT_CRS_THRESHOLD] },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['web', 'path-traversal', 'lfi'],
    remediation: {
      action: 'block',
      description: 'Block source IP performing path traversal',
    },
    enabled: true,
  },
  {
    id: 'web-xss-attack',
    title: 'XSS Attack Detected',
    description: 'HTTP request with cross-site scripting patterns',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: { field: 'attack_type', operator: 'equals', value: 'xss', and: [AT_CRS_THRESHOLD] },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['web', 'xss', 'injection'],
    remediation: {
      action: 'block',
      description: 'Block source IP performing XSS attack',
    },
    enabled: true,
  },
  {
    // CRS 913100: the User-Agent names a security scanner or attack tool
    // (sqlmap, nikto, nuclei, …). One request is enough, like the rules above;
    // `web-scanner-detection` is the volume rule for scanners that hide theirs.
    id: 'web-scanner-user-agent',
    title: 'Attack Tool User-Agent Detected',
    description: 'HTTP request from a known vulnerability scanner or attack tool',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: { field: 'attack_type', operator: 'equals', value: 'scanner', and: [AT_CRS_THRESHOLD] },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['web', 'scanner', 'reconnaissance'],
    remediation: {
      action: 'block',
      description: 'Block source IP running a known attack tool',
    },
    enabled: true,
  },
  {
    // A rule that declares `block` must be at the severity auto-defence bans
    // at, or it fires and is ignored: this one was `medium`, and on dev1 it
    // detected scanners 25 times and banned none of them.
    id: 'web-scanner-detection',
    title: 'Web Vulnerability Scanner Detected',
    description: 'High volume of 4xx errors suggesting automated scanning',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: {
      field: 'message',
      operator: 'regex',
      value: 'Client error 4\\d{2}:',
    },
    threshold: 20,
    window_seconds: 60,
    cooldown_seconds: 600,
    tags: ['web', 'scanner', 'reconnaissance'],
    remediation: {
      action: 'block',
      description: 'Block automated scanner',
    },
    enabled: true,
  },
  {
    // A 402 is a paywall saying "pay first". A caller that means to pay gets
    // one and pays; a podcast app polling a paid feed gets a handful an hour.
    // Thirty in a minute from one address is a scraper that ignores the answer
    // and keeps walking URLs: GoogleOther did ~40/min per IP against r4ck's
    // /api/v1/search on dev2, 2026-09-25. `web-scanner-detection` saw it too,
    // but it is `medium`, and auto-defence bans at `high` and above, so it fired
    // every minute and never banned (it is `high` now too). This one is `high` on purpose.
    //
    // It cannot see a proxy swarm that asks once per address; nothing per-IP can.
    id: 'paywall-hammering',
    title: 'Paywall Hammering',
    description: 'Repeated 402 Payment Required responses to the same source',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: {
      field: 'message',
      operator: 'regex',
      value: 'Client error 402:',
    },
    threshold: 30,
    window_seconds: 60,
    cooldown_seconds: 600,
    tags: ['web', 'scraper', 'x402', 'paywall'],
    remediation: {
      action: 'block',
      description: 'Block a scraper that keeps walking a paywall without paying',
    },
    enabled: true,
  },
  {
    // The slow twin of paywall-hammering. A caller that paces itself under 30 a
    // minute never trips that rule, yet twenty 402s in ten minutes from one
    // address is not a reader deciding whether to pay: it has been told the
    // price twenty times and kept walking. DataForSeoBot took ~21k pages a day
    // from ONE address on watchnews.now (2026-10-19), about 15 a minute.
    //
    // A podcast app polling a paid feed, or a person who hit the free limit and
    // clicks a few more links, stays far under this. FCrDNS-verified search
    // crawlers are spared by remediation whatever they trip, and every ban
    // follows the ladder, so a first offence is minutes, not days.
    id: 'paywall-ignored',
    title: 'Paywall Ignored',
    description: 'One source kept requesting after twenty 402 Payment Required answers in ten minutes',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: {
      field: 'message',
      operator: 'regex',
      value: 'Client error 402:',
    },
    threshold: 20,
    window_seconds: 600,
    cooldown_seconds: 600,
    tags: ['web', 'scraper', 'x402', 'paywall'],
    remediation: {
      action: 'block',
      description: 'Block a caller that keeps requesting after being told the price',
    },
    enabled: true,
  },
  {
    // A crawler that names itself as a scraper (a headless browser, an SEO
    // reseller) and is refused with a 402 has its answer; a fifth one inside five
    // minutes from the same address means it is ignoring it. The gateway charges
    // these by name (x402-gateway 0.8: HEADLESS_AGENTS + SCRAPER_AGENTS) and the
    // resellers are refused in robots.txt too, so nothing welcome matches here.
    // Search crawlers (Googlebot, bingbot, Applebot) are deliberately absent.
    id: 'paywall-declared-scraper',
    title: 'Declared Scraper Ignoring the Paywall',
    description: 'A self-declared scraper or headless browser keeps requesting after 402 answers',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: {
      field: 'message',
      operator: 'regex',
      value: 'Client error 402:',
      and: [
        {
          field: 'ua',
          operator: 'regex',
          value:
            '(Lightpanda|HeadlessChrome|PhantomJS|AhrefsBot|SemrushBot|MJ12bot|DataForSeoBot|DotBot|BLEXBot|serpstatbot|Barkrowler)',
        },
      ],
    },
    threshold: 5,
    window_seconds: 300,
    cooldown_seconds: 600,
    tags: ['web', 'scraper', 'x402', 'paywall', 'headless'],
    remediation: {
      action: 'block',
      description: 'Block a declared scraper that keeps requesting after being told the price',
    },
    enabled: true,
  },
  {
    // The distributed twin of paywall-hammering. A proxy swarm asks once per
    // address — 189k 402s across 111k IPs, ~1.7 each, observed on dev2's
    // r4ck.dev/rssamplifier paywalls 2026-09-25 — so nothing per-IP ever trips,
    // and the busiest single address (which was real Googlebot) barely moved.
    // Group by endpoint instead: the paywalled path lights up even though every
    // caller is unique. It fires an ALERT, not a block — you cannot ban 100k
    // one-shot IPs, and half of them are crawlers you want. The real mitigation
    // is an nginx limit_req on the named endpoint; this is what tells you which
    // endpoint and how hard. Tune the threshold to sit above the endpoint's
    // legitimate 402 rate (a handful an hour per real client).
    id: 'paywall-scrape-distributed',
    title: 'Distributed Paywall Scrape',
    description: 'A paywalled endpoint is taking 402s from many addresses at once',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: {
      field: 'message',
      operator: 'regex',
      value: 'Client error 402:',
    },
    group_by: 'endpoint',
    threshold: 120,
    window_seconds: 60,
    cooldown_seconds: 600,
    tags: ['web', 'scraper', 'x402', 'paywall', 'distributed'],
    remediation: {
      action: 'alert',
      description: 'Rate-limit this endpoint at the edge (nginx limit_req); per-IP bans cannot touch a swarm this wide',
    },
    enabled: true,
  },
  // ── Code forge archive crawl ────────────────────────────────────────────
  // A self-hosted Forgejo filled 11 GB of disk in November 2026: crawlers
  // followed the "Download ZIP / TAR.GZ" link on every commit of every repo,
  // and the forge built and cached each archive. Every request was a distinct
  // URL answering 200, so no error rule and no endpoint rule saw it.
  // log-watcher tags these `details.forge_archive` (core/forge-archive.ts).
  {
    // A person or a CI job fetches a release tarball or two. Twenty distinct
    // archives in ten minutes from one address is a crawler walking commits.
    // Verified search crawlers (FCrDNS Googlebot, bingbot) are spared by
    // remediation whatever they trip, as for the paywall rules, and the ban
    // follows the ladder.
    id: 'forge-archive-crawl',
    title: 'Code Forge Archive Crawl',
    description: 'One source downloaded many repository archives (zip/tar.gz) from a code forge',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: { field: 'forge_archive', operator: 'equals', value: 'true' },
    threshold: 20,
    window_seconds: 600,
    cooldown_seconds: 900,
    tags: ['web', 'scraper', 'forge', 'archive', 'disk'],
    remediation: {
      action: 'block',
      description:
        'Block the crawler. Stop on-demand archives for good: Forgejo/Gitea [repository] DISABLE_DOWNLOAD_SOURCE_ARCHIVES = true '
        + '(GitLab: limit or disable repository archive downloads), or rate-limit /archive/ at the proxy, and clear the archive cache '
        + '(Forgejo/Gitea: delete_repo_archives cron or `forgejo admin` repo-archive cleanup)',
    },
    enabled: true,
  },
  {
    // The distributed twin. The swarm that filled the Forgejo spread over many
    // addresses, a few archives each, so it is counted across every address
    // (each archive URL is unique, so per-endpoint grouping would see one hit
    // each). Alert only: there is no single culprit to ban, and the fix is in
    // the forge config or the proxy, not the firewall. Tune above the forge's
    // normal download rate: a busy public forge serves more releases.
    id: 'forge-archive-crawl-distributed',
    title: 'Distributed Code Forge Archive Crawl',
    description: 'A code forge is serving repository archives (zip/tar.gz) to many addresses at once',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: { field: 'forge_archive', operator: 'equals', value: 'true' },
    group_by: 'global',
    threshold: 150,
    window_seconds: 600,
    cooldown_seconds: 1800,
    tags: ['web', 'scraper', 'forge', 'archive', 'disk', 'distributed'],
    remediation: {
      action: 'alert',
      description:
        'Set [repository] DISABLE_DOWNLOAD_SOURCE_ARCHIVES = true in Forgejo/Gitea app.ini (GitLab: restrict archive downloads), '
        + 'or rate-limit /archive/ at the proxy (nginx limit_req with a constant key caps the whole swarm); check the archive cache size',
    },
    enabled: true,
  },
  // ── Account takeover ────────────────────────────────────────────────────
  // Modelled on the College Board breach (2026-11-26): a flaw in the
  // professional-account signup page, then password resets on many student
  // accounts from ONE device. Every reset answered 200, which the daemon used
  // to drop. log-watcher now tags reset/change/signup requests with
  // `details.account_flow` (core/account-flow.ts) whatever they answered, and
  // an app can report the same from inside (THREATCRUSH_DETECTION with category
  // app.password_reset, app.password_change, app.email_change,
  // app.account_recovery or app.mfa_reset; severity low, the rule decides).
  {
    // A person who forgot their password asks two or three times. Ten resets,
    // changes or recovery emails from one address in fifteen minutes is
    // somebody working through a list of accounts (or bombing one inbox),
    // whether the answers were 200s or 404s for addresses that do not exist.
    id: 'account-reset-burst',
    title: 'Password Reset Burst',
    description: 'One source requested password resets, password or email changes for many accounts',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'app-detection', 'web'],
    match: {
      field: 'account_flow',
      operator: 'equals',
      value: 'recovery',
      or: [
        {
          field: 'app_category',
          operator: 'regex',
          value: '^app\\.(?:password_reset|password_change|email_change|account_recovery|mfa_reset)$',
        },
      ],
    },
    threshold: 10,
    window_seconds: 900,
    cooldown_seconds: 900,
    tags: ['web', 'account-takeover', 'password-reset', 'credential'],
    remediation: {
      action: 'block',
      description: 'Block the source, then check which accounts it reset or changed and force their owners back through recovery',
    },
    enabled: true,
  },
  {
    // The distributed twin: resets spread over a proxy pool so no address
    // passes ten. Alert only (nobody single to ban); the endpoint in the alert
    // is where to put a per-account and global rate limit. Tune above the
    // endpoint's normal rate: a site with millions of users resets more.
    id: 'account-reset-distributed',
    title: 'Distributed Password Reset Wave',
    description: 'A password reset or credential change endpoint is taking requests from many addresses at once',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: { field: 'account_flow', operator: 'equals', value: 'recovery' },
    group_by: 'endpoint',
    threshold: 50,
    window_seconds: 600,
    cooldown_seconds: 1800,
    tags: ['web', 'account-takeover', 'password-reset', 'distributed'],
    remediation: {
      action: 'alert',
      description: 'Rate-limit this endpoint per account and globally; review which accounts changed password or email in the window',
    },
    enabled: true,
  },
  {
    // An automated tool (College Board says AI-driven) finding a flaw in a
    // signup form submits it over and over with different payloads. A person
    // signing up fixes a field or two; twenty submissions in ten minutes from
    // one address is a fuzzer or an account factory.
    id: 'signup-probing',
    title: 'Signup Form Probing',
    description: 'One source submitted the account signup form many times',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: { field: 'account_flow', operator: 'equals', value: 'signup' },
    threshold: 20,
    window_seconds: 600,
    cooldown_seconds: 900,
    tags: ['web', 'account-takeover', 'signup', 'fuzzing'],
    remediation: {
      action: 'block',
      description: 'Block the source and check the accounts it created and what they could reach',
    },
    enabled: true,
  },
  {
    // Signup answering 5xx to one address is input the handler did not expect:
    // the trace of a fuzzer finding the kind of flaw College Board was breached
    // through. Alert, not block: an outage 500s real people too. Look at the
    // app's error log for those requests.
    id: 'signup-server-errors',
    title: 'Signup Form Server Errors',
    description: 'The account signup form returned server errors to one source repeatedly',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    match: {
      field: 'account_flow',
      operator: 'equals',
      value: 'signup',
      and: [{ field: 'status', operator: 'regex', value: '^5\\d\\d$' }],
    },
    threshold: 5,
    window_seconds: 600,
    cooldown_seconds: 1800,
    tags: ['web', 'account-takeover', 'signup', 'fuzzing'],
    remediation: {
      action: 'alert',
      description: 'Find these requests in the app error log: an unhandled signup input may be an exploitable flaw',
    },
    enabled: true,
  },
  {
    // `high` for the same reason as web-scanner-detection: as `medium` it fired
    // 21 times on dev1 without a single ban. It also matches network-monitor's
    // "Possible port scan" notice (5+ of our LISTENING ports from one address),
    // so that is now banned on first sight as well.
    id: 'port-scan-indicator',
    title: 'Port Scan Indicators',
    description: 'Connection attempts to many ports from a single source',
    version: '1.0.0',
    category: 'network',
    severity: 'high',
    source_types: ['network-monitor', 'network'],
    match: {
      field: 'message',
      operator: 'contains',
      value: 'port scan',
    },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['network', 'port-scan', 'reconnaissance'],
    remediation: {
      action: 'block',
      description: 'Block port scanner',
    },
    enabled: true,
  },
  {
    id: 'system-critical-error',
    title: 'Critical System Error',
    description: 'Critical or emergency level system log message',
    version: '1.0.0',
    category: 'system',
    severity: 'critical',
    source_types: ['user-journal', 'system'],
    match: {
      field: 'severity',
      operator: 'equals',
      value: 'critical',
      // sshd's pre-auth failures are logged at syslog priority 2, so they used
      // to land here and every SSH bot arrived titled "Critical System Error".
      // They belong to `ssh-preauth-rejected` below. Excluded on `message`, not
      // on `details.process`: matchesCondition fails a condition whose field is
      // undefined, so an `and` on `process` would stop this rule matching every
      // critical line that has no process (the kernel's, for one).
      and: [{ field: 'message', operator: 'regex', value: NOT_SSHD_LINE }],
    },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['system', 'critical'],
    enabled: true,
  },
  {
    // Anthony, 2026-11-04, on being called for these: "it can call me when
    // unauthorized access, i want to know" — so this stays `critical` and pages
    // exactly as `system-critical-error` did (store.ts pages on `critical`, or
    // on a rule in PAGED_ATTEMPT_RULES). What changes is what the page says.
    //
    // sshd logs a rejected handshake at priority 2 — "fatal: userauth_pubkey:
    // parse publickey packet: incomplete message [preauth]", "banner exchange:
    // ... invalid format" — so a bot that never authenticated used to raise
    // "Critical System Error", and because `dedupe_key` is
    // `detection:<server>:<rule_id>` it shared ONE incident with unrelated
    // critical lines (a local `sudo` password typo, say). A rule of its own
    // splits those apart and names what actually happened.
    //
    // No `remediation`: like the rule it came from, this one only reports. The
    // ban for these addresses comes from the ssh-* rules that match the
    // accompanying "Invalid user" line, which carries a source_ip to ban.
    id: 'ssh-preauth-rejected',
    title: 'SSH Connection Rejected Before Login',
    description: 'A remote client failed the SSH handshake before authenticating; no session was established',
    version: '1.0.0',
    category: 'auth',
    severity: 'critical',
    source_types: ['user-journal', 'system'],
    match: {
      field: 'severity',
      operator: 'equals',
      value: 'critical',
      and: [{ field: 'message', operator: 'regex', value: SSHD_LINE }],
    },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['ssh', 'auth', 'pre-auth', 'reconnaissance'],
    enabled: true,
  },
  {
    id: 'exploit-probe-pattern',
    title: 'Exploit Probe Pattern',
    description: 'HTTP requests matching common exploit probe patterns',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher', 'web'],
    // CRS files command injection under `rce`. There is no XXE type: an
    // access log never shows the request body an XXE payload lives in.
    match: {
      field: 'attack_type',
      operator: 'regex',
      value: '^(rce|ssrf|rfi|php_injection|ssti)$',
      and: [AT_CRS_THRESHOLD],
    },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['web', 'exploit', 'probe'],
    remediation: {
      action: 'block',
      description: 'Block source IP performing exploit probes',
    },
    enabled: true,
  },
  {
    // A real network card entering promiscuous mode can mean someone is
    // sniffing traffic on the host. The kernel also logs this constantly for
    // container veth/bridge interfaces, which is normal (a bridge port must be
    // promiscuous to forward frames), so the negative lookahead excludes every
    // virtual interface kind and only a physical/primary NIC trips this.
    id: 'nic-promiscuous-mode',
    title: 'Network Interface Entered Promiscuous Mode',
    description: 'A non-virtual network interface entered promiscuous mode, which can indicate packet sniffing',
    version: '1.0.0',
    category: 'system',
    severity: 'medium',
    source_types: ['user-journal', 'system'],
    match: {
      field: 'message',
      operator: 'regex',
      // "[kernel] enp11s0: entered promiscuous mode" trips; veth*, docker*,
      // br-*, bridge, lo, tap*, vxlan*, cni*, cali*, flannel*, virbr*, kube*
      // and tailscale* do not.
      value: '\\b(?!veth|docker|br-|bridge|lo:|lo\\b|tap|vxlan|cni|cali|flannel|virbr|kube|tailscale)[A-Za-z][\\w.-]*: entered promiscuous mode',
    },
    threshold: 1,
    window_seconds: 60,
    // A legitimate tcpdump flaps it; do not re-alert for an hour.
    cooldown_seconds: 3600,
    tags: ['system', 'network', 'sniffing', 'host-integrity'],
    remediation: {
      // Host integrity, no attacker address to ban — surface it, do not block.
      action: 'alert',
      description: 'Confirm whether a capture tool or new bridge is expected on this host',
    },
    enabled: true,
  },
  {
    id: 'agentdb-auth-failure-burst',
    title: 'AgentDB Authentication Failure Burst',
    description: 'Repeated rejected credentials against the AgentDB API',
    version: '1.0.0',
    category: 'auth',
    severity: 'high',
    source_types: ['log-watcher'],
    match: {
      field: 'service',
      operator: 'equals',
      value: 'agentdb',
      and: [{ field: 'status', operator: 'regex', value: '^(401|403)$' }],
    },
    threshold: 5,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['agentdb', 'auth', 'credential-abuse'],
    remediation: { action: 'alert', description: 'Review the source and rotate any credential that may have leaked' },
    enabled: true,
  },
  {
    id: 'agentdb-query-burst',
    title: 'AgentDB Query Burst',
    description: 'An unusually large number of database reads reached the service',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher'],
    match: {
      field: 'service',
      operator: 'equals',
      value: 'agentdb',
      and: [
        { field: 'path', operator: 'equals', value: '/v1/query_readonly' },
        { field: 'status', operator: 'regex', value: '^2[0-9][0-9]$' },
      ],
    },
    threshold: 60,
    window_seconds: 60,
    cooldown_seconds: 300,
    group_by: 'endpoint',
    tags: ['agentdb', 'data-access', 'possible-exfiltration'],
    remediation: { action: 'alert', description: 'Check the token owner and audit query volume before revoking credentials' },
    enabled: true,
  },
  {
    id: 'agentdb-token-creation-burst',
    title: 'AgentDB Credential Creation Burst',
    description: 'An operator credential created several service tokens in a short period',
    version: '1.0.0',
    category: 'auth',
    severity: 'high',
    source_types: ['log-watcher'],
    match: {
      field: 'service',
      operator: 'equals',
      value: 'agentdb',
      and: [
        { field: 'path', operator: 'equals', value: '/v1/tokens' },
        { field: 'status', operator: 'regex', value: '^2[0-9][0-9]$' },
      ],
    },
    threshold: 3,
    window_seconds: 60,
    cooldown_seconds: 600,
    group_by: 'endpoint',
    tags: ['agentdb', 'credentials', 'persistence'],
    remediation: { action: 'alert', description: 'Check operator access and identify any newly issued token' },
    enabled: true,
  },
  {
    id: 'agentdb-large-query-exports',
    title: 'Repeated Large AgentDB Query Responses',
    description: 'Several large read-only query responses were served in a short period',
    version: '1.0.0',
    category: 'web',
    severity: 'high',
    source_types: ['log-watcher'],
    match: {
      field: 'service',
      operator: 'equals',
      value: 'agentdb',
      and: [
        { field: 'path', operator: 'equals', value: '/v1/query_readonly' },
        { field: 'status', operator: 'regex', value: '^2[0-9][0-9]$' },
        { field: 'response_bytes', operator: 'regex', value: '^[1-9][0-9]{6,}$' },
      ],
    },
    threshold: 3,
    window_seconds: 600,
    cooldown_seconds: 600,
    group_by: 'endpoint',
    tags: ['agentdb', 'data-access', 'large-export'],
    remediation: { action: 'alert', description: 'Review the source and revoke the token if this export was not expected' },
    enabled: true,
  },
  {
    id: 'agentdb-query-throttled',
    title: 'AgentDB Read Limit Triggered',
    description: 'AgentDB rejected a query because the client reached a service limit',
    version: '1.0.0',
    category: 'web',
    severity: 'medium',
    source_types: ['log-watcher'],
    match: {
      field: 'service',
      operator: 'equals',
      value: 'agentdb',
      and: [
        { field: 'path', operator: 'equals', value: '/v1/query_readonly' },
        { field: 'status', operator: 'equals', value: '429' },
      ],
    },
    threshold: 1,
    window_seconds: 60,
    cooldown_seconds: 300,
    tags: ['agentdb', 'rate-limit', 'data-access'],
    remediation: { action: 'alert', description: 'Review AgentDB audit metadata for the token and request pattern' },
    enabled: true,
  },
  {
    // 2026-11-20 dev2: ~10,150 failed `postgres` logins from ~60 addresses in
    // 72h against a Supabase Postgres published on 0.0.0.0, none banned. Fed by
    // docker-logs (`[docker_logs]`), which already drops private, Docker-bridge
    // and protected sources, so every event here names a public client.
    id: 'postgres-auth-bruteforce',
    title: 'Postgres Brute Force Detected',
    description: 'Repeated Postgres password failures or pg_hba rejects from the same source',
    version: '1.0.0',
    category: 'auth',
    severity: 'high',
    source_types: ['postgres-guard'],
    match: {
      field: 'message',
      operator: 'regex',
      value: '^Postgres (?:password authentication failed|connection rejected by pg_hba) ',
    },
    threshold: 5,
    window_seconds: 600,
    cooldown_seconds: 600,
    tags: ['postgres', 'database', 'brute-force', 'credential-stuffing'],
    remediation: {
      action: 'block',
      description: 'Block source IP brute-forcing Postgres',
    },
    enabled: true,
  },
];
