# Spam Watch

A paid ThreatCrush module that catches spammers, not just attackers: fake
signups, link-stuffed comments, contact-form and guestbook junk. Those all
answer 200, so firewalls and error-based rules never see them.

## What it watches

The daemon's log-watcher tags every state-changing request to a signup
endpoint (`details.account_flow = "signup"`) and to comment, contact,
guestbook, review, newsletter and forum-post endpoints
(`details.form_flow`), whatever it answered. Spam Watch scores each source
address from those events:

| signal | what it means |
| --- | --- |
| `burst` | `burst_threshold` (10) form submissions in `burst_window_seconds` (600) from one address |
| `subnet` | `subnet_threshold` (10) signups in an hour from one /24 (IPv6 /48), from at least `subnet_min_ips` (3) addresses |
| `sfs_ip` | StopForumSpam lists the address at `sfs_min_confidence` (50) or more |
| `links` | a submission with `link_threshold` (3) or more links (check endpoint) |
| `honeypot` | the app says a hidden honeypot field was filled (check endpoint) |
| `sfs_email` | StopForumSpam lists the submitted email (check endpoint; sent as an MD5 hash) |
| `sfs_username` | StopForumSpam lists the username at 90+ confidence (check endpoint) |

- **One signal** raises a `medium` "Possible spammer" event with an `alert`
  remediation. Nothing is banned: an office NAT can burst, a shared address can
  be on SFS, a real comment can carry links.
- **Two different signals** (`min_signals`, never below 2) raise a `high`
  "Spammer" event with a `block` remediation. It goes through the daemon's
  normal auto-defence: allowlists, verified crawlers spared, the ban ladder.
  `block = false` keeps it to alerts.
- Signals last `signal_ttl_seconds` (1 h). The same verdict is not repeated for
  an address inside `cooldown_seconds` (30 min).

StopForumSpam is asked only about addresses that submit a form, never every
visitor, and each answer is cached for 6 hours. SFS being down is no signal.

## Feeding StopForumSpam back

When the check endpoint saw a username and email, the `high` event carries
`details.form_spam = { username, email }`. That is exactly what the
abuse-reporter's StopForumSpam destination needs, so Spam Watch is its
producer. Nothing changes about the reporter's rules: it reports only a source
the firewall actually banned, only with 2+ corroborating detectors and a
completed handshake, after its cooling-off, within its rate limits, and only if
`"stopforumspam"` is in your `[abuse-reporter] destinations`.

## The check endpoint (optional)

Access logs carry no request bodies, so content and identity signals need the
app's help. Set `check_listen = "127.0.0.1:8789"` (and `check_token`), then
POST each submission before accepting it:

```sh
curl -s -X POST http://127.0.0.1:8789/check \
  -H 'authorization: Bearer <check_token>' -H 'content-type: application/json' \
  -d '{"ip":"203.0.113.9","kind":"signup","username":"x","email":"x@example.com","body":"...","honeypot":false}'
# {"verdict":"allow|review|block","signals":["links","sfs_email"],"entitled":true}
```

Bodies over 64 KB are refused. Without a subscription it always answers
`allow`. By default a check does not count toward `burst` (the access log
already did); set `check_counts_submissions = true` if the app is not behind a
log ThreatCrush reads.

## Pricing: 2x our cost, by the hour

The rule: price at twice what it costs us to serve one subscriber, billed
hourly. The daemon module runs on the customer's machine and StopForumSpam is
free, so our cost is threatcrush.com itself.

Measured on 2026-11-30 on dev2, the box that serves threatcrush.com:

- dev2: AMD Ryzen 9 7950X (32 threads), 91 GiB RAM, 1.8 TB NVMe, about
  **$150/month** for a dedicated box of that class (estimate, rounded up for
  bandwidth and backups) = $150 / 730 h = **$0.2055/hour**.
- The threatcrush.com stack (Next.js app + 5 Supabase containers) uses
  **1.33 GiB of 91 GiB RAM = 1.46%** of the box, and about 4% of one thread
  (0.13% of the CPU). RAM is the binding share.
- Stack cost: $0.2055 x 1.46% = **$0.0030/hour**.
- Per-subscriber marginal work: one entitlement check per hour (about 20 ms of
  CPU and one indexed Postgres query) = 0.02 CPU-s x ($0.2055 / 32 threads /
  3600 s) = $0.00000004/hour. Negligible next to the stack.
- With today's handful of subscribers, one subscriber is charged the whole
  stack share: **cost = $0.0030/hour**.

**Price = 2 x $0.0030 = $0.006/hour**, about **$4.38/month** (730 h).

`module_subscriptions` stores periods in months (30 days), so hourly billing is
sold as **prepaid hours**: 720 hours (30 days) for **$4.32**, or 8,640 hours
(360 days) for **$51.84**. 720 hours is the minimum charge: on-chain network
fees would eat anything much smaller. The entitlement is re-checked every hour,
which is the billing unit; a renewal stacks on the running period.

## Subscribe

Spam Watch needs an active subscription for your ThreatCrush organization,
paid in crypto or PayPal through CoinPay: https://threatcrush.com/spam-watch.
Every hour the module checks `GET /api/v1/entitlements/spam-watch` with
`api_key` (a `tc_agent_` key) or the session `threatcrush login` saved; without
one it does nothing and raises one `info` alert. A failed check does not switch
off a subscription that has not ended.

## Configure

```toml
# /etc/threatcrush/threatcrushd.conf.d/spam-watch.conf
[modules.spam-watch]
sfs_min_confidence = 50
min_signals = 2
ignore_ips = ["198.51.100.10"]
```

See `config/example.conf.toml` for every option.
