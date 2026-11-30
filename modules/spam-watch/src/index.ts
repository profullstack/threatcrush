import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { isIP } from 'node:net';
import { homedir } from 'node:os';
import { join } from 'node:path';

import type { ModuleContext, ThreatCrushModule, ThreatEvent } from '@threatcrush/sdk';

import { type Assessment, countLinks, type Signal, SpamTracker, type Thresholds } from './detect.js';
import { type FetchLike, SfsClient } from './sfs.js';

export { countLinks, DEFAULT_THRESHOLDS, SpamTracker, subnetOf } from './detect.js';
export { md5, parseSfs, SfsClient } from './sfs.js';

/**
 * Spam Watch: catches form, signup and comment spammers, not just attackers.
 *
 * It reads the daemon's own web events (log-watcher tags signups
 * `details.account_flow = 'signup'` and comment/contact/guestbook/review/
 * newsletter/forum posts `details.form_flow`), scores each source address
 * (detect.ts), asks StopForumSpam about the ones that submit forms, and
 * optionally answers a local HTTP check endpoint an app can POST a submission
 * to before accepting it. One signal raises a `medium` review event; two
 * different signals raise a `high` event with a block remediation, which goes
 * through the daemon's normal auto-defence (verified crawlers spared, ban
 * ladder) and, once banned, the abuse-reporter's corroboration bar. When the
 * check endpoint saw the username and email, the event carries
 * `details.form_spam`, which is what the abuse-reporter's StopForumSpam
 * destination needs (only if the operator listed it in [abuse-reporter]).
 *
 * A paid module: it asks GET /api/v1/entitlements/spam-watch every hour (the
 * billing unit) and does nothing without an active subscription.
 */

export const MODULE = 'spam-watch';
export const BUY_URL = 'https://threatcrush.com/spam-watch';
const HOUR = 3600_000;

export interface Entitlement {
  active: boolean;
  until: string | null;
  reason?: string;
}

/** The key to ask with: the module's own `api_key`, else the CLI session. */
export function credentialFrom(config: Record<string, unknown>, home = homedir()): string | null {
  if (typeof config.api_key === 'string' && config.api_key.trim()) return config.api_key.trim();
  try {
    const cli = JSON.parse(readFileSync(join(home, '.threatcrush', 'config.json'), 'utf-8')) as { token?: string };
    return cli.token || null;
  } catch {
    return null;
  }
}

export async function checkEntitlement(
  apiUrl: string,
  key: string | null,
  fetchImpl: FetchLike = (u, i) => fetch(u, i),
): Promise<Entitlement> {
  if (!key) return { active: false, until: null, reason: 'no api_key and no `threatcrush login` session' };
  try {
    const res = await fetchImpl(`${apiUrl.replace(/\/$/, '')}/api/v1/entitlements/${MODULE}`, {
      headers: { authorization: `Bearer ${key}` },
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) return { active: false, until: null, reason: `entitlement check answered ${res.status}` };
    const body = (await res.json()) as { active?: boolean; until?: string | null };
    return { active: body.active === true, until: body.until ?? null };
  } catch (err) {
    return { active: false, until: null, reason: `entitlement check failed: ${String((err as Error).message ?? err)}` };
  }
}

const SIGNAL_TEXT: Record<Signal, string> = {
  burst: 'burst of form submissions',
  subnet: 'many signups from its /24',
  links: 'link-stuffed submission',
  honeypot: 'honeypot field filled',
  sfs_ip: 'address listed on StopForumSpam',
  sfs_email: 'email listed on StopForumSpam',
  sfs_username: 'username listed on StopForumSpam',
};

export interface Identity {
  username?: string;
  email?: string;
}

/** The event for an assessment: `medium` review, or `high` with a block remediation. */
export function toThreatEvent(a: Assessment, opts: { kind?: string; identity?: Identity; block: boolean }, now = new Date()): ThreatEvent {
  const block = a.verdict === 'block';
  const why = a.signals.map((s) => SIGNAL_TEXT[s]).join(' + ');
  const id = opts.identity;
  return {
    timestamp: now,
    module: MODULE,
    category: 'web',
    severity: block ? 'high' : 'medium',
    message: `${block ? 'Spammer' : 'Possible spammer'} ${a.ip}: ${why}`,
    source_ip: a.ip,
    details: {
      rule_id: block ? 'spam-watch-block' : 'spam-watch-review',
      verdict: a.verdict,
      signals: a.signals,
      ...(opts.kind ? { kind: opts.kind } : {}),
      ...(id?.username && id.email ? { form_spam: { username: id.username, email: id.email } } : {}),
      remediation: {
        action: block && opts.block ? 'block' : 'alert',
        description: block
          ? 'Ban the source; delete or hold the accounts, comments and messages it created in the window'
          : 'One signal only, so nothing was banned; hold its submissions for moderation',
      },
    },
  };
}

export interface CheckRequest {
  ip?: unknown;
  kind?: unknown;
  username?: unknown;
  email?: unknown;
  body?: unknown;
  text?: unknown;
  honeypot?: unknown;
}

export interface CheckResponse {
  verdict: Assessment['verdict'];
  signals: Signal[];
  entitled: boolean;
}

const str = (v: unknown, d: string) => (typeof v === 'string' && v.trim() ? v.trim() : d);
const num = (v: unknown, d: number) => (typeof v === 'number' && Number.isFinite(v) ? v : d);
const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim() !== '') : []);

function thresholdsFrom(c: Record<string, unknown>): Partial<Thresholds> {
  const t: Partial<Thresholds> = {};
  const map: Array<[keyof Thresholds, string]> = [
    ['burstThreshold', 'burst_threshold'],
    ['burstWindowSeconds', 'burst_window_seconds'],
    ['subnetThreshold', 'subnet_threshold'],
    ['subnetWindowSeconds', 'subnet_window_seconds'],
    ['subnetMinIps', 'subnet_min_ips'],
    ['linkThreshold', 'link_threshold'],
    ['minSignals', 'min_signals'],
    ['signalTtlSeconds', 'signal_ttl_seconds'],
  ];
  for (const [k, ck] of map) if (typeof c[ck] === 'number' && Number.isFinite(c[ck])) t[k] = c[ck] as number;
  return t;
}

/** What a log-watcher event says was submitted, or null when it is not a form. */
export function submissionKind(event: ThreatEvent): string | null {
  if (event.module !== 'log-watcher' || !event.source_ip) return null;
  if (event.details?.account_flow === 'signup') return 'signup';
  const f = event.details?.form_flow;
  return typeof f === 'string' ? f : null;
}

export default class SpamWatchModule implements ThreatCrushModule {
  name = MODULE;
  version = '0.1.0';
  description = 'Catches signup, comment and contact-form spammers from access logs and StopForumSpam';

  private context!: ModuleContext;
  private tracker!: SpamTracker;
  private sfs!: SfsClient;
  private timer: NodeJS.Timeout | null = null;
  private server: Server | null = null;
  private entitled = false;
  private entitledUntil = 0;
  private warnedUnpaid = false;
  private lastEmit = new Map<string, { verdict: string; at: number; signals: string }>();
  private identities = new Map<string, Identity & { at: number }>();
  private ignore = new Set<string>();
  /** Tests inject a clock and fetch. */
  now: () => number = () => Date.now();
  fetchImpl: FetchLike = (u, i) => fetch(u, i);

  async init(context: ModuleContext): Promise<void> {
    this.context = context;
    const c = context.config;
    this.tracker = new SpamTracker(thresholdsFrom(c));
    this.sfs = new SfsClient({ fetchImpl: (u, i) => this.fetchImpl(u, i), now: () => this.now() });
    this.ignore = new Set(strs(c.ignore_ips));
  }

  async start(): Promise<void> {
    await this.refreshEntitlement();
    this.timer = setInterval(() => {
      void this.refreshEntitlement();
      this.sweep();
    }, HOUR);
    this.timer.unref?.();
    const listen = str(this.context.config.check_listen, '');
    if (listen) this.listen(listen);
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await new Promise<void>((resolve) => (this.server ? this.server.close(() => resolve()) : resolve()));
    this.server = null;
  }

  get active(): boolean {
    return this.entitled;
  }

  /** Ask threatcrush.com whether this org may run spam-watch. Public for tests. */
  async refreshEntitlement(): Promise<void> {
    const c = this.context.config;
    const ent = await checkEntitlement(str(c.api_url, 'https://threatcrush.com'), credentialFrom(c), this.fetchImpl);
    // A network blip does not switch off a subscription that has not ended.
    if (!ent.active && ent.reason?.startsWith('entitlement check failed') && this.entitledUntil > this.now()) return;
    this.entitled = ent.active;
    this.entitledUntil = ent.active && ent.until ? Date.parse(ent.until) : 0;
    if (ent.active) {
      this.warnedUnpaid = false;
      return;
    }
    this.context.logger.warn('[%s] not entitled (%s); see %s', this.name, ent.reason ?? 'no active subscription', BUY_URL);
    if (!this.warnedUnpaid) {
      this.warnedUnpaid = true;
      this.context.alert({
        title: 'Spam Watch needs a subscription',
        body: `Spam Watch is a paid module and this daemon's org has no active subscription (${ent.reason ?? 'none found'}). ${BUY_URL}`,
        severity: 'info',
      });
    }
  }

  private ignored(ip: string): boolean {
    return this.ignore.has(ip) || ip === '127.0.0.1' || ip === '::1' || isIP(ip) === 0;
  }

  async onEvent(event: ThreatEvent): Promise<void> {
    if (!this.entitled) return;
    const kind = submissionKind(event);
    if (!kind) return;
    const ip = event.source_ip!;
    if (this.ignored(ip)) return;
    const at = this.now();
    const firstSeen = this.tracker.submissions(ip, at) === 0;
    for (const changed of this.tracker.record({ ip, kind, at })) this.evaluate(changed, kind);
    if (firstSeen && this.context.config.sfs !== false) await this.lookupSfs(ip, {}, kind);
  }

  /** Ask SFS about an address (and identity), add what it lists. */
  private async lookupSfs(ip: string, id: Identity, kind: string): Promise<void> {
    const c = this.context.config;
    const minConf = num(c.sfs_min_confidence, 50);
    const minUserConf = num(c.sfs_username_min_confidence, 90);
    const r = await this.sfs.lookup({ ip, email: id.email, username: id.username });
    const at = this.now();
    let changed = false;
    if (r.ip?.appears && r.ip.confidence >= minConf) changed = this.tracker.add(ip, 'sfs_ip', at) || changed;
    if (r.email?.appears && r.email.confidence >= minConf) changed = this.tracker.add(ip, 'sfs_email', at) || changed;
    if (r.username?.appears && r.username.confidence >= minUserConf) changed = this.tracker.add(ip, 'sfs_username', at) || changed;
    if (changed) this.evaluate(ip, kind);
  }

  /** Emit when the verdict or its signals changed, at most once per cooldown otherwise. */
  private evaluate(ip: string, kind?: string): Assessment {
    const at = this.now();
    const a = this.tracker.assess(ip, at);
    if (a.verdict === 'allow') return a;
    const key = a.signals.join(',');
    const last = this.lastEmit.get(ip);
    const cooldown = num(this.context.config.cooldown_seconds, 1800) * 1000;
    if (last && last.verdict === a.verdict && last.signals === key && at - last.at < cooldown) return a;
    if (last && last.verdict === 'block' && a.verdict === 'review' && at - last.at < cooldown) return a;
    this.lastEmit.set(ip, { verdict: a.verdict, at, signals: key });
    const identity = this.identities.get(ip);
    this.context.emit(
      toThreatEvent(a, { kind, identity, block: this.context.config.block !== false }, new Date(at)),
    );
    return a;
  }

  /** The check endpoint's logic, without HTTP. Public for tests and in-process callers. */
  async check(req: CheckRequest): Promise<CheckResponse> {
    const ip = typeof req.ip === 'string' ? req.ip.trim() : '';
    if (!this.entitled || !ip || this.ignored(ip)) return { verdict: 'allow', signals: [], entitled: this.entitled };
    const c = this.context.config;
    const at = this.now();
    const kind = str(req.kind, 'form').slice(0, 32);
    const id: Identity = {
      ...(typeof req.username === 'string' && req.username.trim() ? { username: req.username.trim().slice(0, 255) } : {}),
      ...(typeof req.email === 'string' && req.email.includes('@') ? { email: req.email.trim().slice(0, 254) } : {}),
    };
    if (id.username || id.email) this.identities.set(ip, { ...id, at });
    const text = [req.body, req.text].filter((x): x is string => typeof x === 'string').join('\n');
    if (countLinks(text) >= this.tracker.t.linkThreshold) this.tracker.add(ip, 'links', at);
    if (req.honeypot === true) this.tracker.add(ip, 'honeypot', at);
    if (c.check_counts_submissions === true) this.tracker.record({ ip, kind, at });
    if (c.sfs !== false) await this.lookupSfs(ip, id, kind);
    const a = this.evaluate(ip, kind);
    return { verdict: a.verdict, signals: a.signals, entitled: true };
  }

  private sweep(): void {
    const at = this.now();
    this.tracker.sweep(at);
    const ttl = this.tracker.t.signalTtlSeconds * 1000;
    for (const [ip, id] of this.identities) if (at - id.at > ttl) this.identities.delete(ip);
    for (const [ip, e] of this.lastEmit) if (at - e.at > ttl) this.lastEmit.delete(ip);
  }

  /** Serve POST /check (JSON) on host:port; loopback unless the operator says otherwise. */
  listen(spec: string): Server {
    const m = /^(.*):(\d+)$/.exec(spec);
    const host = m ? m[1].replace(/^\[|\]$/g, '') || '127.0.0.1' : '127.0.0.1';
    const port = Number(m ? m[2] : spec);
    const token = str(this.context.config.check_token, '');
    this.server = createServer((req, res) => void this.handle(req, res, token));
    this.server.on('error', (err) => this.context.logger.error('[%s] check endpoint: %s', this.name, String(err)));
    this.server.listen(port, host, () => this.context.logger.info('[%s] check endpoint on %s:%d', this.name, host, port));
    return this.server;
  }

  private async handle(req: IncomingMessage, res: ServerResponse, token: string): Promise<void> {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (req.method === 'GET' && req.url === '/health') return send(200, { ok: true, entitled: this.entitled });
    if (req.method !== 'POST' || req.url !== '/check') return send(404, { error: 'POST /check' });
    if (token && req.headers.authorization !== `Bearer ${token}`) return send(401, { error: 'bad token' });
    let size = 0;
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      size += (chunk as Buffer).length;
      if (size > 65_536) return send(413, { error: 'body over 64 KB' });
      chunks.push(chunk as Buffer);
    }
    let body: CheckRequest;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString('utf-8')) as CheckRequest;
    } catch {
      return send(400, { error: 'send JSON: { ip, kind?, username?, email?, body?, honeypot? }' });
    }
    return send(200, await this.check(body));
  }
}
