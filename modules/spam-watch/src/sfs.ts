import { createHash } from 'node:crypto';

/**
 * StopForumSpam lookups (https://www.stopforumspam.com/usage): free, no key.
 *
 * Only addresses already seen submitting a form are looked up, never every
 * visitor, and each answer is cached (6 h by default). Emails are sent as an
 * MD5 hash (`emailhash`), never in clear. A hit counts only at or above the
 * configured confidence: SFS lists shared and dynamic addresses too, and its
 * `confidence` (0-100) is how sure it is the entry is still a spammer.
 */

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export interface SfsQuery {
  ip?: string;
  email?: string;
  username?: string;
}

export interface SfsField {
  appears: boolean;
  confidence: number;
  frequency: number;
}

export interface SfsResult {
  ip?: SfsField;
  email?: SfsField;
  username?: SfsField;
}

export const SFS_API = 'https://api.stopforumspam.org/api';

export function md5(s: string): string {
  return createHash('md5').update(s.trim().toLowerCase()).digest('hex');
}

function field(raw: unknown): SfsField | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const r = raw as Record<string, unknown>;
  return {
    appears: Number(r.appears) > 0,
    confidence: Number(r.confidence) || 0,
    frequency: Number(r.frequency) || 0,
  };
}

/** Parse SFS's JSON answer. Anything malformed is "not listed". */
export function parseSfs(body: unknown): SfsResult {
  if (!body || typeof body !== 'object' || (body as { success?: unknown }).success !== 1) return {};
  const b = body as Record<string, unknown>;
  return {
    ...(b.ip ? { ip: field(b.ip) } : {}),
    ...(b.emailhash ? { email: field(b.emailhash) } : b.email ? { email: field(b.email) } : {}),
    ...(b.username ? { username: field(b.username) } : {}),
  };
}

export class SfsClient {
  private cache = new Map<string, { at: number; value: SfsField | undefined }>();

  constructor(
    private opts: {
      api?: string;
      ttlMs?: number;
      timeoutMs?: number;
      maxEntries?: number;
      fetchImpl?: FetchLike;
      now?: () => number;
    } = {},
  ) {}

  private get now() {
    return this.opts.now ? this.opts.now() : Date.now();
  }

  private cached(key: string): { hit: boolean; value?: SfsField } {
    const c = this.cache.get(key);
    if (!c || this.now - c.at > (this.opts.ttlMs ?? 6 * 3600_000)) return { hit: false };
    return { hit: true, value: c.value };
  }

  private put(key: string, value: SfsField | undefined) {
    const max = this.opts.maxEntries ?? 20_000;
    if (this.cache.size >= max) {
      const first = this.cache.keys().next().value;
      if (first !== undefined) this.cache.delete(first);
    }
    this.cache.set(key, { at: this.now, value });
  }

  /** Look up what is not cached; one request for every field asked. */
  async lookup(q: SfsQuery): Promise<SfsResult> {
    const out: SfsResult = {};
    const params = new URLSearchParams({ json: '' });
    const ask: Array<['ip' | 'email' | 'username', string]> = [];
    if (q.ip) ask.push(['ip', `ip:${q.ip}`]);
    if (q.email) ask.push(['email', `e:${md5(q.email)}`]);
    if (q.username) ask.push(['username', `u:${q.username.trim().toLowerCase()}`]);
    const missing: typeof ask = [];
    for (const [k, key] of ask) {
      const c = this.cached(key);
      if (c.hit) {
        if (c.value) out[k] = c.value;
      } else missing.push([k, key]);
    }
    if (!missing.length) return out;
    for (const [k] of missing) {
      if (k === 'ip') params.set('ip', q.ip!);
      if (k === 'email') params.set('emailhash', md5(q.email!));
      if (k === 'username') params.set('username', q.username!.trim());
    }
    const fetchImpl = this.opts.fetchImpl ?? ((u, i) => fetch(u, i));
    try {
      const res = await fetchImpl(`${this.opts.api ?? SFS_API}?${params}`, {
        headers: { 'user-agent': 'threatcrush-spam-watch/0.1 (+https://threatcrush.com/spam-watch)' },
        signal: AbortSignal.timeout(this.opts.timeoutMs ?? 5000),
      });
      if (!res.ok) return out;
      const parsed = parseSfs(await res.json());
      for (const [k, key] of missing) {
        this.put(key, parsed[k]);
        if (parsed[k]) out[k] = parsed[k];
      }
    } catch {
      /* SFS down or slow: no signal, never a verdict */
    }
    return out;
  }
}
