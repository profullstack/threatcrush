/**
 * The spam-watch scorer: pure, clock injected, no I/O.
 *
 * Each source address collects SIGNALS, each with an expiry:
 *
 *   burst          many form submissions (signup, comment, contact, ...) from it
 *   subnet         many signups from its /24 (IPv6: /48), from several addresses
 *   links          a submission stuffed with links (needs the check endpoint)
 *   honeypot       the app says a hidden honeypot field was filled
 *   sfs_ip         StopForumSpam lists the address
 *   sfs_email      StopForumSpam lists the email it submitted
 *   sfs_username   StopForumSpam lists the username it submitted (confident only)
 *
 * The verdict is `review` with one signal and `block` with `min_signals`
 * (default 2) DIFFERENT ones. Nothing is banned on a single signal, however
 * loud: a busy office NAT can burst, a shared IP can be on SFS, a real comment
 * can carry links.
 */

export type Signal = 'burst' | 'subnet' | 'links' | 'honeypot' | 'sfs_ip' | 'sfs_email' | 'sfs_username';
export type Verdict = 'allow' | 'review' | 'block';

export interface Thresholds {
  /** Form submissions from one address inside burst_window_seconds. */
  burstThreshold: number;
  burstWindowSeconds: number;
  /** Signups from one /24 (or /48) inside subnet_window_seconds ... */
  subnetThreshold: number;
  subnetWindowSeconds: number;
  /** ... from at least this many distinct addresses. */
  subnetMinIps: number;
  /** Links in one submission that make it link-stuffed. */
  linkThreshold: number;
  /** Distinct signals needed for `block`. Never below 2. */
  minSignals: number;
  /** How long a signal counts toward a verdict. */
  signalTtlSeconds: number;
}

export const DEFAULT_THRESHOLDS: Thresholds = {
  burstThreshold: 10,
  burstWindowSeconds: 600,
  subnetThreshold: 10,
  subnetWindowSeconds: 3600,
  subnetMinIps: 3,
  linkThreshold: 3,
  minSignals: 2,
  signalTtlSeconds: 3600,
};

export interface Submission {
  ip: string;
  /** signup, comment, contact, guestbook, review, newsletter, post, form */
  kind: string;
  at: number;
}

export interface Assessment {
  ip: string;
  verdict: Verdict;
  signals: Signal[];
}

/** The /24 of an IPv4 address, the /48 of an IPv6 one. */
export function subnetOf(ip: string): string {
  if (ip.includes(':')) {
    const parts = expandV6(ip);
    return parts ? `${parts.slice(0, 3).join(':')}::/48` : ip;
  }
  const o = ip.split('.');
  return o.length === 4 ? `${o[0]}.${o[1]}.${o[2]}.0/24` : ip;
}

function expandV6(ip: string): string[] | null {
  const [head, tail] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined && tail !== '' ? tail.split(':') : [];
  if (ip.includes('::')) {
    const fill = 8 - h.length - t.length;
    if (fill < 0) return null;
    return [...h, ...Array(fill).fill('0'), ...t].map((x) => x.toLowerCase().replace(/^0+(?=.)/, ''));
  }
  return h.length === 8 ? h.map((x) => x.toLowerCase().replace(/^0+(?=.)/, '')) : null;
}

const LINK_RE = /\bhttps?:\/\/|\bwww\.[a-z0-9-]+\.[a-z]{2,}|\[url[=\]]|<a\s[^>]{0,200}href\s*=/gi;

/** How many links a submission's text carries (URLs, bare www., BBCode [url], HTML anchors). */
export function countLinks(text: string): number {
  if (!text) return 0;
  // Bounded: a 64 KB body is all the check endpoint accepts.
  return (text.slice(0, 65_536).match(LINK_RE) ?? []).length;
}

export class SpamTracker {
  private perIp = new Map<string, number[]>();
  private perNet = new Map<string, Array<{ at: number; ip: string }>>();
  private signals = new Map<string, Map<Signal, number>>();
  readonly t: Thresholds;

  constructor(thresholds: Partial<Thresholds> = {}) {
    const t = { ...DEFAULT_THRESHOLDS, ...thresholds };
    t.minSignals = Math.max(2, Math.floor(t.minSignals));
    this.t = t;
  }

  /**
   * Count one submission. Returns the addresses to re-assess: the submitter
   * while it is over the burst line, and every member of a subnet over its
   * line. The caller de-duplicates what it reports.
   */
  record(s: Submission): string[] {
    const changed: string[] = [];
    const burstFrom = s.at - this.t.burstWindowSeconds * 1000;
    const times = (this.perIp.get(s.ip) ?? []).filter((x) => x > burstFrom);
    times.push(s.at);
    this.perIp.set(s.ip, times);
    if (times.length >= this.t.burstThreshold) {
      this.add(s.ip, 'burst', s.at);
      changed.push(s.ip);
    }

    if (s.kind === 'signup') {
      const net = subnetOf(s.ip);
      const netFrom = s.at - this.t.subnetWindowSeconds * 1000;
      const hits = (this.perNet.get(net) ?? []).filter((x) => x.at > netFrom);
      hits.push({ at: s.at, ip: s.ip });
      this.perNet.set(net, hits);
      const ips = new Set(hits.map((h) => h.ip));
      if (hits.length >= this.t.subnetThreshold && ips.size >= this.t.subnetMinIps) {
        for (const ip of ips) {
          this.add(ip, 'subnet', s.at);
          if (!changed.includes(ip)) changed.push(ip);
        }
      }
    }
    return changed;
  }

  /** Add a signal from outside (SFS, links, honeypot). True when it is new. */
  add(ip: string, signal: Signal, at: number): boolean {
    let m = this.signals.get(ip);
    if (!m) {
      m = new Map();
      this.signals.set(ip, m);
    }
    const until = at + this.t.signalTtlSeconds * 1000;
    const had = (m.get(signal) ?? 0) > at;
    m.set(signal, Math.max(until, m.get(signal) ?? 0));
    return !had;
  }

  assess(ip: string, at: number): Assessment {
    const m = this.signals.get(ip);
    const signals = m ? ([...m].filter(([, until]) => until > at).map(([s]) => s).sort() as Signal[]) : [];
    const verdict: Verdict = signals.length >= this.t.minSignals ? 'block' : signals.length > 0 ? 'review' : 'allow';
    return { ip, verdict, signals };
  }

  /** Has this address been seen submitting forms recently (worth an SFS lookup)? */
  submissions(ip: string, at: number): number {
    const from = at - this.t.burstWindowSeconds * 1000;
    return (this.perIp.get(ip) ?? []).filter((x) => x > from).length;
  }

  /** Drop everything that expired; returns how many keys were removed. */
  sweep(at: number): number {
    let n = 0;
    const burstFrom = at - this.t.burstWindowSeconds * 1000;
    for (const [ip, times] of this.perIp) {
      const keep = times.filter((x) => x > burstFrom);
      if (keep.length) this.perIp.set(ip, keep);
      else (this.perIp.delete(ip), n++);
    }
    const netFrom = at - this.t.subnetWindowSeconds * 1000;
    for (const [net, hits] of this.perNet) {
      const keep = hits.filter((x) => x.at > netFrom);
      if (keep.length) this.perNet.set(net, keep);
      else (this.perNet.delete(net), n++);
    }
    for (const [ip, m] of this.signals) {
      for (const [s, until] of m) if (until <= at) m.delete(s);
      if (!m.size) (this.signals.delete(ip), n++);
    }
    return n;
  }

  get size(): number {
    return this.perIp.size + this.perNet.size + this.signals.size;
  }
}
