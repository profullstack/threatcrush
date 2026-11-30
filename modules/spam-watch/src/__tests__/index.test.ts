import { describe, expect, it } from 'vitest';

import type { ModuleContext, ThreatEvent } from '@threatcrush/sdk';

import SpamWatchModule, {
  checkEntitlement,
  countLinks,
  md5,
  parseSfs,
  SfsClient,
  SpamTracker,
  subnetOf,
  submissionKind,
  toThreatEvent,
} from '../index.js';

const T0 = Date.parse('2026-11-30T12:00:00Z');

describe('subnetOf', () => {
  it('groups v4 by /24 and v6 by /48', () => {
    expect(subnetOf('198.51.100.77')).toBe('198.51.100.0/24');
    expect(subnetOf('2a0e:97c0:3ea:b8::1')).toBe('2a0e:97c0:3ea::/48');
    expect(subnetOf('2001:db8::1')).toBe('2001:db8:0::/48');
  });
});

describe('countLinks', () => {
  it('counts URLs, bare www, BBCode and anchors', () => {
    expect(countLinks('hi, great post')).toBe(0);
    expect(countLinks('see https://a.example and http://b.example, www.c-shop.biz [url=x]y[/url] <a href="z">')).toBe(5);
  });
  it('stays fast on hostile input', () => {
    const t = Date.now();
    countLinks('<a '.repeat(30_000));
    expect(Date.now() - t).toBeLessThan(1000);
  });
});

describe('SpamTracker', () => {
  it('never blocks on one signal, however loud', () => {
    const t = new SpamTracker();
    for (let i = 0; i < 50; i++) t.record({ ip: '203.0.113.5', kind: 'comment', at: T0 + i });
    expect(t.assess('203.0.113.5', T0 + 100)).toEqual({ ip: '203.0.113.5', verdict: 'review', signals: ['burst'] });
  });

  it('blocks on two different signals', () => {
    const t = new SpamTracker();
    for (let i = 0; i < 10; i++) t.record({ ip: '203.0.113.5', kind: 'comment', at: T0 + i });
    t.add('203.0.113.5', 'sfs_ip', T0 + 20);
    expect(t.assess('203.0.113.5', T0 + 30).verdict).toBe('block');
  });

  it('clamps min_signals to 2', () => {
    expect(new SpamTracker({ minSignals: 1 }).t.minSignals).toBe(2);
  });

  it('flags every address of a /24 making many accounts, not one address with a few', () => {
    const t = new SpamTracker();
    const changed = new Set<string>();
    for (let i = 0; i < 10; i++) for (const ip of t.record({ ip: `198.51.100.${10 + (i % 4)}`, kind: 'signup', at: T0 + i * 1000 })) changed.add(ip);
    expect([...changed].sort()).toEqual(['198.51.100.10', '198.51.100.11', '198.51.100.12', '198.51.100.13']);
    expect(t.assess('198.51.100.10', T0 + 20_000).signals).toEqual(['subnet']);

    const solo = new SpamTracker();
    for (let i = 0; i < 9; i++) solo.record({ ip: '192.0.2.4', kind: 'signup', at: T0 + i * 1000 });
    expect(solo.assess('192.0.2.4', T0 + 20_000).verdict).toBe('allow');
  });

  it('forgets signals after their ttl', () => {
    const t = new SpamTracker({ signalTtlSeconds: 60 });
    t.add('203.0.113.5', 'links', T0);
    t.add('203.0.113.5', 'sfs_ip', T0);
    expect(t.assess('203.0.113.5', T0 + 61_000).verdict).toBe('allow');
    expect(t.sweep(T0 + 61_000)).toBeGreaterThan(0);
    expect(t.size).toBe(0);
  });
});

describe('StopForumSpam', () => {
  it('parses an answer and hashes emails', () => {
    expect(
      parseSfs({ success: 1, ip: { appears: 1, confidence: 87.5, frequency: 12 }, emailhash: { appears: 0, frequency: 0 } }),
    ).toEqual({ ip: { appears: true, confidence: 87.5, frequency: 12 }, email: { appears: false, confidence: 0, frequency: 0 } });
    expect(parseSfs({ success: 0, error: 'x' })).toEqual({});
    expect(md5(' Bob@Example.com ')).toBe(md5('bob@example.com'));
  });

  it('sends the email as a hash, never in clear, and caches answers', async () => {
    const asked: string[] = [];
    const client = new SfsClient({
      fetchImpl: async (url) => {
        asked.push(url);
        return Response.json({ success: 1, ip: { appears: 1, confidence: 90, frequency: 3 }, emailhash: { appears: 1, confidence: 60, frequency: 2 } });
      },
    });
    const r = await client.lookup({ ip: '203.0.113.5', email: 'spam@example.com' });
    expect(r.ip?.appears).toBe(true);
    expect(asked[0]).toContain(`emailhash=${md5('spam@example.com')}`);
    expect(asked[0]).not.toContain('spam%40example.com');
    await client.lookup({ ip: '203.0.113.5', email: 'spam@example.com' });
    expect(asked).toHaveLength(1);
  });

  it('is no signal when SFS is down', async () => {
    const client = new SfsClient({ fetchImpl: async () => { throw new Error('ECONNRESET'); } });
    expect(await client.lookup({ ip: '203.0.113.5' })).toEqual({});
  });
});

describe('toThreatEvent', () => {
  it('a block is high with a block remediation and carries the SFS identity', () => {
    const e = toThreatEvent(
      { ip: '203.0.113.5', verdict: 'block', signals: ['links', 'sfs_email'] },
      { kind: 'signup', identity: { username: 'cheapbags', email: 'x@spam.example' }, block: true },
    );
    expect(e.severity).toBe('high');
    expect(e.details?.remediation).toMatchObject({ action: 'block' });
    expect(e.details?.form_spam).toEqual({ username: 'cheapbags', email: 'x@spam.example' });
    expect(e.details?.rule_id).toBe('spam-watch-block');
  });

  it('a review only alerts, and block=false never bans', () => {
    expect(toThreatEvent({ ip: '203.0.113.5', verdict: 'review', signals: ['burst'] }, { block: true }).details?.remediation)
      .toMatchObject({ action: 'alert' });
    expect(toThreatEvent({ ip: '203.0.113.5', verdict: 'block', signals: ['burst', 'sfs_ip'] }, { block: false }).details?.remediation)
      .toMatchObject({ action: 'alert' });
  });
});

describe('submissionKind', () => {
  const ev = (details: Record<string, unknown>, module = 'log-watcher'): ThreatEvent => ({
    timestamp: new Date(), module, category: 'web', severity: 'low', message: 'x', source_ip: '203.0.113.5', details,
  });
  it('reads signups and form posts from log-watcher only', () => {
    expect(submissionKind(ev({ account_flow: 'signup' }))).toBe('signup');
    expect(submissionKind(ev({ form_flow: 'comment' }))).toBe('comment');
    expect(submissionKind(ev({ account_flow: 'recovery' }))).toBeNull();
    expect(submissionKind(ev({ form_flow: 'comment' }, 'spam-watch'))).toBeNull();
  });
});

describe('checkEntitlement', () => {
  it('asks the spam-watch entitlement with the key', async () => {
    let seen = '';
    const ent = await checkEntitlement('https://threatcrush.example/', 'tc_agent_x', async (url, init) => {
      seen = `${url} ${(init?.headers as Record<string, string>).authorization}`;
      return Response.json({ active: true, until: '2126-01-01T00:00:00Z' });
    });
    expect(seen).toBe('https://threatcrush.example/api/v1/entitlements/spam-watch Bearer tc_agent_x');
    expect(ent.active).toBe(true);
  });
  it('is inactive with no credential', async () => {
    expect((await checkEntitlement('https://x', null)).active).toBe(false);
  });
});

/** A module wired to a fake daemon. */
async function harness(opts: { entitled?: boolean; sfsIp?: number; config?: Record<string, unknown> } = {}) {
  const emitted: ThreatEvent[] = [];
  const alerts: unknown[] = [];
  const mod = new SpamWatchModule();
  let clock = T0;
  mod.now = () => clock;
  mod.fetchImpl = async (url) => {
    if (url.includes('/entitlements/')) return Response.json({ active: opts.entitled !== false, until: '2126-01-01T00:00:00Z' });
    const listed = opts.sfsIp ?? 0;
    return Response.json({
      success: 1,
      ip: { appears: listed > 0 ? 1 : 0, confidence: listed, frequency: listed > 0 ? 9 : 0 },
      emailhash: { appears: 1, confidence: 75, frequency: 4 },
      username: { appears: 1, confidence: 40, frequency: 1 },
    });
  };
  const ctx: ModuleContext = {
    config: { api_key: 'tc_agent_test', ...opts.config },
    logger: { debug() {}, info() {}, warn() {}, error() {} },
    emit: (e) => emitted.push(e),
    subscribe: () => {},
    alert: (a) => alerts.push(a),
    getState: () => undefined,
    setState: () => {},
  };
  await mod.init(ctx);
  await mod.refreshEntitlement();
  const post = (ip: string, details: Record<string, unknown>) =>
    mod.onEvent({ timestamp: new Date(clock), module: 'log-watcher', category: 'web', severity: 'low', message: 'Form', source_ip: ip, details });
  return { mod, emitted, alerts, post, tick: (ms: number) => (clock += ms) };
}

describe('SpamWatchModule', () => {
  it('does nothing without a subscription and says so once', async () => {
    const h = await harness({ entitled: false });
    for (let i = 0; i < 20; i++) await h.post('203.0.113.5', { form_flow: 'comment' });
    expect(h.emitted).toHaveLength(0);
    expect(h.alerts).toHaveLength(1);
    expect(await h.mod.check({ ip: '203.0.113.5', body: 'http://a http://b http://c' })).toEqual({ verdict: 'allow', signals: [], entitled: false });
  });

  it('a comment burst alone is a review, not a ban', async () => {
    const h = await harness();
    for (let i = 0; i < 12; i++) await h.post('203.0.113.5', { form_flow: 'comment' });
    expect(h.emitted.map((e) => e.severity)).toEqual(['medium']);
    expect(h.emitted[0].details?.remediation).toMatchObject({ action: 'alert' });
  });

  it('a burst from an address StopForumSpam lists is banned', async () => {
    const h = await harness({ sfsIp: 90 });
    for (let i = 0; i < 10; i++) await h.post('203.0.113.5', { account_flow: 'signup' });
    const last = h.emitted.at(-1)!;
    expect(last.severity).toBe('high');
    expect(last.details?.signals).toEqual(['burst', 'sfs_ip']);
    expect(last.details?.remediation).toMatchObject({ action: 'block' });
  });

  it('ignores a low-confidence SFS listing', async () => {
    const h = await harness({ sfsIp: 10 });
    for (let i = 0; i < 10; i++) await h.post('203.0.113.5', { form_flow: 'contact' });
    expect(h.emitted.every((e) => e.severity === 'medium')).toBe(true);
  });

  it('the check endpoint: link-stuffed + listed email blocks, and names the identity for SFS reporting', async () => {
    const h = await harness();
    const r = await h.mod.check({
      ip: '203.0.113.9',
      kind: 'signup',
      username: 'cheapbags',
      email: 'bags@spam.example',
      body: 'buy https://a.example https://b.example [url=https://c.example]c[/url]',
    });
    expect(r).toEqual({ verdict: 'block', signals: ['links', 'sfs_email'], entitled: true });
    const e = h.emitted.at(-1)!;
    expect(e.details?.form_spam).toEqual({ username: 'cheapbags', email: 'bags@spam.example' });
    // username confidence 40 is under 90: not a signal.
    expect(e.details?.signals).not.toContain('sfs_username');
  });

  it('a clean submission is allowed and emits nothing', async () => {
    const h = await harness();
    const mod = h.mod;
    // No SFS hit for this one.
    mod.fetchImpl = async () => Response.json({ success: 1, ip: { appears: 0 }, emailhash: { appears: 0 } });
    expect(await mod.check({ ip: '192.0.2.44', email: 'reader@example.com', body: 'Thanks, see https://my.blog' }))
      .toEqual({ verdict: 'allow', signals: [], entitled: true });
    expect(h.emitted).toHaveLength(0);
  });

  it('does not repeat the same verdict inside the cooldown', async () => {
    const h = await harness();
    for (let i = 0; i < 30; i++) await h.post('203.0.113.5', { form_flow: 'comment' });
    expect(h.emitted).toHaveLength(1);
    h.tick(31 * 60_000);
    for (let i = 0; i < 10; i++) await h.post('203.0.113.5', { form_flow: 'comment' });
    expect(h.emitted).toHaveLength(2);
  });

  it('serves POST /check over HTTP with a token', async () => {
    const h = await harness({ config: { check_token: 'sekrit' } });
    const server = h.mod.listen('127.0.0.1:0');
    await new Promise((r) => server.once('listening', r));
    const port = (server.address() as { port: number }).port;
    const url = `http://127.0.0.1:${port}/check`;
    expect((await fetch(url, { method: 'POST', body: '{}' })).status).toBe(401);
    const ok = await fetch(url, {
      method: 'POST',
      headers: { authorization: 'Bearer sekrit' },
      body: JSON.stringify({ ip: '203.0.113.9', honeypot: true }),
    });
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { signals: string[] }).signals).toContain('honeypot');
    await h.mod.stop();
  });
});
