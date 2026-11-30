import { describe, it, expect, vi } from 'vitest';
import type { EventBus } from '../event-bus.js';
import type { FirewallAdapter } from '../firewall/adapters.js';
import type { ThreatEvent } from '../../types/events.js';
import { DEFAULT_RULES } from '../rules/default-rules.js';
import { RuleEngine } from '../rules/engine.js';
import { forgeArchiveRepo, isForgeArchiveRequest } from '../../core/forge-archive.js';
import { classifyFormFlow } from '../../core/form-flow.js';
import { crawlerVerifier, type Resolver } from '../firewall/crawlers.js';

vi.mock('../../core/state.js', () => ({
  insertEvent: () => {},
  getModuleState: () => undefined,
  setModuleState: () => {},
}));

const { LogWatcher } = await import('../watchers/log-watcher.js');
const { RemediationManager } = await import('../firewall/remediation.js');

const SOURCE = { path: '/var/log/nginx/access.log', module: 'log-watcher', category: 'web' as const };

/** The event log-watcher publishes for one combined-format nginx line, or undefined. */
function nginx(ip: string, method: string, url: string, status: number, ua = 'Mozilla/5.0'): ThreatEvent | undefined {
  let published: ThreatEvent | undefined;
  const bus = { publish: (e: ThreatEvent) => { published = e; } } as unknown as EventBus;
  const watcher = new LogWatcher(bus, []) as unknown as { process(line: string, src: typeof SOURCE): void };
  watcher.process(`${ip} - - [30/Nov/2026:15:04:05 +0000] "${method} ${url} HTTP/1.1" ${status} 51200 "-" "${ua}"`, SOURCE);
  return published;
}

class FakeAdapter implements FirewallAdapter {
  name = 'fake';
  enforces = true;
  blocked = new Set<string>();
  isAvailable(): boolean { return true; }
  async block(ip: string): Promise<void> { this.blocked.add(ip); }
  async unblock(ip: string): Promise<void> { this.blocked.delete(ip); }
  async isBlocked(ip: string): Promise<boolean> { return this.blocked.has(ip); }
  async listBlocked(): Promise<string[]> { return [...this.blocked]; }
}

function harness(verify: (ip: string) => Promise<string | null> = async () => null) {
  const adapter = new FakeAdapter();
  const bus = { publish: () => {}, on: () => {}, announceModule: () => {} } as never;
  const manager = new RemediationManager(adapter, bus, { protect_current_ssh_client: false }, verify);
  const pending: Promise<void>[] = [];
  const detections: Array<{ rule_id: string; source_ip?: string; raw_metadata?: Record<string, unknown> }> = [];
  const engine = new RuleEngine((d) => {
    detections.push(d);
    pending.push(manager.handleDetection({
      timestamp: new Date(),
      module: 'rule-engine',
      category: 'web',
      severity: d.severity,
      message: `[DETECTION] ${d.title}`,
      source_ip: d.source_ip,
      details: { rule_id: d.rule_id, ...d.raw_metadata },
    }));
  });
  engine.loadRules(DEFAULT_RULES);
  return { adapter, engine, detections, settle: () => Promise.all(pending) };
}

const sha = (i: number) => i.toString(16).padStart(40, 'a');

describe('isForgeArchiveRequest', () => {
  it.each([
    ['GET', '/anthony/threatcrush/archive/main.zip'],
    ['GET', `/anthony/threatcrush/archive/${sha(7)}.tar.gz`],
    ['HEAD', '/org/repo/archive/v1.2.3.tar.gz'],
    ['GET', '/org/repo/archive/refs/heads/feature/x.zip'],
    ['GET', '/org/repo/archive/main.bundle'],
    ['GET', '/group/sub/repo/-/archive/main/repo-main.tar.gz'],
    ['GET', '/group/repo/-/archive/v1.0/repo-v1.0.zip?path=src'],
  ])('%s %s is an archive download', (method, url) => {
    expect(isForgeArchiveRequest(method, url)).toBe(true);
  });

  it.each([
    ['POST', '/org/repo/archive/main.zip'],
    ['GET', '/org/repo/src/branch/main'],
    ['GET', '/archive/2026/11/post.html'],
    ['GET', '/blog/archive/'],
    ['GET', '/org/repo/releases/download/v1/app.zip'],
    ['GET', '/downloads/archive.zip'],
  ])('%s %s is not', (method, url) => {
    expect(isForgeArchiveRequest(method, url)).toBe(false);
  });

  it('names the repository', () => {
    expect(forgeArchiveRepo('/anthony/threatcrush/archive/main.zip')).toBe('/anthony/threatcrush');
    expect(forgeArchiveRepo('/group/sub/repo/-/archive/main/repo-main.tar.gz')).toBe('/group/sub/repo');
  });
});

describe('log-watcher', () => {
  it('keeps a 200 archive download (it used to drop every 2xx) and tags it', () => {
    const e = nginx('203.0.113.9', 'GET', `/anthony/threatcrush/archive/${sha(1)}.zip`, 200);
    expect(e?.severity).toBe('low');
    expect(e?.details?.forge_archive).toBe(true);
    expect(e?.details?.repo).toBe('/anthony/threatcrush');
    expect(e?.message).toMatch(/^Forge archive 200: GET /);
  });

  it('still drops ordinary 200 page views', () => {
    expect(nginx('203.0.113.9', 'GET', '/anthony/threatcrush/commit/abc', 200)).toBeUndefined();
  });

  it('tags comment and contact submissions for spam-watch', () => {
    expect(nginx('203.0.113.9', 'POST', '/wp-comments-post.php', 302)?.details?.form_flow).toBe('comment');
    expect(nginx('203.0.113.9', 'POST', '/contact', 200)?.details?.form_flow).toBe('contact');
    expect(nginx('203.0.113.9', 'GET', '/contact', 200)).toBeUndefined();
  });
});

describe('classifyFormFlow', () => {
  it('reads the common spam targets and skips plumbing', () => {
    expect(classifyFormFlow('POST', '/guestbook.php')).toBe('guestbook');
    expect(classifyFormFlow('POST', '/api/posts/12/comments')).toBe('comment');
    expect(classifyFormFlow('POST', '/newsletter/subscribe')).toBe('newsletter');
    expect(classifyFormFlow('POST', '/forum/posting.php?mode=reply')).toBe('post');
    expect(classifyFormFlow('POST', '/api/webhooks/comment')).toBeNull();
    expect(classifyFormFlow('POST', '/api/login')).toBeNull();
  });
});

describe('forge-archive-crawl', () => {
  it('is high and bans, so auto-defence can act on it', () => {
    const rule = DEFAULT_RULES.find((r) => r.id === 'forge-archive-crawl');
    expect(rule?.severity).toBe('high');
    expect(rule?.remediation?.action).toBe('block');
    expect(rule?.remediation?.description).toContain('DISABLE_DOWNLOAD_SOURCE_ARCHIVES = true');
  });

  it('bans one address walking every commit archive', async () => {
    const { adapter, engine, settle } = harness();
    for (let i = 0; i < 20; i++) engine.evaluate(nginx('45.156.87.133', 'GET', `/o/r/archive/${sha(i)}.tar.gz`, 200)!);
    await settle();
    expect(adapter.blocked.has('45.156.87.133')).toBe(true);
  });

  it('leaves someone fetching a few releases alone', async () => {
    const { adapter, engine, settle } = harness();
    for (let i = 0; i < 5; i++) engine.evaluate(nginx('203.0.113.7', 'GET', `/o/r/archive/v1.${i}.zip`, 200)!);
    await settle();
    expect(adapter.blocked.size).toBe(0);
  });

  it('never bans a verified search crawler, whatever it downloads', async () => {
    const dns: Resolver = {
      reverse: async (ip) => (ip === '66.249.74.136' ? ['crawl-66-249-74-136.googlebot.com'] : Promise.reject(new Error('ENOTFOUND'))),
      lookup: async (host) => (host === 'crawl-66-249-74-136.googlebot.com' ? ['66.249.74.136'] : Promise.reject(new Error('ENOTFOUND'))),
    };
    const { adapter, engine, detections, settle } = harness(crawlerVerifier(dns));
    for (let i = 0; i < 25; i++) {
      engine.evaluate(nginx('66.249.74.136', 'GET', `/o/r/archive/${sha(i)}.zip`, 200, 'Mozilla/5.0 (compatible; Googlebot/2.1)')!);
    }
    await settle();
    expect(detections.some((d) => d.rule_id === 'forge-archive-crawl')).toBe(true);
    expect(adapter.blocked.size).toBe(0);
  });
});

describe('forge-archive-crawl-distributed', () => {
  it('is high, global and alert-only', () => {
    const rule = DEFAULT_RULES.find((r) => r.id === 'forge-archive-crawl-distributed');
    expect(rule?.severity).toBe('high');
    expect(rule?.group_by).toBe('global');
    expect(rule?.remediation?.action).toBe('alert');
  });

  it('fires on a swarm taking a few archives per address, and bans nobody', async () => {
    const { adapter, engine, detections, settle } = harness();
    // 200 addresses, one distinct archive each: nothing per-IP trips.
    for (let i = 0; i < 200; i++) {
      engine.evaluate(nginx(`198.51.${i >> 8}.${i & 255}`, 'GET', `/o/r${i % 7}/archive/${sha(i)}.zip`, 200)!);
    }
    await settle();
    const d = detections.find((x) => x.rule_id === 'forge-archive-crawl-distributed');
    expect(d, 'the distributed rule should have fired').toBeTruthy();
    expect(d!.source_ip).toBeUndefined();
    expect((d!.raw_metadata as Record<string, unknown>).distinct_ips).toBe(150);
    expect(detections.some((x) => x.rule_id === 'forge-archive-crawl')).toBe(false);
    expect(adapter.blocked.size).toBe(0);
  });
});
