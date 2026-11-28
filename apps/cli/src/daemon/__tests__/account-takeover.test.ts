import { describe, it, expect, vi } from 'vitest';
import type { EventBus } from '../event-bus.js';
import type { FirewallAdapter } from '../firewall/adapters.js';
import type { ThreatEvent } from '../../types/events.js';
import { DEFAULT_RULES } from '../rules/default-rules.js';
import { RuleEngine } from '../rules/engine.js';
import { classifyAccountFlow, redactAccountPath } from '../../core/account-flow.js';

vi.mock('../../core/state.js', () => ({
  insertEvent: () => {},
  getModuleState: () => undefined,
  setModuleState: () => {},
}));

const { LogWatcher } = await import('../watchers/log-watcher.js');
const { RemediationManager } = await import('../firewall/remediation.js');
const { appDetectionEvent } = await import('../workers/docker-logs.js');

const SOURCE = { path: '/var/log/nginx/access.log', module: 'log-watcher', category: 'web' as const };

/** The event log-watcher publishes for one combined-format nginx line, or undefined. */
function nginx(ip: string, method: string, url: string, status: number, ua = 'Mozilla/5.0'): ThreatEvent | undefined {
  let published: ThreatEvent | undefined;
  const bus = { publish: (e: ThreatEvent) => { published = e; } } as unknown as EventBus;
  const watcher = new LogWatcher(bus, []) as unknown as { process(line: string, src: typeof SOURCE): void };
  watcher.process(`${ip} - - [26/Nov/2026:15:04:05 +0000] "${method} ${url} HTTP/1.1" ${status} 512 "-" "${ua}"`, SOURCE);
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

/** The daemon's wiring: rule engine detections go to remediation. */
function harness() {
  const adapter = new FakeAdapter();
  const bus = { publish: () => {}, on: () => {}, announceModule: () => {} } as never;
  const manager = new RemediationManager(adapter, bus, { protect_current_ssh_client: false }, async () => null);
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

describe('classifyAccountFlow', () => {
  it.each([
    ['POST', '/forgot-password'],
    ['POST', '/api/auth/forget-password'],
    ['POST', '/api/auth/request-password-reset'],
    ['POST', '/api/auth/reset-password/abc'],
    ['POST', '/account/password/reset'],
    ['POST', '/ForgotPassword.aspx'],
    ['POST', '/users/password/change'],
    ['PATCH', '/api/me/change-email'],
    ['POST', '/auth/v1/recover'],
    ['POST', '/auth/v1/otp'],
    ['PUT', '/auth/v1/user'],
    ['POST', '/account/recovery'],
    ['POST', '/wp-login.php?action=lostpassword'],
    ['POST', '/wp-login.php?action=rp&key=x&login=y'],
  ])('%s %s is recovery', (method, url) => {
    expect(classifyAccountFlow(method, url)).toBe('recovery');
  });

  it.each([
    ['POST', '/signup'],
    ['POST', '/api/auth/sign-up/email'],
    ['POST', '/auth/v1/signup'],
    ['POST', '/register/professional'],
    ['POST', '/en-us/account/create-account'],
    ['POST', '/api/v2/users/register'],
    ['POST', '/wp-login.php?action=register'],
  ])('%s %s is signup', (method, url) => {
    expect(classifyAccountFlow(method, url)).toBe('signup');
  });

  it.each([
    ['GET', '/forgot-password'], // loading the form is not a reset
    ['GET', '/signup'],
    ['POST', '/api/nodes/register'], // a fleet re-registering, not a person
    ['POST', '/api/webhooks/register'],
    ['POST', '/update-passport'],
    ['POST', '/blog/how-to-reset-your-router'],
    ['POST', '/wp-login.php'],
    ['POST', '/login'],
  ])('%s %s is neither', (method, url) => {
    expect(classifyAccountFlow(method, url)).toBeNull();
  });
});

describe('redactAccountPath', () => {
  it('drops the querystring and replaces token-shaped segments', () => {
    expect(redactAccountPath('/reset-password/Xk3c9q2LmB7vN0aZpQ4r?email=a@b.c')).toBe('/reset-password/:token');
    expect(redactAccountPath('/reset/0b9f2c3e-1d2a-4c5b-9e8f-7a6b5c4d3e2f')).toBe('/reset/:token');
    expect(redactAccountPath('/api/auth/forget-password')).toBe('/api/auth/forget-password');
  });
});

describe('log-watcher account-flow events', () => {
  it('emits a successful password reset it used to drop, with the token redacted', () => {
    const e = nginx('45.86.200.17', 'POST', '/api/auth/reset-password/Xk3c9q2LmB7vN0aZpQ4r?token=deadbeefdeadbeef', 200);
    expect(e).toBeTruthy();
    expect(e!.severity).toBe('low');
    expect(e!.details?.account_flow).toBe('recovery');
    expect(e!.message).toBe('Account recovery 200: POST /api/auth/reset-password/:token');
    expect(JSON.stringify(e)).not.toContain('Xk3c9q2LmB7vN0aZpQ4r');
    expect(JSON.stringify(e)).not.toContain('deadbeef');
  });

  it('keeps the Client error wording on 4xx so web-scanner-detection still counts it', () => {
    const e = nginx('45.86.200.17', 'POST', '/forgot-password', 404);
    expect(e!.message).toBe('Client error 404: POST /forgot-password');
    expect(e!.details?.account_flow).toBe('recovery');
  });

  it('still drops an ordinary 200', () => {
    expect(nginx('45.86.200.17', 'POST', '/api/comments', 200)).toBeUndefined();
  });
});

describe('account-takeover rules', () => {
  it('ship as the documented severity and actions', () => {
    const by = (id: string) => DEFAULT_RULES.find((r) => r.id === id);
    expect(by('account-reset-burst')?.remediation?.action).toBe('block');
    expect(by('signup-probing')?.remediation?.action).toBe('block');
    expect(by('account-reset-distributed')?.remediation?.action).toBe('alert');
    expect(by('account-reset-distributed')?.group_by).toBe('endpoint');
    expect(by('signup-server-errors')?.remediation?.action).toBe('alert');
  });

  it('bans one device resetting many accounts (the College Board pattern)', async () => {
    const { adapter, engine, settle } = harness();
    for (let i = 0; i < 10; i++) engine.evaluate(nginx('45.86.200.17', 'POST', '/auth/v1/recover', 200)!);
    await settle();
    expect(adapter.blocked.has('45.86.200.17')).toBe(true);
  });

  it('leaves a person who asked for a reset a few times alone', async () => {
    const { adapter, engine, detections, settle } = harness();
    for (let i = 0; i < 3; i++) engine.evaluate(nginx('203.0.113.7', 'POST', '/forgot-password', 200)!);
    await settle();
    expect(adapter.blocked.size).toBe(0);
    expect(detections).toEqual([]);
  });

  it('counts app-reported resets toward the same burst', async () => {
    const { adapter, engine, settle } = harness();
    for (let i = 0; i < 10; i++) {
      const line = `THREATCRUSH_DETECTION {"v":1,"ip":"45.86.200.18","severity":"low","category":"app.password_reset","account":"acct-${i}"}`;
      engine.evaluate(appDetectionEvent(line, 'portal')!);
    }
    await settle();
    expect(adapter.blocked.has('45.86.200.18')).toBe(true);
  });

  it('alerts on a reset wave spread across addresses without banning any', async () => {
    const { adapter, engine, detections, settle } = harness();
    for (let i = 0; i < 50; i++) engine.evaluate(nginx(`198.51.100.${i + 1}`, 'POST', '/forgot-password', 200)!);
    await settle();
    const d = detections.find((x) => x.rule_id === 'account-reset-distributed');
    expect(d).toBeTruthy();
    expect(d!.source_ip).toBeUndefined();
    expect(d!.raw_metadata?.group).toBe('/forgot-password');
    expect(adapter.blocked.size).toBe(0);
  });

  it('bans a source fuzzing the signup form', async () => {
    const { adapter, engine, settle } = harness();
    for (let i = 0; i < 20; i++) engine.evaluate(nginx('45.86.200.19', 'POST', '/register/professional', i % 2 ? 200 : 422)!);
    await settle();
    expect(adapter.blocked.has('45.86.200.19')).toBe(true);
  });

  it('alerts, without banning, when signup keeps answering 5xx to one source', async () => {
    const { adapter, engine, detections, settle } = harness();
    for (let i = 0; i < 5; i++) engine.evaluate(nginx('45.86.200.20', 'POST', '/api/auth/sign-up/email', 500)!);
    await settle();
    expect(detections.map((d) => d.rule_id)).toContain('signup-server-errors');
    expect(adapter.blocked.size).toBe(0);
  });
});
