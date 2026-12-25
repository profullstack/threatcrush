import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ThreatEvent } from '../../types/events.js';

vi.mock('../../core/state.js', () => ({ insertEvent: () => {}, getModuleState: () => undefined, setModuleState: () => {} }));

const { EventBus } = await import('../event-bus.js');
const { RemediationManager } = await import('../firewall/remediation.js');
const { remediationSettings } = await import('../firewall/settings.js');
const { LOGIN_REMEDIATION } = await import('../workers/login-watch.js');

const IP = '203.0.113.50';

function setup() {
  const blocks: string[] = [];
  const adapter = {
    name: 'fake',
    enforces: true,
    isAvailable: () => true,
    block: async (ip: string) => { blocks.push(ip); await new Promise((r) => setTimeout(r, 5)); },
    unblock: async () => {},
    isBlocked: async () => false,
    listBlocked: async () => [],
  };
  const manager = new RemediationManager(adapter, new EventBus(), remediationSettings({ mode: 'enforce', spare_verified_crawlers: false } as never));
  return { manager, blocks };
}

const probe = (n: number): ThreatEvent => ({
  timestamp: new Date(), module: 'log-watcher', category: 'web', severity: 'critical',
  message: `Attack [PATH_TRAVERSAL]: GET /.env.${n}`, source_ip: IP,
});
const login = (): ThreatEvent => ({
  timestamp: new Date(), module: 'login-watch', category: 'auth', severity: 'critical',
  message: `Suspicious SSH login: root from ${IP}`, source_ip: IP,
  details: { rule_id: 'ssh-login-sensitive', remediation: LOGIN_REMEDIATION },
});
const entry = (m: InstanceType<typeof RemediationManager>) => m.getBlocklist().filter((b: { ip: string }) => b.ip === IP);

describe('a burst from one address', () => {
  afterEach(() => vi.restoreAllMocks());

  it('is one ban and one offence', async () => {
    const { manager, blocks } = setup();
    await Promise.all(Array.from({ length: 200 }, (_, i) => manager.handleDetection(probe(i))));
    expect(blocks).toEqual([IP]);
    expect(entry(manager)).toHaveLength(1);
    expect(entry(manager)[0].strikes).toBe(1);
  });

  it('a login during or after a short ban ends with the long ban', async () => {
    for (const together of [true, false]) {
      const { manager } = setup();
      const first = manager.handleDetection(probe(1));
      if (!together) await first;
      await Promise.all([first, manager.handleDetection(login())]);
      expect(entry(manager)).toHaveLength(1);
      expect(entry(manager)[0].expires_at - Date.now()).toBeGreaterThan(6 * 86_400_000);
    }
  });
});
