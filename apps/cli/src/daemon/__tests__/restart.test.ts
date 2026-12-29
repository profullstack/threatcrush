import { describe, expect, it } from 'vitest';
import {
  awaitSuccession,
  parseMainPid,
  RESTART_FROM_ENV,
  restartFrom,
  restartPlan,
  successionTimings,
  type RestartFacts,
} from '../restart.js';

function facts(over: Partial<RestartFacts> = {}): RestartFacts {
  return { mode: 'system', pid: 4242, booted: true, unitMainPid: () => 4242, startedBySystemd: true, ...over };
}

describe('restartPlan', () => {
  it('asks systemd when the system unit runs this process', () => {
    expect(restartPlan(facts())).toEqual({ kind: 'systemctl', argv: ['systemctl', 'restart', 'threatcrushd'] });
  });

  it('asks the user manager for a user-mode unit', () => {
    const asked: boolean[] = [];
    const plan = restartPlan(facts({ mode: 'user', unitMainPid: (user) => { asked.push(user); return 4242; } }));
    expect(plan).toEqual({ kind: 'systemctl', argv: ['systemctl', '--user', 'restart', 'threatcrushd'] });
    expect(asked).toEqual([true]);
  });

  // The bug: a root daemon in a container. `systemctl` is often installed there
  // and does nothing, so being root must never be read as "systemd runs me".
  it('hands over to a successor for a root daemon where systemd is not PID 1', () => {
    expect(restartPlan(facts({ booted: false, startedBySystemd: false }))).toEqual({ kind: 'successor' });
  });

  it('does not even ask systemctl when systemd is not booted', () => {
    let asked = 0;
    restartPlan(facts({ booted: false, unitMainPid: () => { asked++; return 4242; } }));
    expect(asked).toBe(0);
  });

  it('hands over to a successor when systemd is up but did not start this daemon (a hand-started one)', () => {
    expect(restartPlan(facts({ unitMainPid: () => 999, startedBySystemd: false }))).toEqual({ kind: 'successor' });
    expect(restartPlan(facts({ unitMainPid: () => null, startedBySystemd: false }))).toEqual({ kind: 'successor' });
  });

  // A loaded box can fail to answer `systemctl show` in time. Exiting 0 on that
  // guess would leave no daemon under Restart=on-failure.
  it('still asks systemd when systemd started this process but the unit lookup gave no answer', () => {
    expect(restartPlan(facts({ unitMainPid: () => null }))).toEqual({ kind: 'systemctl', argv: ['systemctl', 'restart', 'threatcrushd'] });
    expect(restartPlan(facts({ mode: 'user', unitMainPid: () => null })))
      .toEqual({ kind: 'systemctl', argv: ['systemctl', '--user', 'restart', 'threatcrushd'] });
  });

  it('hands over to a successor when another process is known to be the unit, whoever started this one', () => {
    expect(restartPlan(facts({ unitMainPid: () => 999 }))).toEqual({ kind: 'successor' });
  });

  it('stays up as PID 1 of a container, where exiting stops the container', () => {
    const plan = restartPlan(facts({ pid: 1, booted: false, startedBySystemd: false }));
    expect(plan.kind).toBe('none');
    expect(plan.kind === 'none' && plan.reason).toMatch(/PID 1/);
  });
});

describe('parseMainPid', () => {
  it('reads a pid and treats 0, blanks and noise as "not running"', () => {
    expect(parseMainPid('1340857\n')).toBe(1340857);
    expect(parseMainPid('0\n')).toBeNull();
    expect(parseMainPid('')).toBeNull();
    expect(parseMainPid(null)).toBeNull();
    expect(parseMainPid('System has not been booted with systemd')).toBeNull();
  });
});

describe('restartFrom', () => {
  it('is null on an ordinary start and for values that cannot be a daemon pid', () => {
    expect(restartFrom({})).toBeNull();
    expect(restartFrom({ [RESTART_FROM_ENV]: '' })).toBeNull();
    expect(restartFrom({ [RESTART_FROM_ENV]: 'abc' })).toBeNull();
    expect(restartFrom({ [RESTART_FROM_ENV]: '0' })).toBeNull();
    expect(restartFrom({ [RESTART_FROM_ENV]: '1' })).toBeNull();
  });

  it('names the daemon a successor replaces', () => {
    expect(restartFrom({ [RESTART_FROM_ENV]: '118355' })).toBe(118355);
  });
});

/** A clock the successor's waits advance, and a script of what it finds at each moment. */
function world(script: { oldGoneAt: number; newDaemonAt?: number; newPid?: number }) {
  let now = 0;
  return {
    elapsed: () => now,
    opts: {
      from: 100,
      isAlive: (pid: number) => pid === 100 && now < script.oldGoneAt,
      runningDaemon: () => {
        if (now < script.oldGoneAt) return 100; // the pid file still names the old daemon
        if (script.newDaemonAt !== undefined && now >= script.newDaemonAt) return script.newPid ?? 200;
        return null;
      },
      sleep: async (ms: number) => { now += ms; },
      exitWaitMs: 10_000,
      graceMs: 6_000,
      pollMs: 500,
    },
  };
}

describe('awaitSuccession', () => {
  it('becomes the daemon when the old one leaves and nobody else starts one', async () => {
    const w = world({ oldGoneAt: 2_000 });
    expect(await awaitSuccession(w.opts)).toEqual({ start: true });
    // not before the old daemon left, and not before a supervisor had its chance
    expect(w.elapsed()).toBeGreaterThanOrEqual(2_000 + 6_000);
  });

  it('steps aside when a supervisor starts its own daemon during the grace period', async () => {
    const w = world({ oldGoneAt: 1_000, newDaemonAt: 6_000, newPid: 321 }); // a `sleep 5` restart loop
    const result = await awaitSuccession(w.opts);
    expect(result).toEqual({ start: false, reason: 'a supervisor already started a new daemon (pid 321)' });
    expect(w.elapsed()).toBeLessThan(1_000 + 6_000 + 500);
  });

  it('steps aside at once when a supervisor was faster than the old daemon was to notice', async () => {
    const w = world({ oldGoneAt: 1_000, newDaemonAt: 1_000 });
    expect((await awaitSuccession(w.opts)).start).toBe(false);
    expect(w.elapsed()).toBe(1_000);
  });

  it('never starts beside an old daemon that does not leave', async () => {
    const w = world({ oldGoneAt: Number.POSITIVE_INFINITY });
    const result = await awaitSuccession(w.opts);
    expect(result.start).toBe(false);
    expect(!result.start && result.reason).toMatch(/pid 100\) is still running after 10s/);
  });

  it('does not mistake the old daemon, still named by the pid file, for a new one', async () => {
    // isAlive already says gone, but the pid file has not been removed yet
    let now = 0;
    const result = await awaitSuccession({
      from: 100,
      isAlive: () => false,
      runningDaemon: () => (now < 1_000 ? 100 : null),
      sleep: async (ms) => { now += ms; },
      graceMs: 2_000,
      pollMs: 500,
    });
    expect(result).toEqual({ start: true });
  });
});

describe('successionTimings', () => {
  it('takes the waits from the environment and ignores junk', () => {
    expect(successionTimings({})).toEqual({ exitWaitMs: undefined, graceMs: undefined });
    expect(successionTimings({ THREATCRUSH_RESTART_GRACE_MS: '2000', THREATCRUSH_RESTART_EXIT_WAIT_MS: '9000' }))
      .toEqual({ exitWaitMs: 9000, graceMs: 2000 });
    expect(successionTimings({ THREATCRUSH_RESTART_GRACE_MS: '-5', THREATCRUSH_RESTART_EXIT_WAIT_MS: 'soon' }))
      .toEqual({ exitWaitMs: undefined, graceMs: undefined });
  });
});
