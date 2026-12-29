import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';

/**
 * How the daemon restarts itself (the dashboard's "restart", and the last step
 * of an auto-update).
 *
 * It used to choose by mode: root ran `systemctl restart threatcrushd`, anyone
 * else spawned a copy of itself and exited half a second later. Both were wrong
 * off the beaten path:
 *
 *   - Root is not the same as "systemd runs me". In a container (a rented GPU
 *     box, a plain `docker run`) there is a root daemon and no systemd, so the
 *     `systemctl` call did nothing, silently. The auto-updater installed each
 *     release, "restarted", and the old code kept running: the log said
 *     "did not take; retrying after a day" every hour.
 *   - The copy started while the old daemon was still alive, so its first act,
 *     the "already running" guard, could end it before the old one had left.
 *
 * So the choice is made from who actually runs this process:
 *
 *   - systemd, when the `threatcrushd` unit's MainPID is this process (or systemd
 *     started us and could not be asked): ask it.
 *   - nobody we can ask: start a successor and shut down. The successor waits
 *     for this process to go, then gives a supervisor (a shell loop, runit, s6)
 *     a moment to start its own daemon. If one appears it bows out, so there
 *     are never two; if none does, it becomes the daemon.
 *   - PID 1 of a container: leaving would stop the container and take the
 *     successor with it. The only safe answer is to say so and stay up.
 */

export const DAEMON_UNIT = 'threatcrushd';

/** Set on the successor: the pid of the daemon it replaces. */
export const RESTART_FROM_ENV = 'THREATCRUSH_RESTART_FROM';

export type RestartPlan =
  | { kind: 'systemctl'; argv: string[] }
  | { kind: 'successor' }
  | { kind: 'none'; reason: string };

export interface RestartFacts {
  mode: 'system' | 'user';
  pid: number;
  /** systemd is PID 1 here (`/run/systemd/system` exists, the check `sd_booted()` makes). */
  booted: boolean;
  /** MainPID of the daemon unit in the system manager, or the user's; null when unknown or not running. */
  unitMainPid: (userManager: boolean) => number | null;
  /** systemd started this process (it sets `INVOCATION_ID` for everything a unit runs). */
  startedBySystemd: boolean;
}

export function restartPlan(facts: RestartFacts): RestartPlan {
  if (facts.booted) {
    const user = facts.mode === 'user';
    const mainPid = facts.unitMainPid(user);
    // No answer (a slow `systemctl show` on a loaded box) is not "no unit": a
    // process systemd started must never take the successor path on a guess,
    // because exiting 0 under `Restart=on-failure` would leave no daemon.
    if (mainPid === facts.pid || (mainPid === null && facts.startedBySystemd)) {
      return { kind: 'systemctl', argv: ['systemctl', ...(user ? ['--user'] : []), 'restart', DAEMON_UNIT] };
    }
  }
  if (facts.pid === 1) {
    return {
      kind: 'none',
      reason: 'this daemon is PID 1 of its container, so exiting would stop the container; restart the container to load the new code',
    };
  }
  return { kind: 'successor' };
}

/** `systemctl [--user] show threatcrushd -p MainPID --value`; 0 means "not running". */
export function parseMainPid(output: string | null | undefined): number | null {
  if (!output) return null;
  const pid = Number.parseInt(output.trim(), 10);
  return Number.isFinite(pid) && pid > 0 ? pid : null;
}

export function readUnitMainPid(userManager: boolean): number | null {
  try {
    const r = spawnSync(
      'systemctl',
      [...(userManager ? ['--user'] : []), 'show', DAEMON_UNIT, '-p', 'MainPID', '--value'],
      { encoding: 'utf-8', timeout: 10_000, stdio: ['ignore', 'pipe', 'ignore'] },
    );
    return r.status === 0 ? parseMainPid(r.stdout) : null;
  } catch {
    return null;
  }
}

export function currentRestartFacts(mode: 'system' | 'user'): RestartFacts {
  return {
    mode,
    pid: process.pid,
    booted: existsSync('/run/systemd/system'),
    unitMainPid: readUnitMainPid,
    startedBySystemd: Boolean(process.env.INVOCATION_ID),
  };
}

/** The pid a successor was told to replace, or null for an ordinary start. */
export function restartFrom(env: NodeJS.ProcessEnv): number | null {
  const pid = Number.parseInt(env[RESTART_FROM_ENV] ?? '', 10);
  return Number.isFinite(pid) && pid > 1 ? pid : null;
}

/**
 * Start the successor: this same command again, told whom it replaces. It keeps
 * this daemon's stdout and stderr, so whatever collected them (the log file
 * `threatcrush start` opened, a supervisor's console log) keeps collecting.
 */
export function spawnSuccessor(onError: (message: string) => void): void {
  const child = spawn(process.execPath, [...process.execArgv, ...process.argv.slice(1)], {
    detached: true,
    stdio: ['ignore', 'inherit', 'inherit'],
    env: { ...process.env, [RESTART_FROM_ENV]: String(process.pid) },
  });
  child.on('error', (err) => onError(err.message));
  child.unref();
}

export interface SuccessionOptions {
  /** The daemon being replaced. */
  from: number;
  isAlive: (pid: number) => boolean;
  /** The pid of a running daemon by the pid file, or null. */
  runningDaemon: () => number | null;
  sleep: (ms: number) => Promise<void>;
  /** How long the old daemon gets to shut down. */
  exitWaitMs?: number;
  /** How long a supervisor gets to start its own daemon once the old one is gone. */
  graceMs?: number;
  pollMs?: number;
}

export type Succession =
  | { start: true }
  | { start: false; reason: string };

/**
 * What a successor does before it becomes the daemon. It never starts beside
 * another one: not beside the old daemon if that fails to leave, and not beside
 * the one a supervisor started in its place.
 */
export async function awaitSuccession(o: SuccessionOptions): Promise<Succession> {
  const pollMs = o.pollMs ?? 250;
  const exitWaitMs = o.exitWaitMs ?? 45_000;
  const graceMs = o.graceMs ?? 15_000;

  for (let waited = 0; o.isAlive(o.from); waited += pollMs) {
    if (waited >= exitWaitMs) {
      return { start: false, reason: `the old daemon (pid ${o.from}) is still running after ${Math.round(exitWaitMs / 1000)}s` };
    }
    await o.sleep(pollMs);
  }

  for (let waited = 0; ; waited += pollMs) {
    const other = o.runningDaemon();
    if (other !== null && other !== o.from) {
      return { start: false, reason: `a supervisor already started a new daemon (pid ${other})` };
    }
    if (waited >= graceMs) return { start: true };
    await o.sleep(pollMs);
  }
}

/** Test and operator knobs for the two waits, in milliseconds. */
export function successionTimings(env: NodeJS.ProcessEnv): { exitWaitMs?: number; graceMs?: number } {
  const ms = (name: string): number | undefined => {
    const value = Number.parseInt(env[name] ?? '', 10);
    return Number.isFinite(value) && value >= 0 ? value : undefined;
  };
  return { exitWaitMs: ms('THREATCRUSH_RESTART_EXIT_WAIT_MS'), graceMs: ms('THREATCRUSH_RESTART_GRACE_MS') };
}
