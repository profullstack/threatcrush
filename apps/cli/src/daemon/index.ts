import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { execFile, spawn } from 'node:child_process';
import { hostname } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { PATHS, ensureRuntimeDirs } from './paths.js';
import { findRunningDaemon, isProcessAlive, removePidFile, writePidFile } from './pidfile.js';
import {
  awaitSuccession,
  currentRestartFacts,
  RESTART_FROM_ENV,
  restartFrom,
  restartPlan,
  spawnSuccessor,
  successionTimings,
} from './restart.js';
import { IpcServer } from './ipc-server.js';
import { ModuleHost } from './module-host.js';
import { AlertDispatcher } from './alerts/index.js';
import { RunsWorker } from './workers/runs-worker.js';
import { CloudSync } from './workers/cloud-sync.js';
import { AbuseReporter } from './workers/abuse-reporter.js';
import { RemediationConsumer } from './workers/remediation-consumer.js';
import { AllowlistSync } from './workers/allowlist-sync.js';
import { AutoUpdate, updateSettings } from './workers/auto-update.js';
import { ThreatFeeds, threatFeedSettings } from './workers/threat-feeds.js';
import { PrivilegeWatch, privilegeSettings } from './workers/privilege-watch.js';
import { CommandHistoryWatcher, commandHistorySettings } from './workers/command-history.js';
import { FileIntegrityWatch, fileIntegritySettings } from './workers/file-integrity.js';
import { EdrWatch, edrSettings } from './workers/edr.js';
import { SshIntrusionWatch } from './workers/ssh-intrusion.js';
import { KeyDirectory, enrichLoginEvent } from './key-directory.js';
import { LightningWatch } from './workers/lightning-watch.js';
import { DockerLogsWatch, dockerLogsSettings } from './workers/docker-logs.js';
import { PostgresShellWatch, postgresShellSettings } from './workers/postgres-shell.js';
import { LoginWatch, loginWatchSettings } from './workers/login-watch.js';
import { isProtected } from './firewall/protected.js';
import { TorExitList } from '../core/tor-exits.js';
import { TorExitBlockEnforcer } from './firewall/tor-block.js';
import { RuleEngine } from './rules/engine.js';
import { SshLoginEnricher, sshContextSettings } from './ssh-context/index.js';
import { describeFailures, type SshLoginContext } from '@threatcrush/event-detail';
import { loadAllRules } from './rules/loader.js';
import { detectFirewallAdapter } from './firewall/adapters.js';
import { RemediationManager } from './firewall/remediation.js';
import { remediationSettings } from './firewall/settings.js';
import { formatDuration } from './firewall/backoff.js';
import { bus } from './event-bus.js';
import { startWatchdog } from './watchdog-service.js';
import { initStateDB, closeDB, pruneEvents, DEFAULT_EVENT_RETENTION_SECONDS, DEFAULT_MAX_EVENTS } from '../core/state.js';
import { parseDuration } from './firewall/backoff.js';
import { loadDaemonConfig } from '../core/config.js';
import { configureAttackDetection } from '../core/log-parser.js';
import { captureException, flushTelemetry, initTelemetry } from '../core/telemetry.js';
import { currentLink } from '../core/cloud-events.js';
import type { ThreatEvent } from '../types/events.js';
import { daemonNodeProblem } from '../core/node-runtime.js';
import type { HardeningResult } from '../commands/harden.js';

function readVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf-8'));
    return pkg.version || '0.0.0';
  } catch {
    return '0.0.0';
  }
}

/**
 * `threatcrush harden --json`, in a child process. The checks shell out
 * synchronously (find over /etc and /usr among them); run in the daemon they
 * would stall log tailing and bans for as long as they take.
 */
async function runHardeningChecks(): Promise<HardeningResult[]> {
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [join(__dirname, 'index.js'), 'harden', '--json', '--no-upload'],
    { timeout: 120_000, maxBuffer: 4 * 1024 * 1024 },
  );
  const parsed = JSON.parse(stdout.slice(stdout.indexOf('{'))) as { findings?: HardeningResult[] };
  const findings = Array.isArray(parsed.findings) ? parsed.findings : [];
  const patches = await runPatchCheck().catch((err: Error) => {
    logLine(`[cloud] patch check failed: ${err.message.split('\n')[0]}`);
    return null;
  });
  return patches ? [...findings, patches] : findings;
}

/** `threatcrush patches --json`, same reasoning: apt and OSV can take a while. */
async function runPatchCheck(): Promise<HardeningResult | null> {
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [join(__dirname, 'index.js'), 'patches', '--json', '--no-upload'],
    { timeout: 300_000, maxBuffer: 16 * 1024 * 1024 },
  );
  const parsed = JSON.parse(stdout.slice(stdout.indexOf('{'))) as { finding?: HardeningResult };
  return parsed.finding ?? null;
}

function logLine(line: string): void {
  try {
    appendFileSync(PATHS.logFile, `${new Date().toISOString()} ${line}\n`);
  } catch {
    // best-effort
  }
}

export async function runDaemon(): Promise<void> {
  // A successor (see ./restart.ts): the daemon that started us is on its way
  // out. Wait for it, and step aside if a supervisor brings its own back first.
  const replacing = restartFrom(process.env);
  if (replacing !== null) {
    delete process.env[RESTART_FROM_ENV];
    const succession = await awaitSuccession({
      from: replacing,
      isAlive: isProcessAlive,
      runningDaemon: findRunningDaemon,
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      ...successionTimings(process.env),
    });
    if (!succession.start) {
      logLine(`[daemon] restart: successor not needed, ${succession.reason}`);
      process.exit(0);
    }
  }

  if (findRunningDaemon()) {
    console.error(`threatcrushd already running (pid file at ${PATHS.pidFile}).`);
    process.exit(1);
  }

  ensureRuntimeDirs();
  writePidFile();

  await initTelemetry('daemon');
  process.on('uncaughtException', (err) => {
    logLine(`[daemon] uncaughtException: ${err.message}`);
    captureException(err);
  });
  process.on('unhandledRejection', (reason) => {
    logLine(`[daemon] unhandledRejection: ${String(reason)}`);
    captureException(reason);
  });

  const version = readVersion();
  logLine(`[daemon] starting threatcrushd v${version} mode=${PATHS.mode}`);

  // Restart this daemon: the dashboard's "restart" action, the last step of an
  // auto-update, and SIGUSR2. Who is asked depends on who runs us; ./restart.ts
  // has the reasoning. `shutdownForRestart` is set once `shutdown` exists.
  let shutdownForRestart: (() => void) | null = null;
  const restartDaemon = (): void => {
    const plan = restartPlan(currentRestartFacts(PATHS.mode));
    if (plan.kind === 'systemctl') {
      logLine(`[daemon] restart: ${plan.argv.join(' ')}`);
      const child = spawn(plan.argv[0], plan.argv.slice(1), { detached: true, stdio: 'ignore' });
      child.on('error', (err) => logLine(`[daemon] restart failed: ${plan.argv[0]}: ${err.message}`));
      child.unref();
      return;
    }
    if (plan.kind === 'none') {
      logLine(`[daemon] restart skipped: ${plan.reason}`);
      return;
    }
    logLine('[daemon] restart: no systemd unit runs this daemon, handing over to a new process');
    spawnSuccessor((message) => logLine(`[daemon] restart failed: could not start the new process: ${message}`));
    // The successor waits for this process to leave. Leave cleanly, and leave
    // anyway if a worker hangs on the way out.
    setTimeout(() => { removePidFile(); process.exit(0); }, 20_000).unref();
    if (shutdownForRestart) shutdownForRestart();
    else { removePidFile(); process.exit(0); }
  };

  // Checked before the state DB opens: on too old a Node the SQLite driver
  // segfaults, which kills the process before any catch can log why.
  const nodeProblem = daemonNodeProblem(process.versions.node);
  if (nodeProblem) {
    logLine(`[daemon] ${nodeProblem}`);
    console.error(nodeProblem);
    process.exit(1);
  }

  try {
    initStateDB(PATHS.stateDb);
  } catch (err) {
    logLine(`[daemon] state db unavailable: ${(err as Error).message}`);
  }

  const loaded = loadDaemonConfig(PATHS.configFile, join(PATHS.stateDir, 'threatcrushd.conf.last-good'));
  const config = loaded.config;
  if (loaded.error) {
    logLine(`[daemon] CONFIG ERROR: ${loaded.error}; ${loaded.usedLastGood ? 'running on the last config that parsed' : 'no earlier good copy, running on DEFAULTS (no protected list)'}`);
  }
  configureAttackDetection(config.detection);

  // Bounded history: without this the events table grew without limit (85 GB
  // on dev2) and the daemon stopped answering. Small batches with a pause
  // between them: logins and attacks are handled while a backlog is cleared.
  const retentionSeconds = parseDuration(config.storage?.event_retention) ?? DEFAULT_EVENT_RETENTION_SECONDS;
  const maxEvents = config.storage?.max_events ?? DEFAULT_MAX_EVENTS;
  let pruning = false;
  const prune = async () => {
    if (pruning) return;
    pruning = true;
    try {
      let n = 0;
      for (let i = 0; i < 400; i++) {
        const went = pruneEvents({ retentionSeconds, maxEvents, batch: 250, maxBatches: 1 });
        if (!went) break;
        n += went;
        await new Promise((r) => setTimeout(r, 25));
      }
      if (n) logLine(`[daemon] pruned ${n} events (keep ${config.storage?.event_retention ?? '14d'}, at most ${maxEvents})`);
    } catch (err) {
      logLine(`[daemon] event pruning failed: ${(err as Error).message}`);
    } finally {
      pruning = false;
    }
  };
  setTimeout(() => void prune(), 5_000);
  setInterval(() => void prune(), 60_000);

  bus.on('event', (event: ThreatEvent) => {
    logLine(`[event] ${event.severity} ${event.module} ${event.message}`);
  });

  const moduleHost = new ModuleHost(bus);
  await moduleHost.start();

  // Detection rule engine (PRD 01)
  const ruleEngine = new RuleEngine((detection) => {
    // An accepted SSH login carries the agent's verdict (key options, address,
    // failures before it, ci-deploy). Rules tagged ssh-login-verdict take its
    // severity, so a GitHub Actions deploy does not page as a compromise.
    const ctx = (detection.raw_metadata?.evidence as { ssh_context?: SshLoginContext } | undefined)?.ssh_context;
    const useVerdict = !!ctx?.verdict && Array.isArray(detection.raw_metadata?.tags)
      && (detection.raw_metadata.tags as unknown[]).includes('ssh-login-verdict');
    const event: ThreatEvent = {
      timestamp: new Date(),
      module: 'rule-engine',
      category: (detection.raw_metadata?.category as any) || 'system',
      severity: useVerdict ? ctx!.verdict.severity : detection.severity,
      message: `[DETECTION] ${detection.title}`,
      source_ip: detection.source_ip,
      details: {
        rule_id: detection.rule_id,
        description: useVerdict
          ? [ctx!.verdict.summary, describeFailures(ctx!.failures, ctx!.source?.ip)].filter(Boolean).join('. ')
          : detection.description,
        username: detection.username,
        ...detection.raw_metadata,
        ...(useVerdict && ctx!.verdict.severity !== detection.severity ? { rule_severity: detection.severity } : {}),
      },
    };
    bus.publish(event);
  });
  ruleEngine.loadRules(loadAllRules());
  // Name the key behind each accepted SSH login (its authorized_keys comment),
  // so the dashboard can tell a GitHub Actions deploy from a person.
  const keyDirectory = new KeyDirectory();
  // `[ssh_context]`: the full story of each accepted login (key line and
  // options, address enrichment, failures before it, ci-deploy, session).
  // Accepted logins wait for it (a few seconds at most) before the rules run.
  // Addresses the operator listed as theirs do not page for logging in. Only
  // what is written down counts: an address remembered because it once logged
  // in does not. A Tor exit still pages, from [login_watch].
  const ourCidrs = loginWatchSettings(config.login_watch).trustedCidrs;
  const sshContext = new SshLoginEnricher(sshContextSettings(config.ssh_context), {
    stateDir: PATHS.stateDir,
    trusted: (ip) => isProtected(ip, ourCidrs) || remediation.isFleetAddress(ip),
  });
  sshContext.start();
  bus.on('sshd', (line) => sshContext.recordSshd(line));
  bus.on('event', (event) => {
    if (event.module === 'rule-engine') return;
    enrichLoginEvent(event, keyDirectory);
    if (sshContext.wants(event)) {
      void sshContext.enrich(event).finally(() => ruleEngine.evaluate(event));
      return;
    }
    ruleEngine.evaluate(event);
  });
  logLine(`[daemon] rule engine loaded ${ruleEngine.getRules().length} rules`);
  // Every minute: a window whose source never returns is dropped once it
  // expires, instead of holding its events for the life of the daemon.
  setInterval(() => ruleEngine.cleanup(), 60_000);

  // Firewall auto-remediation (PRD 02 / PRD 0010)
  const settings = remediationSettings(config.remediation);
  const firewallAdapter = detectFirewallAdapter(config.remediation?.backend ?? 'auto');
  const remediation = new RemediationManager(firewallAdapter, bus, settings);
  bus.on('event', (event) => {
    if (event.module !== 'firewall-rules') {
      void remediation.handleDetection(event);
    }
  });
  const remediationStatus = remediation.status();
  logLine(
    `[daemon] auto-defence ${remediationStatus.enabled ? 'ON' : 'OFF'} ` +
    `(backend=${remediationStatus.backend}, mode=${remediationStatus.dry_run ? 'dry_run' : 'enforce'}, ` +
    `min_severity=${remediationStatus.min_severity}, bans double from ${formatDuration(remediationStatus.first_ban_seconds)} ` +
    `up to ${formatDuration(remediationStatus.max_ban_seconds)})`,
  );
  if (remediationStatus.dry_run && firewallAdapter.enforces !== false) {
    logLine('[daemon] dry_run is set in [remediation] — detections will be logged, not blocked');
  }
  if (firewallAdapter.enforces === false) {
    logLine('[daemon] no manageable firewall found (need fail2ban, nftables or iptables) — bans are simulated');
  }

  // Known C2 and malware hosts from abuse.ch (`[threat_feeds]`): detect always, block opt-in.
  const feedSettings = threatFeedSettings(config.threat_feeds);
  const threatFeeds = new ThreatFeeds({
    settings: { ...feedSettings, allow: [...feedSettings.allow, ...remediation.getAllowlist()] },
    enforcing: !remediationStatus.dry_run && firewallAdapter.enforces !== false,
    cachePath: join(PATHS.stateDir, 'threat-feeds.json'),
    bus,
    log: logLine,
  });
  threatFeeds.start();

  // Who can become root, the sudo ledger, new-country logins (`[privileged]`).
  const privilegeWatch = new PrivilegeWatch({
    settings: privilegeSettings(config.privileged),
    bus,
    snapshotPath: join(PATHS.stateDir, 'privileges.json'),
    loginsPath: join(PATHS.stateDir, 'login-countries.json'),
    cursorPath: join(PATHS.stateDir, 'sudo-cursor.json'),
    log: logLine,
  });
  privilegeWatch.start();

  // Optional local backups and tamper repair for interactive shell histories.
  const commandHistory = new CommandHistoryWatcher({
    settings: commandHistorySettings(config.command_history),
    bus,
    stateDir: PATHS.stateDir,
    log: logLine,
  });
  commandHistory.start();

  // Optional file integrity monitoring. Content stays local; only hashes and
  // changed paths are emitted as ordinary system events.
  const fileIntegrity = new FileIntegrityWatch({
    bus,
    settings: fileIntegritySettings(config.file_integrity),
    baselinePath: join(PATHS.stateDir, 'file-integrity-baseline.json'),
    observedPath: join(PATHS.stateDir, 'file-integrity-observed.json'),
    // `[remediation] dry_run` also covers the opt-in contain_writer response.
    dryRun: () => remediation.status().dry_run,
    log: logLine,
  });
  fileIntegrity.start();

  // Process detections are opt-in. The auditd source consumes only the narrowly
  // keyed records documented by `threatcrush edr rules`; the optional eBPF
  // source (`source = "ebpf" | "auto"`) drives bpftrace and feeds the same rules.
  const edr = new EdrWatch({
    bus,
    settings: edrSettings(config.edr),
    networkBaselinePath: join(PATHS.stateDir, 'edr-outbound-executables.json'),
    sourceStatusPath: join(PATHS.stateDir, 'edr-source.json'),
    // Every traced connect is checked against the abuse.ch lists: this is what
    // sees a one-second download or a container calling out, which the
    // threat-feeds socket snapshot cannot.
    onConnection: (conn) => { threatFeeds.observeOutbound(conn); },
    log: logLine,
  });
  edr.start();

  // SSH from Tor exits (banned at once, even in dry_run), keys logging in from
  // new addresses and people's keys from hosting/VPN networks.
  const torExits = new TorExitList({
    cachePath: join(PATHS.stateDir, 'tor-exits.txt'),
    url: config.remediation?.tor_exit_list_url,
    log: logLine,
  });
  const sshIntrusion = new SshIntrusionWatch({
    bus,
    manager: remediation,
    tor: torExits,
    historyPath: join(PATHS.stateDir, 'key-logins.json'),
    keyLoginWatch: config.privileged?.key_login_watch !== false,
    log: logLine,
  });
  sshIntrusion.start();

  // Successful SSH logins a stolen key would also make (`[login_watch]`):
  // Tor, root/sudoers from an untrusted address, a user's first /24.
  const loginWatch = new LoginWatch({
    bus,
    settings: loginWatchSettings(config.login_watch),
    tor: torExits,
    manager: remediation,
    log: logLine,
  });
  loginWatch.start();

  // Proactively drop the whole Tor exit list on the SSH port, before any
  // accept. Reactive banning only fires after a login, and a rotating attacker
  // uses a fresh exit each time, so pre-blocking the list is the only defence.
  // It keeps its own nft table, independent of which backend handles reactive
  // bans (fail2ban boxes included), and self-disables if nft is not installed.
  // Nobody we operate for SSHes over Tor.
  const torBlock = new TorExitBlockEnforcer({
    exits: torExits,
    enabled: () => remediation.blockTorSsh,
    log: logLine,
  });
  torBlock.start();

  // Core Lightning channel closes (a burst = the node being drained).
  const lightningWatch = new LightningWatch({
    bus,
    enabled: config.lightning?.enabled !== false,
    paths: Array.isArray(config.lightning?.log_paths) ? config.lightning.log_paths.map(String) : undefined,
    log: logLine,
  });
  lightningWatch.start();

  // Postgres auth failures inside Docker containers (`[docker_logs]`, on when
  // the Docker socket exists): json-file container logs never reach journald.
  // Also apps' own THREATCRUSH_DETECTION lines (`app_detections`).
  const dockerLogs = new DockerLogsWatch({
    bus,
    settings: dockerLogsSettings(config.docker_logs),
    protectedList: remediation.getAllowlist(),
    isProtected: (ip) => remediation.isAllowlisted(ip),
    log: logLine,
  });
  dockerLogs.start();

  // A shell or LOLBin under postgres, inside containers too (`[postgres_shell]`).
  const postgresShell = new PostgresShellWatch({
    bus,
    settings: postgresShellSettings(config.postgres_shell),
    dryRun: () => remediation.status().dry_run,
    log: logLine,
  });
  postgresShell.start();

  let cloudSyncRef: CloudSync | null = null;
  new AlertDispatcher(bus, config, { cloudHealthy: () => cloudSyncRef?.healthy ?? false, log: logLine });
  if (loaded.error) {
    // After the dispatcher and cloud are up, so it reaches someone.
    setTimeout(() => bus.publish({
      timestamp: new Date(),
      module: 'daemon',
      category: 'system',
      severity: 'critical',
      message: `threatcrushd.conf does not parse; ${loaded.usedLastGood ? 'running on the last good copy' : 'running on defaults with NO protected list'}: ${loaded.error}`.slice(0, 500),
      details: { rule_id: 'daemon-config-invalid', used_last_good: loaded.usedLastGood },
    }), 15_000).unref?.();
  }

  const runsWorker = new RunsWorker(bus, {
    enabled: config.cloud?.enabled !== false && config.cloud?.runs === true,
    scanRoots: Array.isArray(config.cloud?.run_scan_paths) ? config.cloud.run_scan_paths.filter((p): p is string => typeof p === 'string') : [],
    log: logLine,
  });
  try {
    await runsWorker.start();
  } catch (err) {
    logLine(`[daemon] runs-worker failed to start: ${(err as Error).message}`);
  }

  // Dashboard reporting and remote remediation (docs: README "Cloud dashboard").
  let cloudSync: CloudSync | null = null;
  let remediationConsumer: RemediationConsumer | null = null;
  let autoUpdateRef: AutoUpdate | null = null;
  let allowlistSync: AllowlistSync | null = null;
  if (config.cloud?.enabled === false) {
    logLine('[cloud] disabled by [cloud] enabled = false');
  } else {
    const minSeverity = config.cloud?.min_severity ?? 'medium';
    cloudSync = new CloudSync({
      bus,
      version,
      hostname: hostname(),
      minSeverity,
      spoolPath: join(PATHS.stateDir, 'cloud-spool.jsonl'),
      log: logLine,
      ruleModules: new Set(ruleEngine.getRules().flatMap((rule) => rule.source_types)),
      runHardening: runHardeningChecks,
    });
    cloudSync.start();
    cloudSyncRef = cloudSync;
    remediationConsumer = new RemediationConsumer(remediation, {
      log: logLine,
      restartDaemon,
      // autoUpdate is created below; the action only runs once polling starts.
      updateNow: () => (autoUpdateRef ? autoUpdateRef.check({ force: true, restartDelayMs: 3000 }) : Promise.resolve('updater not started')),
    });
    remediationConsumer.start();
    // `[remediation] block_tor_ssh` in the config wins; otherwise the org setting.
    const torPinned = typeof config.remediation?.block_tor_ssh === 'boolean';
    allowlistSync = new AllowlistSync(remediation, {
      log: logLine,
      onOrgSettings: ({ block_tor_ssh }) => {
        if (torPinned || typeof block_tor_ssh !== 'boolean' || block_tor_ssh === remediation.blockTorSsh) return;
        remediation.setBlockTorSsh(block_tor_ssh);
        logLine(`[ssh-intrusion] Tor SSH ban ${block_tor_ssh ? 'ON' : 'OFF'} (org setting from the dashboard)`);
        void torBlock.sync();
      },
    });
    allowlistSync.start();
    const link = currentLink();
    logLine(link
      ? `[cloud] reporting as server ${link.serverId} (org ${link.orgId}), detections >= ${minSeverity}`
      : '[cloud] not linked; run `threatcrush login` and `threatcrush servers link` to report to the dashboard');
  }

  // Report confirmed attack sources to shared reputation feeds (PRD 0015).
  // Independent of the cloud link; self-gates on an API key and the evidence
  // bar, so it is safe to start unconditionally.
  const abuseReporter = new AbuseReporter({ bus, section: config.abuse_reporter, log: logLine });
  abuseReporter.start();

  // Every attack to disk for triage (`threatcrush watchdog`), dashboard or not.
  const watchdog = startWatchdog({ bus, config: config.watchdog, stateDir: PATHS.stateDir, log: logLine });

  // Keep this box on the latest release (`[update]`, on by default).
  const autoUpdate = (autoUpdateRef = new AutoUpdate({
    version,
    settings: updateSettings(config.update),
    pkgRoot: join(__dirname, '..'),
    statePath: join(PATHS.stateDir, 'auto-update.json'),
    bus,
    log: logLine,
    restartDaemon,
  }));
  autoUpdate.start();

  const ipc = new IpcServer(version, moduleHost, remediation, () => watchdog.status());
  await ipc.start();
  logLine(`[daemon] ipc listening on ${PATHS.socket}`);

  const shutdown = async (signal: string) => {
    logLine(`[daemon] received ${signal}, shutting down`);
    try { remediation.stop(); } catch {}
    try { runsWorker.stop(); } catch {}
    try { remediationConsumer?.stop(); } catch {}
    try { allowlistSync?.stop(); } catch {}
    try { await cloudSync?.stop(); } catch {}
    try { abuseReporter.stop(); } catch {}
    try { await moduleHost.stop(); } catch {}
    try { watchdog.stop(); } catch {}
    try { autoUpdate.stop(); } catch {}
    try { threatFeeds.stop(); } catch {}
    try { privilegeWatch.stop(); } catch {}
    try { commandHistory.stop(); } catch {}
    try { fileIntegrity.stop(); } catch {}
    try { edr.stop(); } catch {}
    try { sshIntrusion.stop(); } catch {}
    try { lightningWatch.stop(); } catch {}
    try { dockerLogs.stop(); } catch {}
    try { postgresShell.stop(); } catch {}
    try { loginWatch.stop(); } catch {}
    try { await ipc.stop(); } catch {}
    try { closeDB(); } catch {}
    try { await flushTelemetry(); } catch {}
    removePidFile();
    process.exit(0);
  };

  process.on('SIGINT', () => { void shutdown('SIGINT'); });
  process.on('SIGTERM', () => { void shutdown('SIGTERM'); });
  process.on('SIGHUP', () => { void shutdown('SIGHUP'); });
  shutdownForRestart = () => { void shutdown('restart'); };
  // `kill -USR2 <pid>`: restart onto the code now on disk, whoever supervises us.
  if (process.platform !== 'win32') {
    process.on('SIGUSR2', () => {
      logLine('[daemon] received SIGUSR2, restarting');
      restartDaemon();
    });
  }

  // keep-alive
  setInterval(() => {}, 1 << 30);
}

// Note: auto-boot is handled by `src/daemon-entry.ts` so that importing this
// module from the CLI bundle never accidentally starts a daemon.
