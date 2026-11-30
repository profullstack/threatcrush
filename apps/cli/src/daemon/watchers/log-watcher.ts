import { existsSync, accessSync, constants, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import TOML from '@iarna/toml';
import { LogTail } from '../../core/log-tail.js';
import type { EventBus } from '../event-bus.js';
import { assessNginxRequest, attackSeverity, autoDetectParser, classifySshAuth, isSshdProcess, parseAuthLog, parseCaddyAccessLog, parseNginxLog, sshdPeerIp } from '../../core/log-parser.js';
import { insertEvent } from '../../core/state.js';
import { classifyAccountFlow, redactAccountPath } from '../../core/account-flow.js';
import { forgeArchiveRepo, isForgeArchiveRequest } from '../../core/forge-archive.js';
import { classifyFormFlow } from '../../core/form-flow.js';
import type { ThreatEvent, EventCategory, EventSeverity } from '../../types/events.js';

export interface LogSource {
  path: string;
  module: string;
  category: EventCategory;
}

export const DEFAULT_SOURCES: LogSource[] = [
  { path: '/var/log/auth.log', module: 'ssh-guard', category: 'auth' },
  { path: '/var/log/secure', module: 'ssh-guard', category: 'auth' },
  { path: '/var/log/nginx/access.log', module: 'log-watcher', category: 'web' },
  { path: '/var/log/caddy/agent.database.pit.world.access.log', module: 'log-watcher', category: 'web' },
  { path: '/var/log/syslog', module: 'log-watcher', category: 'system' },
];

/**
 * Extra web access logs to tail, besides DEFAULT_SOURCES:
 *
 *   # threatcrushd.conf (main config)
 *   [modules.log-watcher]
 *   paths = ["/var/log/nginx/rssamplifier.access.log"]
 *
 *   # any threatcrushd.conf.d/*.conf (e.g. c0mpute.conf, written by
 *   # `c0mpute plugin install threatcrush` for its gateway log)
 *   [log-watcher]
 *   paths = ["/home/me/.local/share/c0mpute/gateway/access.log"]
 *
 * Every file contributes its own paths: two drop-ins never overwrite each
 * other (loadModuleConfigs keeps only the last file per section). Unreadable
 * or malformed files are skipped. Paths are web logs (nginx combined/vhost or
 * Caddy JSON; the parser is picked per line).
 */
export function configuredWebSources(configFile: string, confD: string): LogSource[] {
  const paths: string[] = [];
  const take = (v: unknown) => {
    if (!Array.isArray(v)) return;
    for (const p of v) if (typeof p === 'string' && p.startsWith('/')) paths.push(p);
  };
  const read = (file: string): Record<string, any> | null => {
    try { return TOML.parse(readFileSync(file, 'utf-8')) as Record<string, any>; }
    catch { return null; }
  };
  const main = existsSync(configFile) ? read(configFile) : null;
  take(main?.modules?.['log-watcher']?.paths);
  take(main?.['log-watcher']?.paths);
  if (existsSync(confD)) {
    let files: string[] = [];
    try { files = readdirSync(confD).filter((f) => f.endsWith('.conf')).sort(); } catch { /* unreadable */ }
    for (const f of files) take(read(join(confD, f))?.['log-watcher']?.paths);
  }
  const known = new Set(DEFAULT_SOURCES.map((s) => s.path));
  const out: LogSource[] = [];
  for (const path of paths) {
    if (known.has(path)) continue;
    known.add(path);
    out.push({ path, module: 'log-watcher', category: 'web' });
  }
  return out;
}

const AGENTDB_API_PATH = /^\/v1\/(?:list_databases|inspect_schema|query_readonly|explain_query|cluster_health|backup_status|audit\/events|backup\/(?:create|verify)|tokens(?:\/revoke)?)$/;
const AGENTDB_HOST = 'agent.database.pit.world';

export class LogWatcher {
  private timers = new Map<string, NodeJS.Timeout>();
  private tails = new Map<string, LogTail>();
  private active = new Set<string>();

  constructor(private bus: EventBus, private sources: LogSource[] = DEFAULT_SOURCES) {}

  start(): string[] {
    const started: string[] = [];
    for (const src of this.sources) {
      if (!existsSync(src.path)) continue;
      try { accessSync(src.path, constants.R_OK); }
      catch { continue; }
      this.tail(src);
      started.push(src.path);
    }
    return started;
  }

  stop(): void {
    for (const t of this.timers.values()) clearInterval(t);
    this.timers.clear();
    this.tails.clear();
    this.active.clear();
  }

  activeModules(): string[] {
    return [...this.active];
  }

  /**
   * The auth logs being tailed. While there is one, it is the only source of
   * SSH events: sshd's journald records carry the same lines, and counting
   * both would halve every SSH threshold.
   */
  authLogs(): string[] {
    return this.sources.filter((s) => s.category === 'auth' && this.timers.has(s.path)).map((s) => s.path);
  }

  private tail(src: LogSource): void {
    const tail = new LogTail(src.path);
    this.tails.set(src.path, tail);
    const timer = setInterval(() => this.poll(src), 1000);
    this.timers.set(src.path, timer);
    this.active.add(src.module);
  }

  /** Each new line exactly once; see LogTail for why this is synchronous. */
  poll(src: LogSource): number {
    const tail = this.tails.get(src.path);
    if (!tail) return 0;
    return tail.poll((line) => {
      try {
        this.process(line, src);
      } catch {
        // one bad line must not stop the rest
      }
    });
  }

  private process(line: string, src: LogSource): void {
    const caddy = parseCaddyAccessLog(line);
    const parsed = caddy ?? autoDetectParser(line);
    if (!parsed) return;

    let severity: EventSeverity = 'info';
    let message = line;
    let sourceIp: string | undefined;
    const details: Record<string, unknown> = {};

    if (parsed.source === 'auth') {
      const entry = parseAuthLog(line);
      if (!entry) return;
      if (isSshdProcess(entry.fields.process)) {
        const peer = sshdPeerIp(entry.fields.message);
        if (peer) this.bus.sshdLine?.({ timestamp: entry.timestamp, message: entry.fields.message, ip: peer, raw: line });
      }
      const verdict = classifySshAuth(entry);
      if (!verdict) return;
      ({ severity, message, source_ip: sourceIp } = verdict);
      if (verdict.details) Object.assign(details, verdict.details);
    } else if (parsed.source === 'nginx') {
      const entry = caddy ?? parseNginxLog(line);
      if (!entry) return;
      sourceIp = entry.fields.ip;
      const status = parseInt(entry.fields.status, 10);
      const crs = assessNginxRequest(entry);
      const attack = attackSeverity(crs);
      const type = (crs.attackType ?? 'unknown').toUpperCase();
      // Present only when the log format carries `$host`. On a box serving one
      // site it adds nothing; on a box serving five it is the difference
      // between "someone is being probed" and knowing which site.
      if (entry.fields.host) details.host = entry.fields.host;
      // The path (without querystring) and UA travel in details so aggregate
      // rules can group by endpoint and a UA rule can match the client — a
      // distributed paywall scrape is invisible per-IP but obvious per-endpoint.
      // A password reset, email change or signup (core/account-flow.ts). Its
      // path can carry the reset token, so it is shown redacted everywhere:
      // message, path, url.
      const accountFlow = classifyAccountFlow(entry.fields.method, entry.fields.path);
      const shownPath = accountFlow ? redactAccountPath(entry.fields.path || '') : entry.fields.path;
      const reqPath = accountFlow ? shownPath : (entry.fields.path || '').split('?')[0];
      if (reqPath) details.path = reqPath;
      if (accountFlow) details.account_flow = accountFlow;
      // A source-archive download from a code forge (core/forge-archive.ts),
      // and a comment/contact/guestbook submission (core/form-flow.ts): both
      // answer 200 when abused, so both are tagged and kept below.
      const forgeArchive = !accountFlow && isForgeArchiveRequest(entry.fields.method, entry.fields.path);
      if (forgeArchive) {
        details.forge_archive = true;
        const repo = forgeArchiveRepo(entry.fields.path || '');
        if (repo) details.repo = repo;
      }
      const formFlow = accountFlow || forgeArchive ? null : classifyFormFlow(entry.fields.method, entry.fields.path);
      if (formFlow) details.form_flow = formFlow;
      if (entry.fields.user_agent) details.ua = entry.fields.user_agent;
      // How the server answered, and the request as sent. Watchdog mode needs
      // both: a probe that came back 200 is a possible hole, the same probe
      // 404'd is noise — and the querystring is where the payload lives.
      if (Number.isFinite(status)) details.status = status;
      if (entry.fields.method) details.method = entry.fields.method;
      if (shownPath) details.url = shownPath.slice(0, 2048);
      const agentDbHost = entry.fields.host?.toLowerCase();
      const isAgentDbApi = AGENTDB_API_PATH.test(reqPath)
        && (!agentDbHost || agentDbHost === AGENTDB_HOST);
      if (isAgentDbApi) {
        // Do not carry query parameters into local or cloud detection records.
        // AgentDB places SQL in the POST body, but callers can still put secrets
        // in a query string and the reverse proxy access log records that URL.
        details.url = reqPath;
        details.service = 'agentdb';
        const responseBytes = Number(entry.fields.size);
        if (Number.isSafeInteger(responseBytes) && responseBytes >= 0) {
          details.response_bytes = responseBytes;
        }
      }
      if (crs.score > 0) {
        Object.assign(details, {
          attack_type: crs.attackType,
          crs_score: crs.score,
          crs_threshold: crs.threshold,
          crs_rule_ids: crs.matches.map((m) => m.id),
        });
      }
      if (attack) {
        severity = attack;
        message = `Attack [${type}]: ${entry.fields.method} ${isAgentDbApi ? reqPath : shownPath}`;
      } else if (isAgentDbApi) {
        severity = status >= 500 ? 'medium' : status >= 400 ? 'low' : 'info';
        message = `AgentDB API ${status}: ${entry.fields.method} ${reqPath}`;
      } else if (status >= 500) {
        severity = 'medium';
        message = `Server error ${status}: ${entry.fields.method} ${shownPath}`;
      } else if (status >= 400) {
        severity = 'low';
        message = `Client error ${status}: ${entry.fields.method} ${shownPath}`;
      } else if (crs.score > 0) {
        // Matched, but below the threshold: worth seeing, not worth a ban.
        severity = 'low';
        message = `Suspicious [${type}] (score ${crs.score}/${crs.threshold}): ${entry.fields.method} ${shownPath}`;
      } else if (accountFlow) {
        // Answered 2xx/3xx and scored nothing: every other such request is
        // dropped here. One reset is a person who forgot; the account-* and
        // signup-* rules count them.
        severity = 'low';
        message = `Account ${accountFlow} ${Number.isFinite(status) ? status : '-'}: ${entry.fields.method} ${shownPath}`;
      } else if (forgeArchive) {
        // One archive is someone downloading a release; the forge-archive-*
        // rules count the crawl.
        severity = 'low';
        message = `Forge archive ${Number.isFinite(status) ? status : '-'}: ${entry.fields.method} ${reqPath}`;
      } else if (formFlow) {
        // One comment is a reader; spam-watch counts the run.
        severity = 'low';
        message = `Form ${formFlow} ${Number.isFinite(status) ? status : '-'}: ${entry.fields.method} ${reqPath}`;
      } else {
        return;
      }
    } else {
      return;
    }

    const event: ThreatEvent = {
      timestamp: new Date(),
      module: src.module,
      category: src.category,
      severity,
      message,
      source_ip: sourceIp,
      ...(Object.keys(details).length ? { details } : {}),
    };

    try { insertEvent(event); } catch { /* db optional */ }
    this.bus.publish(event);
  }
}
