import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import chalk from 'chalk';
import { checkPayload, createAiJudge, LruVerdictCache, parseCheckInput, type Policy } from '@threatcrush/agent-firewall';
import { apiUrl, cloudFetch, hasSession, readCliConfig } from '../core/cli-config.js';
import { runHttpProxy, runStdioProxy, type Checker, type FirewallVerdict } from '../firewall/proxy.js';

// `threatcrush firewall ...` — the agent firewall: check one tool call or
// result, manage policies, read the event log, and wrap any MCP server.
// Remote (the default when signed in or THREATCRUSH_API_KEY is set) goes
// through threatcrush.com, so checks are logged, policies apply and blocks
// raise incidents. --local runs the same engine on this machine.

const json = (v: unknown) => console.log(JSON.stringify(v, null, 2));

function apiKey(): string | undefined {
  return process.env.THREATCRUSH_API_KEY?.trim() || undefined;
}

function canUseRemote(): boolean {
  return Boolean(apiKey() || hasSession());
}

async function remote<T>(path: string, init: { method?: string; body?: string } = {}): Promise<T> {
  const key = apiKey();
  const org = readCliConfig().current_org_id;
  const sep = path.includes('?') ? '&' : '?';
  const full = !key && org ? `${path}${sep}org_id=${encodeURIComponent(org)}` : path;
  const res = key
    ? await fetch(`${apiUrl()}${full}`, {
        method: init.method ?? 'GET',
        headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
        body: init.body,
        signal: AbortSignal.timeout(30_000),
      })
    : await cloudFetch(full, init);
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`) as Error & { status?: number };
    err.status = res.status;
    throw err;
  }
  return data;
}

function loadPolicies(file?: string): Policy[] {
  if (!file) return [];
  const raw = JSON.parse(readFileSync(file, 'utf8')) as unknown;
  const list = Array.isArray(raw) ? raw : (raw as { policies?: unknown[] }).policies ?? [];
  return (list as Array<Partial<Policy>>).map((p, i) => ({
    id: p.id ?? `local-${i + 1}`,
    name: p.name ?? p.text?.slice(0, 60) ?? `policy ${i + 1}`,
    kind: p.kind ?? 'natural',
    enabled: p.enabled ?? true,
    text: p.text ?? '',
    action: p.action ?? 'block',
    direction: p.direction ?? null,
    tools: p.tools ?? null,
    on_error: p.on_error ?? 'flag',
  }));
}

export interface CheckerOptions {
  local?: boolean;
  policies?: string;
}

export function makeChecker(opts: CheckerOptions): { checker: Checker; mode: 'remote' | 'local' } {
  if (!opts.local && canUseRemote()) {
    return {
      mode: 'remote',
      checker: (input) => remote<FirewallVerdict>('/api/v1/firewall/check', { method: 'POST', body: JSON.stringify(input) }),
    };
  }
  const policies = loadPolicies(opts.policies);
  const judge = policies.some((p) => p.kind === 'natural') ? createAiJudge() : undefined;
  const cache = new LruVerdictCache();
  return {
    mode: 'local',
    checker: (input) => checkPayload(parseCheckInput(input), { policies, judge, cache }),
  };
}

function readStdin(): string {
  try {
    return readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

const VERDICT_COLOR = { allow: chalk.green, flag: chalk.yellow, redact: chalk.cyan, block: chalk.red } as const;

export async function firewallCheckCommand(
  file: string | undefined,
  opts: CheckerOptions & { direction?: string; tool?: string; payload?: string; owner?: string; session?: string; json?: boolean },
): Promise<void> {
  let body: Record<string, unknown>;
  try {
    if (opts.tool) {
      let payload: unknown = opts.payload ?? (file === '-' ? readStdin() : undefined);
      if (typeof payload === 'string') {
        try {
          payload = JSON.parse(payload);
        } catch {
          /* plain text payload */
        }
      }
      body = { direction: opts.direction ?? 'call', tool: opts.tool, payload: payload ?? {} };
    } else {
      const text = !file || file === '-' ? readStdin() : readFileSync(file, 'utf8');
      body = JSON.parse(text) as Record<string, unknown>;
    }
  } catch (err) {
    console.error(chalk.red(`  Could not read the check input: ${(err as Error).message}`));
    console.error(chalk.gray('  Pass JSON like {"direction":"call","tool":"github.create_issue","payload":{...}} on stdin or as a file,'));
    console.error(chalk.gray('  or use --tool <name> --direction call|result --payload <json>.'));
    process.exitCode = 1;
    return;
  }
  const ctx = (body.context as Record<string, unknown> | undefined) ?? {};
  body.context = { source: 'cli', ...ctx, ...(opts.owner ? { owner: opts.owner } : {}), ...(opts.session ? { session: opts.session } : {}) };

  const { checker, mode } = makeChecker(opts);
  let result: FirewallVerdict & { latency_ms?: number; event_id?: string };
  try {
    result = await checker(body as Parameters<Checker>[0]);
  } catch (err) {
    const status = (err as { status?: number }).status;
    console.error(chalk.red(`  ${(err as Error).message}${status === 401 ? ' — run threatcrush login or set THREATCRUSH_API_KEY' : ''}`));
    process.exitCode = 1;
    return;
  }
  if (result.verdict === 'block') process.exitCode = 2;
  if (opts.json) {
    const { verdict, reasons, rule_ids, redacted, latency_ms } = result;
    return json({ verdict, reasons, rule_ids, redacted, latency_ms, ...(result.event_id ? { event_id: result.event_id } : {}) });
  }
  console.log(`\n  ${VERDICT_COLOR[result.verdict](result.verdict.toUpperCase())}  ${chalk.white(String(body.tool))} ${chalk.gray(`(${body.direction}, ${mode}${result.latency_ms !== undefined ? `, ${result.latency_ms} ms` : ''})`)}`);
  for (const r of result.reasons) console.log(chalk.gray(`  - ${r}`));
  if (result.redacted !== null && result.redacted !== undefined) {
    console.log(chalk.cyan('\n  Redacted payload:'));
    console.log(JSON.stringify(result.redacted, null, 2).replace(/^/gm, '  '));
  }
  console.log();
}

interface PolicyRow extends Policy {
  owner: string | null;
}

export async function firewallPoliciesCommand(opts: { json?: boolean }): Promise<void> {
  try {
    const data = await remote<{ policies: PolicyRow[]; builtin_rules: Array<{ id: string; category: string; description: string; defaults: Record<string, string> }> }>('/api/v1/firewall/policies');
    if (opts.json) return json(data);
    console.log(chalk.bold('\n  Agent firewall policies\n'));
    if (!data.policies.length) console.log(chalk.dim('  None yet. Add one: threatcrush firewall policies add "never send email outside @acme.com" --tools "gmail.*"\n'));
    for (const p of data.policies) {
      console.log(`  ${chalk.gray(p.id)} ${p.enabled ? chalk.green('on ') : chalk.gray('off')} ${chalk.white(p.name)} ${chalk.dim(`[${p.kind}, ${p.action}]`)}`);
      console.log(chalk.dim(`      ${p.text}  ·  ${p.direction ?? 'calls+results'}  ·  ${p.tools?.length ? p.tools.join(', ') : 'every tool'}${p.owner ? `  ·  owner ${p.owner}` : ''}`));
    }
    console.log(chalk.dim(`\n  ${data.builtin_rules.length} built-in rules always run (threatcrush firewall policies --json lists them).\n`));
  } catch (err) {
    console.error(chalk.red(`  ${(err as Error).message}`));
    process.exitCode = 1;
  }
}

export async function firewallPolicyAddCommand(
  text: string,
  opts: { kind?: string; name?: string; action?: string; direction?: string; tools?: string; owner?: string; onError?: string; json?: boolean },
): Promise<void> {
  try {
    const body = {
      kind: opts.kind ?? 'natural',
      text,
      name: opts.name,
      action: opts.action,
      direction: opts.direction ?? null,
      tools: opts.tools ? opts.tools.split(',').map((t) => t.trim()).filter(Boolean) : undefined,
      owner: opts.owner ?? null,
      on_error: opts.onError,
    };
    const data = await remote<{ policy: PolicyRow }>('/api/v1/firewall/policies', { method: 'POST', body: JSON.stringify(body) });
    if (opts.json) return json(data);
    console.log(chalk.green(`\n  Added ${data.policy.id}: ${data.policy.name} [${data.policy.kind}, ${data.policy.action}]\n`));
  } catch (err) {
    console.error(chalk.red(`  ${(err as Error).message}`));
    process.exitCode = 1;
  }
}

export async function firewallPolicyUpdateCommand(id: string, patch: Record<string, unknown>): Promise<void> {
  try {
    const data = await remote<{ policy: PolicyRow }>(`/api/v1/firewall/policies/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(patch) });
    console.log(chalk.green(`\n  ${data.policy.id}: ${data.policy.enabled ? 'on' : 'off'}, ${data.policy.action}\n`));
  } catch (err) {
    console.error(chalk.red(`  ${(err as Error).message}`));
    process.exitCode = 1;
  }
}

export async function firewallPolicyRemoveCommand(id: string): Promise<void> {
  try {
    await remote(`/api/v1/firewall/policies/${encodeURIComponent(id)}`, { method: 'DELETE' });
    console.log(chalk.green(`\n  Removed ${id}\n`));
  } catch (err) {
    console.error(chalk.red(`  ${(err as Error).message}`));
    process.exitCode = 1;
  }
}

interface EventRow {
  id: string;
  created_at: string;
  tool: string;
  direction: string;
  verdict: keyof typeof VERDICT_COLOR;
  reasons: string[];
  owner: string | null;
  session: string | null;
  latency_ms: number;
}

export async function firewallEventsCommand(opts: { verdict?: string; tool?: string; owner?: string; session?: string; limit?: string; json?: boolean }): Promise<void> {
  try {
    const q = new URLSearchParams();
    for (const k of ['verdict', 'tool', 'owner', 'session', 'limit'] as const) if (opts[k]) q.set(k, String(opts[k]));
    const data = await remote<{ events: EventRow[] }>(`/api/v1/firewall/events${q.size ? `?${q}` : ''}`);
    if (opts.json) return json(data);
    console.log(chalk.bold('\n  Agent firewall events\n'));
    if (!data.events.length) console.log(chalk.dim('  No checks yet.\n'));
    for (const e of data.events) {
      console.log(`  ${chalk.gray(e.created_at.replace('T', ' ').slice(0, 19))} ${VERDICT_COLOR[e.verdict](e.verdict.padEnd(6))} ${chalk.white(e.tool)} ${chalk.dim(`${e.direction} · ${e.latency_ms} ms${e.owner ? ` · ${e.owner}` : ''}${e.session ? ` · ${e.session}` : ''}`)}`);
      if (e.reasons.length) console.log(chalk.dim(`      ${e.reasons.join(' · ')}`));
    }
    console.log();
  } catch (err) {
    console.error(chalk.red(`  ${(err as Error).message}`));
    process.exitCode = 1;
  }
}

export async function firewallProxyCommand(
  command: string[],
  opts: CheckerOptions & { http?: string; upstream?: string; failOpen?: boolean; session?: string; quiet?: boolean },
): Promise<void> {
  const { checker, mode } = makeChecker(opts);
  const state = {
    pending: new Map<string | number, string>(),
    session: opts.session ?? `proxy-${randomUUID()}`,
    failClosed: !opts.failOpen,
    // stdout carries the MCP protocol in stdio mode: everything human goes to stderr.
    onEvent: opts.quiet
      ? undefined
      : (e: { direction: string; tool: string; verdict: string; reasons: string[] }) => {
          if (e.verdict === 'allow') return;
          process.stderr.write(`[threatcrush firewall] ${e.verdict} ${e.direction} ${e.tool}: ${e.reasons.join('; ')}\n`);
        },
  };
  if (opts.http) {
    if (!opts.upstream) {
      console.error(chalk.red('  --http needs --upstream <MCP server URL>'));
      process.exitCode = 1;
      return;
    }
    const port = Number(opts.http);
    runHttpProxy(port, opts.upstream, checker, state);
    process.stderr.write(`[threatcrush firewall] ${mode} checks · MCP proxy on http://127.0.0.1:${port} -> ${opts.upstream}\n`);
    await new Promise(() => {});
    return;
  }
  if (!command.length) {
    console.error(chalk.red('  Give the MCP server command after --, e.g. threatcrush firewall proxy -- npx some-mcp-server'));
    process.exitCode = 1;
    return;
  }
  process.stderr.write(`[threatcrush firewall] ${mode} checks · session ${state.session} · ${command.join(' ')}\n`);
  process.exitCode = await runStdioProxy(command[0], command.slice(1), checker, state);
}
