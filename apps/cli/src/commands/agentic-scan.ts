/**
 * `threatcrush scan --agentic <dir>`: LLM-driven SAST.
 *
 * Five phases (threat model, discovery, verification, triage, variant hunt)
 * from @threatcrush/agentic-sast, under a token budget. Code chunks are sent
 * to the model provider(s); the command names every destination before the
 * first call. See docs/agentic-sast.md.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import chalk from 'chalk';
import ora from 'ora';
import {
  DEFAULT_BUDGET,
  buildLanes,
  runAgenticScan,
  toSarif,
  toSemgrepJson,
  type AgenticReport,
} from '@threatcrush/agentic-sast';
import { meetsFailThreshold } from '@threatcrush/scan';
import type { ScanFinding, Severity } from '@threatcrush/scan';
import type { RunResult, StructuredFinding } from '../core/run-result.js';
import { summarize } from '../core/run-result.js';

export interface AgenticScanOptions {
  format?: 'text' | 'json' | 'sarif';
  /** Semgrep-compatible JSON file. */
  out?: string;
  /** SARIF 2.1.0 file. */
  sarif?: string;
  budget?: number;
  models?: string[];
  aiUrl?: string;
  paidFallback?: boolean;
  c0mputeTimeoutMs?: number;
  consensus?: 'any' | 'majority';
  concurrency?: number;
  exclude?: string[];
  includeTests?: boolean;
  noVariants?: boolean;
  failOn?: readonly Severity[];
  pathPrefix?: string;
}

function version(): string {
  for (const c of [join(__dirname, '..', 'package.json'), join(__dirname, '..', '..', 'package.json')]) {
    try {
      return (JSON.parse(readFileSync(c, 'utf-8')) as { version?: string }).version ?? '0.0.0';
    } catch {
      /* next */
    }
  }
  return '0.0.0';
}

/** Parse `--budget 2m`, `500k`, `250000`. */
export function parseBudget(raw: string | undefined): number {
  if (!raw) return DEFAULT_BUDGET;
  const m = /^(\d+(?:\.\d+)?)\s*([kKmM]?)$/.exec(raw.trim());
  if (!m) throw new Error(`--budget must be a token count like 400000, 400k or 2m (got "${raw}")`);
  const n = Number(m[1]) * (m[2].toLowerCase() === 'm' ? 1_000_000 : m[2].toLowerCase() === 'k' ? 1_000 : 1);
  if (n < 2_000) throw new Error('--budget below 2000 tokens cannot review anything');
  return Math.round(n);
}

export function toRunResult(target: string, report: AgenticReport): RunResult {
  const findings: StructuredFinding[] = report.findings.map((f) => ({
    type: f.title,
    severity: f.severity,
    message: `${f.message} Path: ${f.path}`.slice(0, 600),
    location: `${f.file}:${f.line}`,
    details: {
      file: f.file,
      line: f.line,
      snippet: f.excerpt,
      ruleId: `threatcrush.agentic.${f.cwe.toLowerCase()}`,
      confidence: f.confidence,
      cwe: f.cwe,
      source: f.source,
      path: f.path,
      origin: f.origin,
      agreement: `${f.agreement.confirmed}/${f.agreement.voted}`,
    },
  }));
  const counts = summarize(findings);
  return {
    type: 'scan',
    target,
    findings,
    severity_summary: counts,
    summary:
      findings.length === 0
        ? `Agentic scan: no confirmed issues (${report.coverage.locReviewed}/${report.coverage.locTotal} LOC reviewed)`
        : `Agentic scan: ${findings.length} confirmed issue(s): ${counts.critical}C ${counts.high}H ${counts.medium}M ${counts.low}L`,
  };
}

function write(path: string, payload: unknown): void {
  mkdirSync(dirname(resolve(path)), { recursive: true });
  writeFileSync(path, `${JSON.stringify(payload, null, 2)}\n`, 'utf-8');
}

export async function agenticScanCommand(target: string, opts: AgenticScanOptions = {}): Promise<RunResult | null> {
  const format = opts.format ?? 'text';
  const machine = format !== 'text';
  const say = (line: string) => (machine ? process.stderr : process.stdout).write(`${line}\n`);
  if (!existsSync(target)) {
    say(chalk.red(`Scan target does not exist: ${target}`));
    process.exitCode = 2;
    return null;
  }

  let setup;
  try {
    setup = buildLanes({
      models: opts.models,
      aiUrl: opts.aiUrl,
      paidFallback: opts.paidFallback,
      c0mputeTimeoutMs: opts.c0mputeTimeoutMs,
      c0mputeConcurrency: Math.max(2, (opts.concurrency ?? 4) * Math.max(1, opts.models?.length ?? 1) * 2),
    });
  } catch (err) {
    say(chalk.red(`agentic scan: ${(err as Error).message}`));
    process.exitCode = 2;
    return null;
  }

  const budget = opts.budget ?? DEFAULT_BUDGET;
  say(
    chalk.gray(
      setup.local
        ? `  · Agentic scan: code chunks go only to ${setup.destinations.join(', ')}`
        : `  · Agentic scan uploads code chunks (credential-shaped strings masked) to: ${setup.destinations.join('; ')}.` +
            `\n    Use --ai-url http://localhost:11434/v1 to keep code on this machine, --no-paid-fallback to stay on c0mpute.`,
    ),
  );
  say(chalk.gray(`  · Lanes: ${setup.lanes.map((l) => l.label).join(', ')} · budget ${budget.toLocaleString()} tokens`));

  const spin = machine ? null : ora({ text: 'Building threat model...', color: 'cyan' }).start();
  const t0 = Date.now();
  let report: AgenticReport;
  try {
    report = await runAgenticScan(resolve(target), {
      lanes: setup.lanes,
      budget: { tokens: budget },
      exclude: opts.exclude,
      consensus: opts.consensus,
      concurrency: opts.concurrency,
      includeTests: opts.includeTests,
      noVariants: opts.noVariants,
      // THREATCRUSH_AGENTIC_TRACE=<file>: append every prompt and raw answer as JSONL (contains code).
      trace: process.env.THREATCRUSH_AGENTIC_TRACE
        ? (phase, lane, req, res, error) =>
            appendFileSync(process.env.THREATCRUSH_AGENTIC_TRACE!, `${JSON.stringify({ phase, lane, user: req.user, answer: res?.text, provider: res?.provider, model: res?.model, error })}\n`)
        : undefined,
      onProgress: (phase, done, total) => {
        if (spin) spin.text = `${phase} ${done}/${total}`;
      },
    });
  } catch (err) {
    spin?.fail(`Agentic scan failed: ${(err as Error).message}`);
    if (!spin) say(chalk.red(`Agentic scan failed: ${(err as Error).message}`));
    process.exitCode = 2;
    return null;
  }
  const secs = Math.round((Date.now() - t0) / 1000);
  spin?.succeed(`Agentic scan finished in ${secs}s\n`);

  const v = version();
  const semgrep = toSemgrepJson(report, v);
  const sarif = () => toSarif(report, { toolVersion: v, base: process.cwd(), root: resolve(target), pathPrefix: opts.pathPrefix });
  if (opts.out) write(opts.out, semgrep);
  if (opts.sarif) write(opts.sarif, sarif());
  if (format === 'json') process.stdout.write(`${JSON.stringify(semgrep, null, 2)}\n`);
  if (format === 'sarif') process.stdout.write(`${JSON.stringify(sarif(), null, 2)}\n`);

  const c = report.coverage;
  const pct = (a: number, b: number) => (b ? `${Math.round((a / b) * 100)}%` : 'n/a');
  say(
    chalk.gray(
      `  · Coverage: ${c.filesReviewed}/${c.filesTotal} files, ${c.locReviewed.toLocaleString()}/${c.locTotal.toLocaleString()} LOC (${pct(c.locReviewed, c.locTotal)}) read in full; ` +
        `risky files read ${c.riskyReviewed}/${c.riskyFiles}` +
        (c.sweptFiles ? `; ${c.sweptFiles} more file(s) sink-swept` : '') +
        (c.truncated ? chalk.yellow(' · budget reached: raise --budget for more coverage') : ''),
    ),
  );
  say(chalk.gray(`  · Tokens: ${report.budget.used.toLocaleString()} of ${report.budget.tokens.toLocaleString()} · answered by ${report.answered.join(', ') || 'nobody'}`));
  say(chalk.gray(`  · ${report.dropped.length} candidate(s) dropped by verification (no verifiable source->sink citation, or rejected)`));
  if (report.errors.length) say(chalk.yellow(`  ! ${report.errors.length} model error(s): ${report.errors[0]}`));

  if (!machine) {
    if (report.findings.length === 0) {
      console.log(chalk.green.bold('\n  ✓ No confirmed issues.\n'));
    } else {
      console.log(chalk.white.bold(`\n  Confirmed findings (${report.findings.length})`));
      console.log(chalk.gray(`  ${'─'.repeat(70)}`));
      for (const f of report.findings) {
        const badge = f.severity === 'critical' ? chalk.bgRed.white.bold(` ${f.severity.toUpperCase()} `) : f.severity === 'high' ? chalk.red(`[HIGH]`) : f.severity === 'medium' ? chalk.yellow('[MEDIUM]') : chalk.gray(`[${f.severity.toUpperCase()}]`);
        console.log(`  ${badge} ${chalk.white.bold(f.title)} ${chalk.dim(f.cwe)}`);
        console.log(`    ${chalk.gray('File:')} ${chalk.cyan(f.file)}:${chalk.yellow(String(f.line))}`);
        console.log(`    ${chalk.gray('Path:')} ${f.path}`);
        console.log(`    ${chalk.gray('Info:')} ${f.message}`);
        console.log(
          `    ${chalk.gray('Conf:')} ${Math.round(f.confidence * 100)}% · ${f.agreement.confirmed}/${f.agreement.voted} model(s) agree · ${f.origin}` +
            (f.variantOf ? ` of ${f.variantOf}` : ''),
        );
        console.log();
      }
    }
  }
  if (opts.out) say(chalk.gray(`  Semgrep JSON written to ${opts.out}`));
  if (opts.sarif) say(chalk.gray(`  SARIF written to ${opts.sarif}`));

  const asScan = report.findings.map((f) => ({ severity: f.severity })) as unknown as ScanFinding[];
  if (meetsFailThreshold(asScan, opts.failOn ?? [])) {
    say(chalk.red(`\n  ✗ findings at or above ${[...(opts.failOn ?? [])].join('/')} — failing as requested by --fail-on`));
    process.exitCode = 1;
  }
  return toRunResult(target, report);
}
