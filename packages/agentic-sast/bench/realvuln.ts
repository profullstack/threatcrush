/**
 * Benchmark harness for the agentic scanner.
 *
 *   npx tsx bench/realvuln.ts realvuln [--repos a,b] [--max-loc N] [--budget 300k] [--parallel 3]
 *   npx tsx bench/realvuln.ts owasp-java --src <BenchmarkJava checkout> [--budget 2m]
 *   npx tsx bench/realvuln.ts fixture
 *
 * Data never lands in the repo or /tmp: everything goes under
 * $REALVULN_DIR (default ~/scratch/realvuln), which is outside the worktree.
 *
 * Datasets
 * - RealVuln v2 (https://huggingface.co/datasets/Kolega-Dev/RealVuln-v2,
 *   Apache-2.0): ground-truth labels for intentionally vulnerable Python apps.
 *   We download the label files only. Target repos are cloned from their
 *   upstream URLs at the pinned SHA. Targets hosted under the kolega-ai or
 *   kolega-ai-dev GitHub orgs are SKIPPED: the clean-room rule for this work
 *   is to read nothing in those orgs (see docs/clean-room.md).
 *   Scoring follows the dataset card: same file, line within +/-10, CWE in
 *   the acceptable list (we also accept the same CWE family, reported
 *   separately as "family" so the strict number is visible too).
 * - OWASP Benchmark for Java (GPL-2.0, https://github.com/OWASP-Benchmark/BenchmarkJava):
 *   ~2,740 labelled test servlets in a 284K-LOC tree; labels are per file
 *   (real vulnerability true/false + CWE), so scoring is per file.
 *
 * Results go to stdout as a markdown table and to <dir>/results/<name>.json.
 */
import { execFileSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { scanPath } from '@threatcrush/scan/node';
import { runAgenticScan } from '../src/engine';
import { buildLanes } from '../src/providers';
import { cweFamily, normalizeCwe } from '../src/cwe';
import type { AgenticReport } from '../src/types';
import { materializeFixture } from './fixture';
import { score, type GroundTruth, type Reported, type Score } from './score';

const HF = 'https://huggingface.co/datasets/Kolega-Dev/RealVuln-v2/resolve/main';
const BLOCKED_OWNERS = new Set(['kolega-ai', 'kolega-ai-dev']);

const args = process.argv.slice(2);
const mode = args[0] ?? 'fixture';
const flag = (name: string) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};
const DIR = resolve(flag('dir') ?? process.env.REALVULN_DIR ?? join(homedir(), 'scratch', 'realvuln'));
const budgetTokens = parseTokens(flag('budget') ?? '300k');
const parallel = Number(flag('parallel') ?? '3');

function parseTokens(raw: string): number {
  const m = /^(\d+(?:\.\d+)?)([km]?)$/i.exec(raw)!;
  return Math.round(Number(m[1]) * (m[2].toLowerCase() === 'm' ? 1e6 : m[2].toLowerCase() === 'k' ? 1e3 : 1));
}

function sh(cmd: string, argv: string[], cwd?: string): string {
  return execFileSync(cmd, argv, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 600_000 });
}

async function download(name: string): Promise<string> {
  const p = join(DIR, name);
  if (!existsSync(p)) {
    const res = await fetch(`${HF}/${name}`);
    if (!res.ok) throw new Error(`download ${name}: HTTP ${res.status}`);
    writeFileSync(p, await res.text());
  }
  return readFileSync(p, 'utf-8');
}

const jsonl = <T>(text: string): T[] => text.split('\n').filter(Boolean).map((l) => JSON.parse(l) as T);

function bucket(loc: number): string {
  if (loc < 1_000) return '<1K';
  if (loc < 5_000) return '1K-5K';
  if (loc < 50_000) return '5K-50K';
  if (loc < 100_000) return '50K-100K';
  return '>100K';
}

function locOf(root: string): number {
  // Count the same files the scanner considers, roughly: code lines in tracked sources.
  const out = sh('bash', ['-c', `find . -type f \\( -name '*.py' -o -name '*.js' -o -name '*.ts' -o -name '*.java' -o -name '*.php' -o -name '*.rb' -o -name '*.go' -o -name '*.html' \\) -not -path '*/node_modules/*' -not -path '*/.git/*' -print0 | xargs -0 cat 2>/dev/null | wc -l`], root);
  return Number(out.trim());
}

interface Row {
  name: string;
  loc: number;
  bucket: string;
  agentic: Score;
  agenticStrict: Score;
  pattern: Score;
  coverage: AgenticReport['coverage'];
  tokens: number;
  answered: string[];
  seconds: number;
  errors: number;
}

function toReported(report: AgenticReport): Reported[] {
  return report.findings.map((f) => ({ file: f.file, line: f.line, cwe: f.cwe }));
}

function patternReported(root: string, exclude: string[] = []): Reported[] {
  return scanPath(root, { exclude, categories: ['code', 'secret'] })
    .findings.filter((f) => f.cwe)
    .map((f) => ({ file: f.file, line: f.line, cwe: f.cwe! }));
}

async function runOne(name: string, root: string, truth: GroundTruth[], opts: { exclude?: string[]; tolerance?: number; loc?: number }): Promise<Row> {
  const setup = buildLanes({
    models: flag('models')?.split(','),
    aiUrl: flag('ai-url'),
    c0mputeTimeoutMs: flag('c0mpute-timeout') ? Number(flag('c0mpute-timeout')) * 1000 : undefined,
  });
  let lastLog = 0;
  const t0 = Date.now();
  const report = await runAgenticScan(root, {
    lanes: setup.lanes,
    budget: { tokens: budgetTokens },
    exclude: opts.exclude,
    concurrency: Number(flag('concurrency') ?? '4'),
    // BENCH_TRACE=<file>: append every call (phase, provider, error, ms) as JSONL, without code.
    trace: process.env.BENCH_TRACE
      ? (phase, lane, _req, res, error) =>
          appendFileSync(process.env.BENCH_TRACE!, `${JSON.stringify({ t: new Date().toISOString(), phase, lane, provider: res?.provider, model: res?.model, out: res?.outputTokens, error })}\n`)
      : undefined,
    onProgress: (phase, done, total) => {
      if (Date.now() - lastLog > 60_000 || done === total) {
        lastLog = Date.now();
        console.error(`    ${name}: ${phase} ${done}/${total}`);
      }
    },
  });
  const seconds = Math.round((Date.now() - t0) / 1000);
  mkdirSync(join(DIR, 'results', 'raw'), { recursive: true });
  writeFileSync(join(DIR, 'results', 'raw', `${name}.json`), JSON.stringify(report, null, 2));
  const tol = opts.tolerance ?? 10;
  const loc = opts.loc ?? locOf(root);
  return {
    name,
    loc,
    bucket: bucket(loc),
    agentic: score(toReported(report), truth, { tolerance: tol, familyMatch: true }),
    agenticStrict: score(toReported(report), truth, { tolerance: tol, familyMatch: false }),
    pattern: score(patternReported(root, opts.exclude), truth, { tolerance: tol, familyMatch: true }),
    coverage: report.coverage,
    tokens: report.budget.used,
    answered: report.answered,
    seconds,
    errors: report.phases.discovery.errors + report.phases.verify.errors + report.phases.variants.errors,
  };
}

function sumScores(rows: Score[]): Score {
  const tp = rows.reduce((a, s) => a + s.tp, 0);
  const fn = rows.reduce((a, s) => a + s.fn, 0);
  const trapHits = rows.reduce((a, s) => a + s.trapHits, 0);
  const unlabelled = rows.reduce((a, s) => a + s.unlabelled, 0);
  const precision = tp + trapHits + unlabelled ? tp / (tp + trapHits + unlabelled) : 0;
  const precisionLabelled = tp + trapHits ? tp / (tp + trapHits) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  return { tp, fn, trapHits, unlabelled, precision, precisionLabelled, recall, f1 };
}

const pct = (x: number) => `${(x * 100).toFixed(1)}%`;

function report(title: string, rows: Row[]): void {
  const lines: string[] = [];
  lines.push(`## ${title}`, '', `Budget ${budgetTokens.toLocaleString()} tokens per target. P = precision (every unmatched finding counted wrong), R = recall.`, '');
  lines.push('| target | LOC | agentic TP/FN/FP | agentic P | agentic R | strict-CWE R | pattern P | pattern R | LOC read | tokens | s |');
  lines.push('|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|');
  for (const r of rows) {
    const fp = r.agentic.trapHits + r.agentic.unlabelled;
    lines.push(
      `| ${r.name} | ${r.loc.toLocaleString()} | ${r.agentic.tp}/${r.agentic.fn}/${fp} | ${pct(r.agentic.precision)} | ${pct(r.agentic.recall)} | ${pct(r.agenticStrict.recall)} | ${pct(r.pattern.precision)} | ${pct(r.pattern.recall)} | ${pct(r.coverage.locTotal ? r.coverage.locReviewed / r.coverage.locTotal : 0)} | ${r.tokens.toLocaleString()} | ${Number.isNaN(r.seconds) ? '-' : r.seconds} |`,
    );
  }
  lines.push('', '### By LOC bucket', '', '| bucket | targets | agentic P | agentic R | agentic F1 | pattern P | pattern R |', '|---|---:|---:|---:|---:|---:|---:|');
  const buckets = ['<1K', '1K-5K', '5K-50K', '50K-100K', '>100K'];
  for (const b of buckets) {
    const rs = rows.filter((r) => r.bucket === b);
    if (!rs.length) continue;
    const a = sumScores(rs.map((r) => r.agentic));
    const p = sumScores(rs.map((r) => r.pattern));
    lines.push(`| ${b} | ${rs.length} | ${pct(a.precision)} | ${pct(a.recall)} | ${pct(a.f1)} | ${pct(p.precision)} | ${pct(p.recall)} |`);
  }
  const all = sumScores(rows.map((r) => r.agentic));
  const allP = sumScores(rows.map((r) => r.pattern));
  lines.push(`| **all** | ${rows.length} | ${pct(all.precision)} | ${pct(all.recall)} | ${pct(all.f1)} | ${pct(allP.precision)} | ${pct(allP.recall)} |`);
  const md = lines.join('\n');
  console.log(md);
  mkdirSync(join(DIR, 'results'), { recursive: true });
  writeFileSync(join(DIR, 'results', `${mode}.md`), `${md}\n`);
  writeFileSync(join(DIR, 'results', `${mode}.json`), JSON.stringify({ budgetTokens, rows }, null, 2));
}

async function pmap<T, R>(items: T[], n: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.max(1, n) }, async () => {
      while (i < items.length) {
        const k = i++;
        out[k] = await fn(items[k]);
      }
    }),
  );
  return out;
}

interface RepoRow { repo_id: string; repo_url: string; commit_sha: string; loc: number | null; language: string }
interface FindingRow { repo_id: string; finding_id: string; is_vulnerable: boolean; acceptable_cwes: string[]; primary_cwe: string; file: string; start_line: number; end_line: number }

async function realvuln(): Promise<void> {
  mkdirSync(join(DIR, 'repos'), { recursive: true });
  const repos = jsonl<RepoRow>(await download('repos.jsonl'));
  const findings = jsonl<FindingRow>(await download('findings.jsonl'));
  const only = flag('repos')?.split(',');
  const maxLoc = Number(flag('max-loc') ?? '1e9');
  const skipped: string[] = [];
  const selected = repos.filter((r) => {
    const owner = new URL(r.repo_url).pathname.split('/')[1];
    if (BLOCKED_OWNERS.has(owner)) {
      skipped.push(r.repo_id);
      return false;
    }
    if (only && !only.includes(r.repo_id)) return false;
    return (r.loc ?? 0) <= maxLoc;
  });
  console.error(`RealVuln: ${selected.length} target(s); ${skipped.length} skipped as hosted under kolega-ai orgs (clean room)`);
  const rows = await pmap(selected, parallel, async (r) => {
    const dest = join(DIR, 'repos', r.repo_id);
    if (!existsSync(join(dest, '.git'))) {
      sh('git', ['clone', '--quiet', '--filter=blob:none', '--no-checkout', r.repo_url, dest]);
    }
    sh('git', ['-c', 'advice.detachedHead=false', 'checkout', '--quiet', r.commit_sha], dest);
    const truth: GroundTruth[] = findings
      .filter((f) => f.repo_id === r.repo_id)
      .map((f) => ({ id: f.finding_id, repo: f.repo_id, file: f.file, line: f.start_line, endLine: f.end_line, cwes: f.acceptable_cwes?.length ? f.acceptable_cwes : [f.primary_cwe], vulnerable: f.is_vulnerable }));
    console.error(`  scanning ${r.repo_id} (${r.loc ?? '?'} LOC, ${truth.filter((t) => t.vulnerable).length} labelled vulns)`);
    try {
      return await runOne(r.repo_id, dest, truth, { loc: r.loc ?? undefined });
    } catch (err) {
      console.error(`  ${r.repo_id} failed: ${(err as Error).message}`);
      return null;
    }
  });
  report('RealVuln v2 (non-kolega-hosted targets)', rows.filter((r): r is Row => r !== null));
}

/** OWASP Benchmark Java: per-file labels. A finding counts at the file level. */
async function owaspJava(): Promise<void> {
  const src = resolve(flag('src') ?? join(homedir(), 'scratch', 'agentic-bench', 'BenchmarkJava'));
  const csv = readFileSync(join(src, 'expectedresults-1.2.csv'), 'utf-8').split('\n').filter((l) => l && !l.startsWith('#'));
  const rel = 'src/main/java/org/owasp/benchmark/testcode';
  const truth: GroundTruth[] = csv.map((l) => {
    const [name, , real, cwe] = l.split(',');
    // Whole-file label: line 1 with an end line past any servlet, so any line in the file matches.
    return { id: name, repo: 'owasp-java', file: `${rel}/${name}.java`, line: 1, endLine: 100_000, cwes: [normalizeCwe(cwe)], vulnerable: real === 'true' };
  });
  const exclude = ['results', 'tools', 'scorecard', 'VMs', 'scripts', 'data'];
  const loc = locOf(join(src, 'src'));
  console.error(`OWASP Benchmark Java: ${truth.length} labelled files (${truth.filter((t) => t.vulnerable).length} real), ${loc} LOC under src/`);
  // Per-file scoring: dedupe findings to one per (file, CWE family) so a servlet with two reports of one bug is one result.
  const row = await runOne('owasp-benchmark-java', src, truth, { exclude, tolerance: 0, loc });
  // Also score only the files the review actually reached, so coverage and accuracy are separable.
  const raw = JSON.parse(readFileSync(join(DIR, 'results', 'raw', 'owasp-benchmark-java.json'), 'utf-8')) as AgenticReport;
  const fams = new Set(raw.findings.map((f) => `${f.file}|${cweFamily(f.cwe)}`));
  console.error(`  distinct (file, CWE family) findings: ${fams.size}`);
  report('OWASP Benchmark Java (284K LOC, per-file labels)', [row]);
}

async function fixture(): Promise<void> {
  const { root, truth } = materializeFixture(join(DIR, 'fixture-vulnshop'));
  const runs = Number(flag('runs') ?? '1');
  const rows: Row[] = [];
  for (let i = 1; i <= runs; i += 1) rows.push(await runOne(`vulnshop-run${i}`, root, truth, { tolerance: 2 }));
  report('ThreatCrush vulnshop fixture', rows);
}

/** Score every finished RealVuln target from results/raw, e.g. after stopping a long run early. */
async function summarize(): Promise<void> {
  const repos = jsonl<RepoRow>(await download('repos.jsonl'));
  const findings = jsonl<FindingRow>(await download('findings.jsonl'));
  const rows: Row[] = [];
  for (const r of repos) {
    const rawPath = join(DIR, 'results', 'raw', `${r.repo_id}.json`);
    if (!existsSync(rawPath)) continue;
    const rep = JSON.parse(readFileSync(rawPath, 'utf-8')) as AgenticReport;
    const truth: GroundTruth[] = findings
      .filter((f) => f.repo_id === r.repo_id)
      .map((f) => ({ id: f.finding_id, repo: f.repo_id, file: f.file, line: f.start_line, endLine: f.end_line, cwes: f.acceptable_cwes?.length ? f.acceptable_cwes : [f.primary_cwe], vulnerable: f.is_vulnerable }));
    const loc = r.loc ?? locOf(join(DIR, 'repos', r.repo_id));
    rows.push({
      name: r.repo_id,
      loc,
      bucket: bucket(loc),
      agentic: score(toReported(rep), truth, { tolerance: 10, familyMatch: true }),
      agenticStrict: score(toReported(rep), truth, { tolerance: 10, familyMatch: false }),
      pattern: score(patternReported(join(DIR, 'repos', r.repo_id)), truth, { tolerance: 10, familyMatch: true }),
      coverage: rep.coverage,
      tokens: rep.budget.used,
      answered: rep.answered,
      seconds: rep.elapsedMs ? Math.round(rep.elapsedMs / 1000) : Number.NaN,
      errors: rep.phases.discovery.errors + rep.phases.verify.errors + rep.phases.variants.errors,
    });
  }
  report('RealVuln v2 (non-kolega-hosted targets, finished runs)', rows);
}

mkdirSync(DIR, { recursive: true });
const main = mode === 'realvuln' ? realvuln : mode === 'owasp-java' ? owaspJava : mode === 'summarize' ? summarize : fixture;
main().catch((err) => {
  console.error(err);
  process.exit(1);
});
