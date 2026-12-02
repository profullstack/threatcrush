/**
 * The agentic SAST driver: threat model -> discovery -> verification ->
 * triage -> variant hunt, under one token budget.
 *
 * Scale is handled by ordering, not by hoping the model copes: the threat
 * model ranks every window of every file, discovery reads them best-first
 * until its share of the budget is spent, and the files it never reached get
 * a cheap sink sweep (each dangerous call site checked in a small window by
 * the verifier) instead of nothing. A 500K-LOC repository therefore produces
 * the findings of its riskiest code plus an honest coverage figure, not zero.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildChunks, estimateTokens, renderLines } from './chunk';
import { CWE, SINK_CWE, cweFamily, cweInfo, normalizeCwe } from './cwe';
import { maskFile } from './mask';
import {
  DISCOVERY_SYSTEM,
  THREAT_SYSTEM,
  VERIFY_SYSTEM,
  discoveryUser,
  enforceCitation,
  parseDiscovery,
  parseHypotheses,
  parseVerify,
  verifyUser,
} from './prompts';
import { buildThreatModel } from './repomap';
import type {
  AgenticFinding,
  AgenticOptions,
  AgenticReport,
  Candidate,
  Chunk,
  Llm,
  LlmRequest,
  LlmResponse,
  PhaseStats,
  Severity,
  ThreatModel,
  Vote,
} from './types';

type Phase = 'threatModel' | 'discovery' | 'verify' | 'variants';

const SEV_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export const DEFAULT_BUDGET = 400_000;

/** Fatal-for-this-lane errors: no point sending the next chunk. */
const LANE_DEAD = /\b(401|403)\b|invalid api key|unauthori[sz]ed|ECONNREFUSED|ENOTFOUND|daily limit|no usable model|credit balance|billing/i;
/** Busy, not broken: wait and try again. */
const TRANSIENT = /\b(429|5\d\d)\b|parked|capacity|rate limit|overloaded|concurrent connections|timed? ?out|timeout|stall|ECONNRESET|socket hang up|no free node|fetch failed|empty answer/i;

/**
 * Token budget with per-phase shares. Unused share rolls forward: what
 * discovery does not spend, verification and the variant hunt may.
 */
export class TokenBudget {
  used = 0;
  private reserved = 0;
  private readonly caps: Record<Phase, number>;
  private readonly spent: Record<Phase, number> = { threatModel: 0, discovery: 0, verify: 0, variants: 0 };

  constructor(
    readonly total: number,
    shares: { discovery: number; verify: number; variants: number },
  ) {
    const tm = Math.min(4_000, total * 0.02);
    this.caps = {
      threatModel: tm,
      discovery: (total - tm) * shares.discovery,
      verify: (total - tm) * shares.verify,
      variants: (total - tm) * shares.variants,
    };
  }

  /** Phases earlier than `phase` may have left budget behind; it rolls into this one. */
  private capFor(phase: Phase): number {
    const order: Phase[] = ['threatModel', 'discovery', 'verify', 'variants'];
    let cap = 0;
    for (const p of order) {
      cap += this.caps[p];
      if (p === phase) break;
      cap -= this.spent[p];
    }
    return cap;
  }

  remaining(phase: Phase): number {
    return Math.min(this.total - this.used - this.reserved, this.capFor(phase) - this.spent[phase]);
  }

  reserve(phase: Phase, estimate: number): boolean {
    if (estimate > this.remaining(phase)) return false;
    this.reserved += estimate;
    return true;
  }

  settle(phase: Phase, estimate: number, actual: number): void {
    this.reserved -= estimate;
    this.used += actual;
    this.spent[phase] += actual;
  }
}

function newStats(): PhaseStats {
  return { calls: 0, errors: 0, inputTokens: 0, outputTokens: 0, ms: 0 };
}

async function pool<T>(items: Iterable<T>, size: number, fn: (item: T) => Promise<boolean | void>): Promise<void> {
  const it = items[Symbol.iterator]();
  let stop = false;
  const workers = Array.from({ length: Math.max(1, size) }, async () => {
    while (!stop) {
      const next = it.next();
      if (next.done) return;
      if ((await fn(next.value)) === false) stop = true;
    }
  });
  await Promise.all(workers);
}

function idFor(file: string, line: number, cwe: string): string {
  return `TC-AG-${createHash('sha256').update(`${file}:${line}:${cweFamily(cwe)}`).digest('hex').slice(0, 10)}`;
}

/** Dangerous callee names the variant hunt prefers when a sink has several calls. */
const DANGEROUS_CALLEES = new Set([
  'execute', 'executemany', 'executescript', 'raw', 'extra', 'query', 'exec', 'eval', 'system', 'popen', 'Popen',
  'run', 'call', 'check_output', 'check_call', 'getoutput', 'execSync', 'spawn', 'spawnSync', 'loads', 'load',
  'unsafe_load', 'unserialize', 'decode', 'render_template_string', 'from_string', 'Template', 'mark_safe', 'Markup',
  'open', 'send_file', 'send_from_directory', 'sendFile', 'readFile', 'readFileSync', 'createReadStream',
  'redirect', 'urlopen', 'fromstring', 'parse', 'XMLParser', 'md5', 'sha1', 'HttpResponse', 'write', 'Function',
  'get', 'post', 'request', 'fetch', 'file_get_contents', 'include', 'shell_exec', 'passthru',
]);

/** Pull the call to hunt for out of a quoted sink, e.g. `cursor.execute(q)` -> `.execute(`. */
export function variantPattern(sink: string): RegExp | null {
  const calls = [...sink.matchAll(/([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/g)].map((m) => m[1]);
  if (calls.length > 0) {
    const pick = calls.find((c) => DANGEROUS_CALLEES.has(c.split('.').pop()!)) ?? calls[0];
    const parts = pick.split('.');
    const last = parts.pop()!;
    if (last.length < 3 && parts.length === 0) return null;
    const escaped = last.replace(/[$]/g, '\\$');
    // Keep one level of receiver for very common names so `.get(` does not match every dict read.
    if (['get', 'post', 'open', 'run', 'call', 'load', 'parse', 'write', 'request', 'decode', 'query'].includes(last) && parts.length) {
      const recv = parts.pop()!.replace(/[$]/g, '\\$');
      return new RegExp(`\\b${recv}\\.${escaped}\\s*\\(`);
    }
    return new RegExp(`${parts.length ? '\\.' : '\\b'}${escaped}\\s*\\(`);
  }
  const assign = /\.(innerHTML|outerHTML)\s*=/.exec(sink);
  if (assign) return new RegExp(`\\.${assign[1]}\\s*=`);
  if (/\|\s*safe\b/.test(sink)) return /\|\s*safe\b/;
  if (/debug\s*=\s*True/i.test(sink)) return /debug\s*=\s*True/i;
  return null;
}

export async function runAgenticScan(root: string, opts: AgenticOptions): Promise<AgenticReport> {
  if (opts.lanes.length === 0) throw new Error('agentic scan needs at least one model lane');
  const now = opts.now ?? Date.now;
  const started = now();
  const totalBudget = opts.budget?.tokens ?? DEFAULT_BUDGET;
  const budget = new TokenBudget(totalBudget, {
    discovery: opts.budget?.discoveryShare ?? 0.6,
    verify: opts.budget?.verifyShare ?? 0.3,
    variants: opts.budget?.variantShare ?? 0.1,
  });
  const concurrency = (opts.concurrency ?? 4) * opts.lanes.length;
  const phases: Record<Phase, PhaseStats> = {
    threatModel: newStats(),
    discovery: newStats(),
    verify: newStats(),
    variants: newStats(),
  };
  const errors: string[] = [];
  const answered = new Map<string, number>();
  const deadLanes = new Set<string>();

  // ─── Phase 1: repo map + threat model ────────────────────────────────────
  opts.onProgress?.('threat-model', 0, 1);
  const model: ThreatModel = buildThreatModel(root, { exclude: opts.exclude, includeTests: opts.includeTests });
  const fileInfo = new Map(model.files.map((f) => [f.path, f]));
  const fileLines = new Map<string, string[]>();
  const linesOf = (file: string): string[] => {
    let l = fileLines.get(file);
    if (!l) {
      try {
        l = maskFile(readFileSync(join(root, file), 'utf-8').split('\n'));
      } catch {
        l = [];
      }
      fileLines.set(file, l);
    }
    return l;
  };

  const importedBy = new Map<string, string[]>();
  for (const f of model.files) for (const imp of f.imports) importedBy.set(imp, [...(importedBy.get(imp) ?? []), f.path]);
  const neighboursOf = (file: string): string[] => [...new Set([...(fileInfo.get(file)?.imports ?? []), ...(importedBy.get(file) ?? [])])].slice(0, 12);

  // Capacity is shared: when any call hears "busy", every worker waits, so a
  // saturated provider slows the scan down instead of failing it to zero.
  let pauseUntil = 0;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const maxRetries = opts.maxRetries ?? 8;
  // Adaptive concurrency (AIMD): a 429 halves the calls allowed in flight and
  // successes creep it back up. Paid APIs cap concurrent connections per key
  // (two on ours), and pushing past that only buys more 429s.
  const maxInFlight = Math.max(1, (opts.concurrency ?? 4) * opts.lanes.length);
  let cap = maxInFlight;
  let inFlight = 0;
  let okStreak = 0;

  async function call(lane: Llm, phase: Phase, req: LlmRequest): Promise<LlmResponse | null> {
    if (deadLanes.has(lane.label)) return null;
    const estimate = estimateTokens(req.system) + estimateTokens(req.user) + req.maxTokens;
    if (!budget.reserve(phase, estimate)) return null;
    const t0 = now();
    const stats = phases[phase];
    stats.calls += 1;
    try {
      for (let attempt = 0; ; attempt += 1) {
        const wait = pauseUntil - now();
        if (wait > 0) await sleep(wait);
        if (deadLanes.has(lane.label)) {
          budget.settle(phase, estimate, 0);
          return null;
        }
        while (inFlight >= cap) await sleep(250);
        inFlight += 1;
        try {
          let res: LlmResponse;
          try {
            res = await lane.generate(req);
          } finally {
            inFlight -= 1;
          }
          if (++okStreak >= 10 && cap < maxInFlight) {
            cap += 1;
            okStreak = 0;
          }
          const actual = (res.inputTokens || estimate - req.maxTokens) + (res.outputTokens || estimateTokens(res.text));
          budget.settle(phase, estimate, actual);
          stats.inputTokens += res.inputTokens;
          stats.outputTokens += res.outputTokens;
          answered.set(`${res.provider}:${res.model}`, (answered.get(`${res.provider}:${res.model}`) ?? 0) + 1);
          opts.trace?.(phase, lane.label, req, res);
          return res;
        } catch (err) {
          const full = `${lane.label}: ${(err as Error).message}`;
          const msg = full.slice(0, 300);
          opts.trace?.(phase, lane.label, req, null, msg);
          const dead = LANE_DEAD.test(full);
          if (!dead && TRANSIENT.test(full) && attempt < maxRetries) {
            stats.retries = (stats.retries ?? 0) + 1;
            okStreak = 0;
            if (/\b429\b|concurrent|rate limit/i.test(full)) cap = Math.max(1, Math.floor(cap / 2));
            // Wait for the SOONEST provider to come back, not the first one named:
            // "c0mpute: parked 476s ...; anthropic: parked 56s" means 56 s.
            const parks = [...full.matchAll(/parked (\d+)s/g)].map((m) => Number(m[1]) * 1000);
            const parked = parks.length ? Math.min(...parks) : 0;
            const backoff = Math.max(parked, Math.min(60_000, 2_000 * 2 ** attempt));
            pauseUntil = Math.max(pauseUntil, now() + backoff);
            continue;
          }
          budget.settle(phase, estimate, 0);
          stats.errors += 1;
          if (errors.length < 20) errors.push(msg);
          if (dead) deadLanes.add(lane.label);
          return null;
        }
      }
    } finally {
      stats.ms += now() - t0;
    }
  }

  let hypotheses = '';
  if (opts.modelThreatModel !== false) {
    const top = [...model.files]
      .filter((f) => !f.isTest && !f.isDoc)
      .sort((a, b) => b.priority - a.priority)
      .slice(0, 30)
      .map(
        (f) =>
          `${f.path} (${f.loc} LOC; entry ${f.entryLines.length}, sources ${f.sourceLines.length}, sinks ${[
            ...new Set(f.sinkLines.map((s) => s.kind)),
          ].join('/') || 'none'})`,
      )
      .join('\n');
    const res = await call(opts.lanes[0], 'threatModel', {
      system: THREAT_SYSTEM,
      user: `${model.summary}\n\nHighest-risk files:\n${top}`,
      maxTokens: 1000,
      temperature: 0.2,
      json: true,
      feature: 'threatcrush-agentic-threat-model',
    });
    if (res) {
      const h = parseHypotheses(res.text);
      if (h.length) hypotheses = h.map((x) => `- ${x}`).join('\n');
    }
  }
  opts.onProgress?.('threat-model', 1, 1);

  // ─── Phase 2: discovery ──────────────────────────────────────────────────
  const chunks = buildChunks(model, { maxTokens: opts.chunkTokens ?? 3500, includeTests: opts.includeTests });
  const reviewed = new Map<string, [number, number][]>();
  const candidates: Candidate[] = [];
  let chunksDone = 0;
  let truncated = false;

  const renderChunk = (chunk: Chunk): string =>
    chunk.parts
      .map((p) => {
        const lines = linesOf(p.file);
        return `=== FILE: ${p.file} (lines ${p.startLine}-${Math.min(p.endLine, lines.length)} of ${lines.length}) ===\n${renderLines(lines, p.startLine, p.endLine)}`;
      })
      .join('\n\n');

  const chunkCost = (chunk: Chunk) => chunk.tokens + estimateTokens(DISCOVERY_SYSTEM) + estimateTokens(model.summary + hypotheses) + 3000 + 200;
  const alreadyFor = (chunk: Chunk): string[] =>
    candidates
      .filter((c) => chunk.parts.some((p) => p.file === c.file && c.line >= p.startLine && c.line <= p.endLine))
      .map((c) => `- ${c.file}:${c.line} ${c.cwe} ${c.title}`)
      .filter((v, i, a) => a.indexOf(v) === i)
      .slice(0, 40);

  async function discoveryPass(pass: number): Promise<void> {
    const tasks = function* () {
      for (const chunk of chunks) for (const lane of opts.lanes) yield { chunk, lane };
    };
    const chunkLanesDone = new Map<string, number>();
    await pool(tasks(), concurrency, async ({ chunk, lane }) => {
      if (deadLanes.size === opts.lanes.length) return false;
      const code = renderChunk(chunk);
      const res = await call(lane, 'discovery', {
        system: DISCOVERY_SYSTEM,
        user: discoveryUser(model.summary, hypotheses, code, pass > 1 ? alreadyFor(chunk) : []),
        maxTokens: 3000,
        temperature: pass === 1 ? 0.1 : 0.4,
        json: true,
        feature: 'threatcrush-agentic-discovery',
      });
      if (!res) {
        if (pass === 1 && budget.remaining('discovery') < estimateTokens(code) + 3000) truncated = true;
        return deadLanes.has(lane.label) && deadLanes.size === opts.lanes.length ? false : undefined;
      }
      if (pass === 1) {
        for (const p of chunk.parts) {
          const r = reviewed.get(p.file) ?? [];
          r.push([p.startLine, p.endLine]);
          reviewed.set(p.file, r);
        }
      }
      const files = chunk.parts.map((p) => p.file);
      for (const c of parseDiscovery(res.text, files, lane.label)) {
        const inPart = chunk.parts.some((p) => p.file === c.file && c.line >= p.startLine - 2 && c.line <= p.endLine + 2);
        if (inPart) candidates.push(c);
      }
      const n = (chunkLanesDone.get(chunk.id) ?? 0) + 1;
      chunkLanesDone.set(chunk.id, n);
      if (n === 1 && pass === 1) chunksDone += 1;
      opts.onProgress?.(pass === 1 ? 'discovery' : `discovery pass ${pass}`, pass === 1 ? chunksDone : n, chunks.length);
    });
  }

  await discoveryPass(1);
  // Small and mid-size repos: spend leftover discovery budget on complementary passes.
  // A second reader told what the first found reliably reports things the first skipped.
  const maxPasses = Math.max(1, opts.discoveryPasses ?? 3);
  for (let pass = 2; pass <= maxPasses && !truncated && chunksDone === chunks.length; pass += 1) {
    const cost = chunks.reduce((a, c) => a + chunkCost(c), 0) * opts.lanes.length;
    if (budget.remaining('discovery') < cost) break;
    await discoveryPass(pass);
  }
  if (chunksDone < chunks.length) truncated = true;

  const isReviewed = (file: string, line: number) =>
    (reviewed.get(file) ?? []).some(([a, b]) => line >= a && line <= b);

  // Sink sweep: what discovery never reached gets each risky call site checked in a small window.
  const sweep: Candidate[] = [];
  const sweptFiles = new Set<string>();
  if (truncated) {
    const risky = model.files
      .filter((f) => !f.isTest && !f.isDoc && f.sinkLines.length > 0 && (f.sourceLines.length > 0 || f.reachable || f.sastLines.length > 0))
      .sort((a, b) => b.priority - a.priority);
    for (const f of risky) {
      for (const s of f.sinkLines) {
        const cwe = SINK_CWE[s.kind];
        if (!cwe || isReviewed(f.path, s.line)) continue;
        sweep.push({
          file: f.path,
          line: s.line,
          cwe,
          title: `Possible ${cweInfo(cwe).name}`,
          severity: cweInfo(cwe).severity,
          source: '',
          sink: (linesOf(f.path)[s.line - 1] ?? '').trim().slice(0, 200),
          description: `${s.kind} sink in a file the full review did not reach; check whether untrusted input reaches it.`,
          confidence: 0.3,
          foundBy: 'threat-model',
          origin: 'sink-sweep',
        });
        sweptFiles.add(f.path);
      }
    }
  }

  // ─── Phase 3: verification ───────────────────────────────────────────────
  const merged = mergeCandidates(candidates);
  merged.sort(
    (a, b) =>
      b.lanes.size - a.lanes.size ||
      SEV_RANK[b.c.severity] - SEV_RANK[a.c.severity] ||
      b.c.confidence - a.c.confidence,
  );
  // Pattern-SAST hits the models did not raise: cheap to verify, and the verifier drops the noise.
  const patternCands: Candidate[] = [];
  for (const f of opts.noPatternCandidates ? [] : model.files) {
    if (f.isTest || f.isDoc) continue;
    for (const h of f.sastLines) {
      if (merged.some((m) => m.c.file === f.path && Math.abs(m.c.line - h.line) <= 3)) continue;
      if (patternCands.some((p) => p.file === f.path && Math.abs(p.line - h.line) <= 3)) continue;
      const cwe = h.cwe ? normalizeCwe(h.cwe) : 'CWE-20';
      patternCands.push({
        file: f.path,
        line: h.line,
        cwe,
        title: cweInfo(cwe).name,
        severity: cweInfo(cwe).severity,
        source: '',
        sink: (linesOf(f.path)[h.line - 1] ?? '').trim().slice(0, 200),
        description: `pattern rule ${h.ruleId} matched here; check whether it is a real, reachable issue.`,
        confidence: 0.3,
        foundBy: 'pattern-sast',
        origin: 'pattern',
      });
    }
  }
  patternCands.sort((a, b) => (fileInfo.get(b.file)?.priority ?? 0) - (fileInfo.get(a.file)?.priority ?? 0));
  const sweepFiltered = sweep.filter((sw) => !patternCands.some((p) => p.file === sw.file && Math.abs(p.line - sw.line) <= 3));
  const queue = [...merged.map((m) => m.c), ...patternCands.slice(0, 150), ...sweepFiltered];
  const dropped: AgenticReport['dropped'] = [];
  const confirmed: { c: Candidate; votes: Vote[]; line: number; sourceLine?: number; answer: ReturnType<typeof parseVerify>[] }[] = [];

  async function verify(c: Candidate, phase: Phase): Promise<{ votes: Vote[]; line?: number; sourceLine?: number; answers: ReturnType<typeof parseVerify>[] }> {
    const lines = linesOf(c.file);
    const from = Math.max(1, c.line - 40);
    const to = Math.min(lines.length, c.line + 40);
    const header = from > 16 ? `${renderLines(lines, 1, 15)}\n   ... |\n` : '';
    const code = `${header}${renderLines(lines, from, to, new Set([c.line]))}`;
    const votes: Vote[] = [];
    const answers: ReturnType<typeof parseVerify>[] = [];
    let line: number | undefined;
    let sourceLine: number | undefined;
    await Promise.all(
      opts.lanes.map(async (lane) => {
        const res = await call(lane, phase, {
          system: VERIFY_SYSTEM,
          user: verifyUser(c, code),
          // Room for models that think before answering (claude-haiku-5-5
          // does by default): at 500 the thinking alone used the cap and the
          // answer came back empty.
          maxTokens: 1200,
          temperature: 0,
          json: true,
          feature: 'threatcrush-agentic-verify',
        });
        if (!res) {
          votes.push({ lane: lane.label, provider: '', model: '', verdict: 'error', confidence: 0, reason: 'no answer (budget, error or dead lane)' });
          return;
        }
        const a = parseVerify(res.text, c.cwe);
        // A CWE number the table does not know (CWE-50 for pickle) loses to the candidate's known one.
        if (!CWE[a.cwe] && CWE[c.cwe]) a.cwe = c.cwe;
        const cite = enforceCitation(lines, c, a, neighboursOf(c.file).map(linesOf));
        if (cite.ok) {
          if (cite.path) a.path = cite.path;
          line ??= cite.line;
          sourceLine ??= cite.sourceLine;
          answers.push(a);
          votes.push({ lane: lane.label, provider: res.provider, model: res.model, verdict: 'confirmed', confidence: a.confidence, reason: a.reason });
        } else {
          votes.push({
            lane: lane.label,
            provider: res.provider,
            model: res.model,
            verdict: a.verdict === 'confirmed' ? 'dropped' : 'rejected',
            confidence: a.confidence,
            reason: cite.reason,
          });
        }
      }),
    );
    return { votes, line, sourceLine, answers };
  }

  let verified = 0;
  await pool(queue, opts.concurrency ?? 4, async (c) => {
    if (deadLanes.size === opts.lanes.length) {
      dropped.push({ candidate: c, reason: 'not verified: every model lane failed' });
      return;
    }
    const r = await verify(c, 'verify');
    verified += 1;
    opts.onProgress?.('verify', verified, queue.length);
    if (r.votes.every((v) => v.verdict === 'error')) {
      dropped.push({ candidate: c, reason: 'not verified: budget exhausted or model error' });
      return;
    }
    if (r.line && r.answers.length > 0) {
      confirmed.push({ c, votes: r.votes, line: r.line, sourceLine: r.sourceLine, answer: r.answers });
    } else {
      dropped.push({ candidate: c, reason: r.votes.find((v) => v.verdict !== 'error')?.reason ?? 'rejected' });
    }
  });

  // ─── Phase 4: triage ─────────────────────────────────────────────────────
  let findings = triage(confirmed, opts.consensus ?? 'any', dropped);

  // ─── Phase 5: variant hunt ───────────────────────────────────────────────
  if (!opts.noVariants && findings.length > 0) {
    const known = (file: string, line: number) =>
      findings.some((f) => f.file === file && Math.abs(f.line - line) <= 3) ||
      queue.some((c) => c.file === file && Math.abs(c.line - line) <= 3);
    const variants: Candidate[] = [];
    const codeFiles = [...model.files].filter((f) => !f.isTest && !f.isDoc).sort((a, b) => b.priority - a.priority);
    for (const f of findings) {
      const re = variantPattern(f.sink);
      if (!re) continue;
      let n = 0;
      for (const info of codeFiles) {
        if (n >= 10) break;
        const lines = linesOf(info.path);
        for (let i = 0; i < lines.length && n < 10; i += 1) {
          const text = lines[i].length > 400 ? lines[i].slice(0, 400) : lines[i];
          if (!re.test(text) || known(info.path, i + 1)) continue;
          if (variants.some((v) => v.file === info.path && Math.abs(v.line - (i + 1)) <= 3)) continue;
          variants.push({
            file: info.path,
            line: i + 1,
            cwe: f.cwe,
            title: f.title,
            severity: f.severity,
            source: '',
            sink: text.trim().slice(0, 200),
            description: `Same sink pattern as confirmed ${f.id} (${f.file}:${f.line}): ${f.message}`.slice(0, 400),
            confidence: 0.4,
            foundBy: 'variant-hunt',
            origin: 'variant',
            variantOf: f.id,
          });
          n += 1;
        }
      }
    }
    const vConfirmed: typeof confirmed = [];
    let vDone = 0;
    await pool(variants, opts.concurrency ?? 4, async (c) => {
      const r = await verify(c, 'variants');
      vDone += 1;
      opts.onProgress?.('variants', vDone, variants.length);
      if (r.line && r.answers.length > 0) vConfirmed.push({ c, votes: r.votes, line: r.line, sourceLine: r.sourceLine, answer: r.answers });
      else dropped.push({ candidate: c, reason: r.votes.find((v) => v.verdict !== 'error')?.reason ?? 'not verified: budget exhausted' });
    });
    findings = dedupeFindings([...findings, ...triage(vConfirmed, opts.consensus ?? 'any', dropped)]);
  }

  findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.confidence - a.confidence || a.file.localeCompare(b.file) || a.line - b.line);

  // ─── Coverage ────────────────────────────────────────────────────────────
  const codeFiles = model.files.filter((f) => opts.includeTests || (!f.isTest && !f.isDoc));
  let locReviewed = 0;
  for (const [file, ranges] of reviewed) {
    const covered = new Set<number>();
    const max = fileInfo.get(file)?.loc ?? 0;
    for (const [a, b] of ranges) for (let n = a; n <= Math.min(b, max); n += 1) covered.add(n);
    locReviewed += covered.size;
  }
  const risky = codeFiles.filter((f) => f.sinkLines.length > 0 || f.sastLines.length > 0);

  return {
    root,
    findings,
    dropped,
    threatModel: {
      totals: model.totals,
      languages: model.languages,
      entryPoints: model.entryPoints.slice(0, 50),
      summary: model.summary + (hypotheses ? `\nHypotheses:\n${hypotheses}` : ''),
      sinkCounts: model.sinkCounts,
    },
    coverage: {
      filesTotal: codeFiles.length,
      filesReviewed: reviewed.size,
      locTotal: codeFiles.reduce((a, f) => a + f.loc, 0),
      locReviewed,
      riskyFiles: risky.length,
      riskyReviewed: risky.filter((f) => reviewed.has(f.path)).length,
      sweptFiles: sweptFiles.size,
      truncated,
    },
    phases,
    lanes: opts.lanes.map((l) => l.label),
    answered: [...answered].map(([k, n]) => `${k} x${n}`),
    budget: { tokens: totalBudget, used: budget.used },
    errors,
    elapsedMs: now() - started,
  };
}

/** Same file, same CWE family, within 3 lines: one candidate, remembering every lane that saw it. */
export function mergeCandidates(cands: readonly Candidate[]): { c: Candidate; lanes: Set<string> }[] {
  const out: { c: Candidate; lanes: Set<string> }[] = [];
  for (const c of cands) {
    const hit = out.find((m) => m.c.file === c.file && cweFamily(m.c.cwe) === cweFamily(c.cwe) && Math.abs(m.c.line - c.line) <= 3);
    if (hit) {
      hit.lanes.add(c.foundBy);
      if (c.confidence > hit.c.confidence) hit.c = { ...c };
      if (SEV_RANK[c.severity] > SEV_RANK[hit.c.severity]) hit.c.severity = c.severity;
    } else {
      out.push({ c: { ...c }, lanes: new Set([c.foundBy]) });
    }
  }
  return out;
}

function voterKey(v: Vote): string {
  return `${v.provider}:${v.model}`;
}

/**
 * Votes -> findings. Agreement is counted over distinct (provider, model)
 * pairs that actually answered, so two lanes that both fell back to the same
 * paid model count as one opinion, not two.
 */
export function triage(
  confirmed: { c: Candidate; votes: Vote[]; line: number; sourceLine?: number; answer: ReturnType<typeof parseVerify>[] }[],
  consensus: 'any' | 'majority',
  dropped: AgenticReport['dropped'],
): AgenticFinding[] {
  const out: AgenticFinding[] = [];
  for (const { c, votes, line, sourceLine, answer } of confirmed) {
    const voters = new Set(votes.filter((v) => v.verdict !== 'error').map(voterKey));
    const confirmers = new Set(votes.filter((v) => v.verdict === 'confirmed').map(voterKey));
    if (consensus === 'majority' && confirmers.size * 2 <= voters.size) {
      dropped.push({ candidate: c, reason: `no majority: ${confirmers.size}/${voters.size} models confirmed` });
      continue;
    }
    const a = answer[0];
    const cwe = a.cwe && a.cwe !== 'CWE-20' ? a.cwe : c.cwe;
    const sevs = answer.map((x) => x.severity);
    const severity = sevs.sort((x, y) => SEV_RANK[y] - SEV_RANK[x])[0] ?? c.severity;
    const meanConf = answer.reduce((s, x) => s + x.confidence, 0) / answer.length;
    const agreement = voters.size ? confirmers.size / voters.size : 1;
    const confidence = Math.round(Math.min(1, meanConf * (0.5 + 0.5 * agreement)) * 100) / 100;
    out.push({
      id: idFor(c.file, line, cwe),
      file: c.file,
      line,
      endLine: line,
      cwe,
      title: c.origin === 'sink-sweep' || c.origin === 'pattern' ? cweInfo(cwe).name : c.title,
      severity,
      confidence,
      message: a.reason || c.description,
      source: a.sourceCode || c.source,
      sourceLine,
      sink: a.sinkCode,
      path: a.path,
      excerpt: a.sinkCode,
      origin: c.origin,
      variantOf: c.variantOf,
      agreement: { confirmed: confirmers.size, voted: voters.size, lanes: [...confirmers] },
      votes,
    });
  }
  return dedupeFindings(out);
}

export function dedupeFindings(findings: AgenticFinding[]): AgenticFinding[] {
  const out: AgenticFinding[] = [];
  for (const f of findings) {
    const hit = out.find((o) => o.file === f.file && cweFamily(o.cwe) === cweFamily(f.cwe) && Math.abs(o.line - f.line) <= 2);
    if (!hit) {
      out.push(f);
      continue;
    }
    if (f.confidence > hit.confidence) hit.confidence = f.confidence;
    if (SEV_RANK[f.severity] > SEV_RANK[hit.severity]) hit.severity = f.severity;
    hit.votes.push(...f.votes);
    const lanes = new Set([...hit.agreement.lanes, ...f.agreement.lanes]);
    hit.agreement = { confirmed: lanes.size, voted: Math.max(hit.agreement.voted, f.agreement.voted, lanes.size), lanes: [...lanes] };
  }
  return out;
}
