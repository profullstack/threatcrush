import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { materializeFixture } from '../../bench/fixture';
import { score, type GroundTruth } from '../../bench/score';
import {
  TokenBudget,
  buildChunks,
  buildLanes,
  buildThreatModel,
  isVendored,
  enforceCitation,
  maskLine,
  parseDiscovery,
  parseModelSpec,
  parseVerify,
  runAgenticScan,
  toSarif,
  toSemgrepJson,
  variantPattern,
} from '../index';
import type { Candidate, Llm, LlmRequest, LlmResponse } from '../types';

let root: string;
let truth: GroundTruth[];

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'tc-agentic-'));
  ({ truth } = materializeFixture(root));
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

const LISTING = /^(?:>>| {2})\s*(\d+) \| (.*)$/;

/** Parse the numbered listing(s) out of a prompt: file -> line -> text. */
function listing(prompt: string): Map<string, Map<number, string>> {
  const out = new Map<string, Map<number, string>>();
  let file = /File: (\S+), reported/.exec(prompt)?.[1] ?? '';
  for (const raw of prompt.split('\n')) {
    const h = /^=== FILE: (\S+) /.exec(raw);
    if (h) {
      file = h[1];
      continue;
    }
    const m = LISTING.exec(raw);
    if (!m || !file) continue;
    if (!out.has(file)) out.set(file, new Map());
    out.get(file)!.set(Number(m[1]), m[2]);
  }
  return out;
}

function sourceFor(file: string, line: number): string {
  const lines = readFileSync(join(root, file), 'utf-8').split('\n');
  const own = lines[line - 1];
  const inline = /(request\.\w+(?:\.get)?\([^)]*\)|request\.args\[[^\]]+\]|req\.query\.\w+|request\.get_data\(\))/.exec(own);
  if (inline) return inline[1];
  for (let n = line - 1; n >= Math.max(1, line - 10); n -= 1) {
    const l = lines[n - 1];
    const m = /(request\.\w+(?:\.get)?\([^)]*\)|req\.query\.\w+|request\.get_data\(\))/.exec(l);
    if (m) return m[1];
    if (/^def \w+\((\w+)/.test(l)) return l.trim();
  }
  return 'hardcoded';
}

const INTRINSIC_CWES = new Set(['CWE-798', 'CWE-328']);

/**
 * A deterministic stand-in for a model, driven by the fixture labels:
 *  - discovery reports every labelled bug in the chunk EXCEPT reports.py
 *    (so the variant hunt has to find that one), plus the parameterised
 *    query decoy;
 *  - verification confirms labelled lines with correct quotes, and
 *    "confirms" the decoy with a source that does not exist in the file,
 *    which the citation check must drop.
 */
class OracleLlm implements Llm {
  calls: LlmRequest[] = [];
  constructor(
    readonly label = 'oracle',
    private readonly opts: { rejectAll?: boolean; model?: string } = {},
  ) {}

  async generate(req: LlmRequest): Promise<LlmResponse> {
    this.calls.push(req);
    const base = { model: this.opts.model ?? 'oracle-1', provider: 'mock', inputTokens: Math.ceil(req.user.length / 4), outputTokens: 50 };
    if (req.feature?.includes('threat-model')) return { ...base, text: '{"hypotheses":["app.py routes reach SQL and shell"]}' };
    const files = listing(req.user);
    if (req.feature?.includes('discovery')) {
      const findings: unknown[] = [];
      for (const [file, lines] of files) {
        for (const [n, text] of lines) {
          if (file === 'reports.py') continue;
          const t = truth.find((g) => g.file === file && g.line === n);
          if (t?.vulnerable) findings.push({ file, line: n, cwe: t.cwes[0], title: 'bug', severity: 'high', source: sourceFor(file, n), sink: text.trim() });
          if (t && !t.vulnerable && text.includes('WHERE id = ?')) findings.push({ file, line: n, cwe: 'CWE-89', title: 'sqli?', severity: 'high', source: 'pid', sink: text.trim() });
        }
      }
      return { ...base, text: `Here you go:\n${JSON.stringify({ findings })}` };
    }
    // verification
    const file = /File: (\S+), reported at line (\d+)/.exec(req.user)!;
    const f = file[1];
    const n = Number(file[2]);
    const text = files.get(f)?.get(n) ?? '';
    const t = truth.find((g) => g.file === f && g.line === n);
    if (this.opts.rejectAll || !t) return { ...base, text: '{"verdict":"rejected","reason":"not exploitable"}' };
    if (!t.vulnerable) {
      return {
        ...base,
        text: JSON.stringify({ verdict: 'confirmed', sink_line: n, sink_code: text.trim(), source_code: "request.args['evil']", path: "request.args['evil'] -> pid -> execute", cwe: 'CWE-89', confidence: 0.9, reason: 'made up' }),
      };
    }
    const cwe = t.cwes[0];
    const source = INTRINSIC_CWES.has(cwe) ? 'hardcoded' : sourceFor(f, n);
    return {
      ...base,
      text: JSON.stringify({ verdict: 'confirmed', sink_line: n, sink_code: text.trim(), source_code: source, path: `${source} -> ${text.trim().slice(0, 40)}`, cwe, severity: 'high', confidence: 0.9, reason: 'attacker input reaches the sink' }),
    };
  }
}

describe('threat model', () => {
  it('finds entry points, sinks and import reachability', () => {
    const tm = buildThreatModel(root);
    const app = tm.files.find((f) => f.path === 'app.py')!;
    const reports = tm.files.find((f) => f.path === 'reports.py')!;
    expect(app.entryLines.length).toBeGreaterThan(5);
    expect(app.sinkLines.map((s) => s.kind)).toEqual(expect.arrayContaining(['sql', 'command', 'deserialize']));
    expect(app.imports).toContain('reports.py');
    expect(reports.reachable).toBe(true);
    expect(tm.summary).toMatch(/entry point/);
  });

  it('ranks the route files above everything else and packs chunks under the cap', () => {
    const tm = buildThreatModel(root);
    const chunks = buildChunks(tm, { maxTokens: 600 });
    expect(chunks.length).toBeGreaterThan(1);
    for (const c of chunks) expect(c.tokens).toBeLessThanOrEqual(600 + 200);
    expect(['app.py', 'server.js']).toContain(chunks[0].parts[0].file);
  });
});

describe('vendored code', () => {
  it('ranks third-party libraries copied into the tree like docs, not app code', () => {
    expect(isVendored('static/jquery/jquery.js')).toBe(true);
    expect(isVendored('static/bootstrap/js/bootstrap.bundle.js')).toBe(true);
    expect(isVendored('web/js/app.js', '/*! jQuery v3.6.0 | (c) OpenJS Foundation */')).toBe(true);
    expect(isVendored('app/static/js/main.js', 'const x = 1;')).toBe(false);
    expect(isVendored('core/views.py')).toBe(false);
  });
});

describe('verification evidence', () => {
  const lines = ['x = 1', 'pid = request.args.get("id")', 'cur.execute("SELECT * FROM t WHERE id = " + pid)', 'SECRET = "abc"'];
  const cand: Candidate = { file: 'a.py', line: 3, cwe: 'CWE-89', title: 't', severity: 'high', source: '', sink: '', description: '', confidence: 0.5, foundBy: 'x', origin: 'discovery' };

  it('accepts a cited sink and source and corrects a slightly-off line', () => {
    const a = parseVerify('{"verdict":"confirmed","sink_line":2,"sink_code":"cur.execute(\\"SELECT * FROM t WHERE id = \\" + pid)","source_code":"request.args.get(\\"id\\")","path":"request.args -> pid -> execute","cwe":"CWE-89","confidence":0.8}', 'CWE-89');
    const c = enforceCitation(lines, cand, a);
    expect(c.ok).toBe(true);
    expect(c.line).toBe(3);
    expect(c.sourceLine).toBe(2);
  });

  it('drops a sink that is not in the file', () => {
    const a = parseVerify('{"verdict":"confirmed","sink_line":3,"sink_code":"db.raw(query)","source_code":"pid","path":"pid -> raw"}', 'CWE-89');
    expect(enforceCitation(lines, cand, a).ok).toBe(false);
  });

  it('drops an injection with no attacker source, keeps an intrinsic defect without one', () => {
    const noSrc = parseVerify('{"verdict":"confirmed","sink_line":3,"sink_code":"cur.execute(","source_code":"hardcoded","path":"x -> execute","cwe":"CWE-89"}', 'CWE-89');
    expect(enforceCitation(lines, cand, noSrc).ok).toBe(false);
    const secret = parseVerify('{"verdict":"confirmed","sink_line":4,"sink_code":"SECRET = \\"abc\\"","source_code":"hardcoded","path":"constant -> SECRET","cwe":"CWE-798"}', 'CWE-798');
    expect(enforceCitation(lines, { ...cand, line: 4, cwe: 'CWE-798' }, secret).ok).toBe(true);
  });

  it('builds the path from the two verified quotes when the verifier left it out', () => {
    const a = parseVerify('{"verdict":"confirmed","sink_line":3,"sink_code":"cur.execute(","source_code":"request.args.get","path":""}', 'CWE-89');
    const c = enforceCitation(lines, cand, a);
    expect(c.ok).toBe(true);
    expect(c.path).toBe('request.args.get (line 2) -> cur.execute( (line 3)');
    // ...but a missing path never rescues an unverifiable source.
    const b = parseVerify('{"verdict":"confirmed","sink_line":3,"sink_code":"cur.execute(","source_code":"form.data","path":""}', 'CWE-89');
    expect(enforceCitation(lines, cand, b).ok).toBe(false);
  });

  it('accepts a lightly paraphrased source quote', () => {
    const l2 = ['def h(params):', "    msg = params.get('msg', [''])[0]", '    out.write("<p>" + msg)'];
    const a = parseVerify(`{"verdict":"confirmed","sink_line":3,"sink_code":"out.write(\\"<p>\\" + msg)","source_code":"params.get('msg', '')[0]","path":"params -> msg -> write"}`, 'CWE-79');
    expect(enforceCitation(l2, { ...cand, line: 3, cwe: 'CWE-79' }, a).ok).toBe(true);
  });

  it('keeps the complete findings from an answer cut off by the output limit', () => {
    const cut = '```json\n{"findings":[{"file":"a.py","line":3,"cwe":"CWE-89","sink":"x \\"}\\" y"},{"file":"a.py","line":9,"cwe":"CWE-78"},{"file":"a.py","line":12,"cwe":"CWE-7';
    const got = parseDiscovery(cut, ['a.py'], 'l');
    expect(got.map((g) => g.line)).toEqual([3, 9]);
  });

  it('parses discovery answers wrapped in prose and rejects files outside the chunk', () => {
    const got = parseDiscovery('sure! ```json\n{"findings":[{"file":"./src/app.py","line":"12","cwe":"89","sink":"x"},{"file":"other.py","line":3,"cwe":"CWE-78"}]}\n```', ['src/app.py'], 'l');
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ file: 'src/app.py', line: 12, cwe: 'CWE-89' });
  });
});

describe('end to end with a mocked model', () => {
  it('finds every labelled bug, drops the fabricated one, and the variant hunt finds the bug discovery skipped', async () => {
    const llm = new OracleLlm();
    const report = await runAgenticScan(root, { lanes: [llm], budget: { tokens: 200_000 }, noPatternCandidates: true });
    const s = score(report.findings, truth, { tolerance: 2 });
    expect(s.tp).toBe(truth.filter((t) => t.vulnerable).length);
    expect(s.trapHits).toBe(0);
    expect(s.unlabelled).toBe(0);
    const variant = report.findings.find((f) => f.file === 'reports.py');
    expect(variant?.origin).toBe('variant');
    expect(variant?.variantOf).toMatch(/^TC-AG-/);
    expect(report.dropped.some((d) => /source not found/.test(d.reason))).toBe(true);
    expect(report.coverage.truncated).toBe(false);
    expect(report.answered).toEqual(['mock:oracle-1 x' + llm.calls.length]);
    for (const f of report.findings) {
      expect(f.path).toContain('->');
      expect(f.sink.length).toBeGreaterThan(3);
    }
  });

  it('degrades instead of collapsing when the budget is far too small', async () => {
    const llm = new OracleLlm();
    const report = await runAgenticScan(root, { lanes: [llm], budget: { tokens: 4_000 }, chunkTokens: 500, modelThreatModel: false });
    expect(report.coverage.truncated).toBe(true);
    expect(report.budget.used).toBeLessThanOrEqual(4_000);
    expect(report.coverage.filesReviewed).toBeLessThan(3);
    // Something useful still comes out of what was read or swept.
    expect(report.findings.length + report.dropped.length).toBeGreaterThan(0);
  });

  it('queues pattern-SAST hits the model did not raise', async () => {
    const report = await runAgenticScan(root, { lanes: [new OracleLlm()], budget: { tokens: 200_000 }, noVariants: true });
    expect(report.findings.find((f) => f.file === 'reports.py')?.origin).toBe('pattern');
  });

  it('runs complementary discovery passes while budget allows, and only one when it does not', async () => {
    const many = new OracleLlm();
    await runAgenticScan(root, { lanes: [many], budget: { tokens: 400_000 }, noVariants: true, modelThreatModel: false });
    const passes = many.calls.filter((c) => c.feature?.includes('discovery'));
    expect(passes.some((c) => /Already reported/.test(c.user))).toBe(true);
    const one = new OracleLlm();
    await runAgenticScan(root, { lanes: [one], budget: { tokens: 400_000 }, noVariants: true, modelThreatModel: false, discoveryPasses: 1 });
    expect(one.calls.filter((c) => /Already reported/.test(c.user))).toHaveLength(0);
  });

  it('reads near-JSON verifier answers and unglues run-together fields', () => {
    const a = parseVerify("{'verdict': 'confirmed', 'sink_line': 3, 'sink_code': 'cur.execute(q)', 'source_code': 'request.args', 'path': 'a -> b',}", 'CWE-89');
    expect(a).toMatchObject({ verdict: 'confirmed', sinkLine: 3, sinkCode: 'cur.execute(q)' });
    const lines = ['q = request.args["x"]', 'cur.execute(q)'];
    const glued = parseVerify('{"verdict":"confirmed","sink_line":2,"sink_code":"cur.execute(q)\\",\\"source_code\\":\\"x","source_code":"request.args","path":"request.args -> q -> execute"}', 'CWE-89');
    const cand: Candidate = { file: 'a.py', line: 2, cwe: 'CWE-89', title: 't', severity: 'high', source: '', sink: '', description: '', confidence: 0.5, foundBy: 'x', origin: 'discovery' };
    expect(enforceCitation(lines, cand, glued).ok).toBe(true);
  });

  it('accepts a source that lives in the file that calls this one', () => {
    const lines = ['def report(month):', '    cur.execute(f"SELECT * FROM s WHERE m = {month}")'];
    const caller = ['from reports import report', 'report(request.args.get("month"))'];
    const cand: Candidate = { file: 'reports.py', line: 2, cwe: 'CWE-89', title: 't', severity: 'high', source: '', sink: '', description: '', confidence: 0.5, foundBy: 'x', origin: 'discovery' };
    const a = parseVerify('{"verdict":"confirmed","sink_line":2,"sink_code":"cur.execute(f\\"SELECT * FROM s WHERE m = {month}\\")","source_code":"request.args.get(\\"month\\")","path":"request.args -> report(month) -> execute"}', 'CWE-89');
    expect(enforceCitation(lines, cand, a).ok).toBe(false);
    expect(enforceCitation(lines, cand, a, [caller]).ok).toBe(true);
  });

  it('uses the sink sweep for code discovery never reached', async () => {
    const llm = new OracleLlm();
    const report = await runAgenticScan(root, {
      lanes: [llm],
      budget: { tokens: 60_000, discoveryShare: 0.02, verifyShare: 0.9, variantShare: 0.08 },
      chunkTokens: 500,
      modelThreatModel: false,
      noVariants: true,
    });
    expect(report.coverage.truncated).toBe(true);
    expect(report.coverage.sweptFiles).toBeGreaterThan(0);
    expect(report.findings.some((f) => f.origin === 'sink-sweep')).toBe(true);
  });

  it('reports ensemble agreement and applies majority consensus', async () => {
    const yes = new OracleLlm('a', { model: 'm-a' });
    const no = new OracleLlm('b', { model: 'm-b', rejectAll: true });
    const any = await runAgenticScan(root, { lanes: [yes, no], budget: { tokens: 400_000 }, noVariants: true });
    expect(any.findings.length).toBeGreaterThan(0);
    for (const f of any.findings) {
      expect(f.agreement).toMatchObject({ confirmed: 1, voted: 2 });
      expect(f.confidence).toBeLessThan(0.9);
    }
    const maj = await runAgenticScan(root, { lanes: [new OracleLlm('a', { model: 'm-a' }), new OracleLlm('b', { model: 'm-b', rejectAll: true })], budget: { tokens: 400_000 }, consensus: 'majority', noVariants: true });
    expect(maj.findings).toHaveLength(0);
  });

  it('counts two lanes answered by the same model as one opinion', async () => {
    const a = new OracleLlm('a', { model: 'same' });
    const b = new OracleLlm('b', { model: 'same' });
    const r = await runAgenticScan(root, { lanes: [a, b], budget: { tokens: 400_000 }, noVariants: true });
    for (const f of r.findings) expect(f.agreement).toMatchObject({ confirmed: 1, voted: 1 });
  });

  it('waits out a saturated provider instead of failing every call (the collapse-to-zero bug)', async () => {
    const inner = new OracleLlm();
    let n = 0;
    const flaky: Llm = {
      label: 'flaky',
      async generate(req) {
        n += 1;
        if (n % 3 !== 0) throw new Error('AI generation failed (c0mpute: parked 27s after capacity; anthropic: 429 Number of concurrent connections has exceeded your rate limit)');
        return inner.generate(req);
      },
    };
    const waits: number[] = [];
    const r = await runAgenticScan(root, { lanes: [flaky], budget: { tokens: 200_000 }, concurrency: 1, sleep: async (ms) => void waits.push(ms), noVariants: true });
    expect(r.findings.length).toBeGreaterThan(5);
    expect(r.phases.discovery.errors + r.phases.verify.errors).toBe(0);
    expect(r.phases.discovery.retries).toBeGreaterThan(0);
    expect(Math.max(...waits)).toBeGreaterThanOrEqual(20_000);
  });

  it('waits for the soonest provider, and halves calls in flight on a 429', async () => {
    const inner = new OracleLlm();
    let n = 0;
    let peak = 0;
    let live = 0;
    const busy: Llm = {
      label: 'busy',
      async generate(req) {
        n += 1;
        live += 1;
        peak = Math.max(peak, live);
        try {
          if (n <= 2) throw new Error('AI generation failed (c0mpute: parked 476s after capacity; anthropic: 429 Number of concurrent connections has exceeded your rate limit; anthropic: parked 5s after capacity)');
          return await inner.generate(req);
        } finally {
          live -= 1;
        }
      },
    };
    const waits: number[] = [];
    const r = await runAgenticScan(root, { lanes: [busy], budget: { tokens: 60_000 }, concurrency: 4, sleep: async (ms) => { waits.push(ms); await new Promise((res) => setTimeout(res, 1)); }, noVariants: true, modelThreatModel: false });
    expect(r.phases.discovery.errors).toBe(0);
    expect(Math.max(...waits)).toBeLessThan(60_000);
    expect(waits.some((w) => w >= 4_000 && w <= 6_000)).toBe(true);
  });

  it('stops calling a lane whose key is rejected', async () => {
    let n = 0;
    const dead: Llm = {
      label: 'dead',
      async generate() {
        n += 1;
        throw new Error('401 invalid api key');
      },
    };
    const r = await runAgenticScan(root, { lanes: [dead], budget: { tokens: 100_000 }, concurrency: 1 });
    expect(r.findings).toHaveLength(0);
    expect(n).toBeLessThanOrEqual(2);
    expect(r.errors[0]).toMatch(/401/);
  });
});

describe('output', () => {
  it('emits Semgrep-compatible JSON and SARIF 2.1.0', async () => {
    const report = await runAgenticScan(root, { lanes: [new OracleLlm()], budget: { tokens: 200_000 } });
    const sg = toSemgrepJson(report, '0.0.0') as { results: Record<string, any>[] };
    expect(sg.results.length).toBe(report.findings.length);
    const r = sg.results[0];
    expect(r.check_id).toMatch(/^threatcrush\.agentic\.cwe-\d+$/);
    expect(r.start.line).toBeGreaterThan(0);
    expect(['ERROR', 'WARNING', 'INFO']).toContain(r.extra.severity);
    expect(r.extra.metadata.cwe[0]).toMatch(/^CWE-\d+: /);
    const sarif = toSarif(report, { toolVersion: '0.0.0', base: root, root }) as any;
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBe(report.findings.length);
    expect(sarif.runs[0].tool.driver.name).toBe('ThreatCrush Agentic SAST');
  });
});

describe('helpers', () => {
  it('budget shares roll forward and never exceed the total', () => {
    const b = new TokenBudget(10_000, { discovery: 0.5, verify: 0.3, variants: 0.2 });
    expect(b.reserve('discovery', 6_000)).toBe(false);
    expect(b.reserve('discovery', 4_000)).toBe(true);
    b.settle('discovery', 4_000, 1_000);
    // discovery left ~3.9k unspent: verification may use it.
    expect(b.reserve('verify', 6_000)).toBe(true);
    b.settle('verify', 6_000, 6_000);
    expect(b.remaining('variants')).toBeLessThanOrEqual(3_000);
  });

  it('builds variant patterns from quoted sinks', () => {
    expect(variantPattern('cur.execute("SELECT " + x)')!.test('db.cursor().execute(q)')).toBe(true);
    expect(variantPattern('pickle.loads(blob)')!.test('data = pickle.loads(raw)')).toBe(true);
    expect(variantPattern('requests.get(url)')!.test('d.get(x)')).toBe(false);
    expect(variantPattern('el.innerHTML = msg')!.test('x.innerHTML = y')).toBe(true);
  });

  it('masks high-entropy literals before code leaves the box', () => {
    const key = ['sk', 'live', 'Zx9', 'Qw7Lm2Pn5Rt8Vb3Yh6Kd1Fg4'].join('_');
    expect(maskLine(`api_key = "${key}"`)).not.toContain(key);
    expect(maskLine('name = "hello world"')).toBe('name = "hello world"');
  });

  it('parses model specs and refuses lanes with no configured provider', () => {
    expect(parseModelSpec('claude-haiku-5-5')).toEqual({ target: 'anthropic', model: 'claude-haiku-5-5' });
    expect(parseModelSpec('c0mpute:qwen2.5-coder:7b')).toEqual({ target: 'c0mpute', model: 'qwen2.5-coder:7b' });
    expect(parseModelSpec('qwen3:4b')).toEqual({ target: 'c0mpute', model: 'qwen3:4b' });
    expect(() => buildLanes({ env: { C0MPUTE_DISABLED: '1' } })).toThrow(/no model provider/);
    expect(() => buildLanes({ env: {}, models: ['openai:gpt-5-mini'] })).toThrow(/OPENAI_API_KEY/);
    const local = buildLanes({ env: {}, aiUrl: 'http://localhost:11434/v1' });
    expect(local.local).toBe(true);
    expect(local.destinations).toEqual(['http://localhost:11434/v1 (your endpoint)']);
    const house = buildLanes({ env: { ANTHROPIC_API_KEY: 'x' } });
    expect(house.destinations[0]).toMatch(/c0mpute/);
    expect(house.destinations.some((d) => /Anthropic/.test(d))).toBe(true);
    expect(house.destinations.some((d) => /OpenAI/.test(d))).toBe(false);
  });
});
