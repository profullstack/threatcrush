/**
 * Prompts and answer parsing for discovery and verification.
 *
 * Written for small open models first (c0mpute peers run 4B-9B models), so
 * every prompt asks for one flat JSON shape and every parser tolerates prose
 * around it. The verifier's answer is never trusted on its own word: see
 * `enforceCitation`, which checks the quoted code against the file.
 */
import { extractJson } from '@profullstack/ai-providers';
import { cweInfo, isIntrinsic, normalizeCwe, normalizeSeverity } from './cwe';
import type { Candidate, Severity } from './types';

export const DISCOVERY_SYSTEM = `You are an application security auditor doing a manual code review.
You are shown part of a code base with line numbers. Find REAL, exploitable security vulnerabilities in it.

Report a finding only when:
- attacker-controlled data (HTTP request params/body/headers/cookies/files, URL, CLI args, data an attacker stored earlier) reaches a dangerous operation (SQL, shell, eval/exec, deserialization, template rendering, file path, outbound URL, redirect, XML parser, HTML output) without adequate validation or escaping; or
- there is a concrete intrinsic defect: hard-coded credential or secret key, missing authentication/authorization on a sensitive action, IDOR (object fetched by user-supplied id with no owner check), weak password hashing, broken crypto or JWT verification disabled, debug mode enabled, insecure cookie flags, permissive CORS with credentials.

Do NOT report: style issues, missing best practices with no attack, test code, code you cannot see, or "could be" speculation.

For each finding give the line number of the vulnerable operation (the sink) exactly as numbered in the listing.
Answer with ONLY JSON:
{"findings":[{"file":"path as shown","line":123,"cwe":"CWE-89","title":"short title","severity":"critical|high|medium|low","source":"exact attacker-controlled expression, or hardcoded","sink":"exact code on that line","description":"one short sentence"}]}
Keep descriptions short. Report each distinct vulnerability once.
If there is nothing real, answer {"findings":[]}.`;

export function discoveryUser(threatSummary: string, hypotheses: string, code: string, already: readonly string[] = []): string {
  return [
    `Threat model: ${threatSummary}`,
    hypotheses ? `Attack hypotheses to check:\n${hypotheses}` : '',
    already.length
      ? `Already reported for this code (do NOT repeat these; look for OTHER vulnerabilities, including intrinsic ones such as hard-coded secrets, weak hashing, open redirects, XSS, missing authorization):\n${already.join('\n')}`
      : '',
    '',
    'Code:',
    code,
  ]
    .filter((s) => s !== '')
    .join('\n');
}

export const THREAT_SYSTEM = `You are a security architect. From a repository map, list the most likely places an attacker gets in and what they would try.
Answer with ONLY JSON: {"hypotheses":["one short line each, naming files"]} with at most 8 entries.`;

export const VERIFY_SYSTEM = `You are a senior application security engineer verifying ONE suspected vulnerability found by another reviewer.
Read the code and decide whether it is REAL and exploitable. Be strict: the other reviewer is often wrong.

Confirm only when you can quote, verbatim from the shown code:
- the sink: the exact dangerous expression and its line number;
- the source: the exact attacker-controlled expression where data enters (request params/body/headers/cookies/files, URL, CLI args, stored user data). For intrinsic defects (hard-coded secret, weak hash, debug mode, disabled verification, missing auth/authz check, insecure cookie) write "hardcoded" or "configuration" and quote the defect as the sink;
- the path: how data gets from source to sink, e.g. "request.args['id'] -> user_id -> cursor.execute(query)".

Reject when the input is a constant or from the app's own trusted config, when it is validated, parameterised, escaped or allow-listed on the way, when the code is test/example only, or when you cannot quote both ends.

Answer with ONLY JSON, keys in this order:
{"verdict":"confirmed|rejected","sink_line":123,"sink_code":"verbatim","source_code":"verbatim or hardcoded/configuration","source_line":120,"path":"source -> ... -> sink","cwe":"CWE-89","severity":"critical|high|medium|low","confidence":0.0,"reason":"one sentence"}`;

export function verifyUser(c: Candidate, code: string): string {
  return [
    `Suspected: ${c.title} (${c.cwe}${cweInfo(c.cwe).name !== c.cwe ? `, ${cweInfo(c.cwe).name}` : ''})`,
    `File: ${c.file}, reported at line ${c.line} (marked >>)`,
    c.description ? `Claim: ${c.description}` : '',
    c.source ? `Claimed source: ${c.source}` : '',
    '',
    code,
  ]
    .filter((s) => s !== '')
    .join('\n');
}

// ─── Parsing ───────────────────────────────────────────────────────────────

function json(text: string): Record<string, unknown> | unknown[] | null {
  try {
    const v = extractJson(text);
    return v && typeof v === 'object' ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function str(v: unknown, max = 300): string {
  return String(v ?? '').trim().slice(0, max);
}

function num(v: unknown): number | undefined {
  const n = Number.parseInt(String(v ?? ''), 10);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

function conf(v: unknown, dflt = 0.5): number {
  let c = Number(v);
  if (!Number.isFinite(c)) return dflt;
  if (c > 1 && c <= 100) c /= 100;
  return Math.min(1, Math.max(0, c));
}

/**
 * Recover every complete `{...}` object from text whose JSON was cut off by
 * the output limit. A model that found nine bugs and ran out of tokens on the
 * tenth should still report nine, not zero.
 */
export function salvageObjects(text: string): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  const start = text.indexOf('[');
  if (start < 0) return out;
  let depth = 0;
  let inStr = false;
  let esc = false;
  let objStart = -1;
  for (let i = start + 1; i < text.length; i += 1) {
    const ch = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === '{') {
      if (depth === 0) objStart = i;
      depth += 1;
    } else if (ch === '}') {
      depth -= 1;
      if (depth === 0 && objStart >= 0) {
        try {
          const v = JSON.parse(text.slice(objStart, i + 1));
          if (v && typeof v === 'object') out.push(v as Record<string, unknown>);
        } catch {
          /* skip a malformed object, keep the rest */
        }
        objStart = -1;
      }
    } else if (ch === ']' && depth === 0) break;
  }
  return out;
}

/** Parse a discovery answer. Rows that name a file outside the chunk are discarded. */
export function parseDiscovery(text: string, allowedFiles: readonly string[], lane: string): Candidate[] {
  const obj = json(text);
  let rows = Array.isArray(obj) ? obj : Array.isArray((obj as Record<string, unknown>)?.findings) ? ((obj as Record<string, unknown>).findings as unknown[]) : null;
  if (!rows) rows = salvageObjects(text);
  const out: Candidate[] = [];
  for (const r of rows) {
    if (!r || typeof r !== 'object') continue;
    const row = r as Record<string, unknown>;
    const line = num(row.line ?? row.start_line ?? row.sink_line);
    if (!line) continue;
    const file = matchFile(str(row.file ?? row.path, 400), allowedFiles);
    if (!file) continue;
    const cwe = normalizeCwe(row.cwe ?? row.cwe_id);
    out.push({
      file,
      line,
      cwe,
      title: str(row.title, 120) || cweInfo(cwe).name,
      severity: normalizeSeverity(row.severity, cwe),
      source: str(row.source, 200),
      sink: str(row.sink, 300),
      description: str(row.description ?? row.reason, 400),
      confidence: conf(row.confidence, 0.6),
      foundBy: lane,
      origin: 'discovery',
    });
  }
  return out;
}

/** Models abbreviate paths; accept an exact match, then a unique suffix match. */
export function matchFile(name: string, allowed: readonly string[]): string | null {
  if (!name) return allowed.length === 1 ? allowed[0] : null;
  const clean = name.replace(/^\.?\/+/, '').replace(/\\/g, '/');
  if (allowed.includes(clean)) return clean;
  const hits = allowed.filter((a) => a.endsWith(`/${clean}`) || clean.endsWith(`/${a}`) || a === clean);
  if (hits.length === 1) return hits[0];
  const base = clean.split('/').pop();
  const byBase = allowed.filter((a) => a.split('/').pop() === base);
  return byBase.length === 1 ? byBase[0] : null;
}

export function parseHypotheses(text: string): string[] {
  const obj = json(text) as Record<string, unknown> | null;
  const list = Array.isArray(obj?.hypotheses) ? (obj!.hypotheses as unknown[]) : [];
  return list.map((h) => str(h, 200)).filter(Boolean).slice(0, 8);
}

export interface VerifyAnswer {
  verdict: 'confirmed' | 'rejected';
  sinkLine?: number;
  sinkCode: string;
  sourceCode: string;
  sourceLine?: number;
  path: string;
  cwe: string;
  severity: Severity;
  confidence: number;
  reason: string;
}

/**
 * Per-key extraction for answers that are almost JSON: single-quoted strings,
 * a trailing comma, a missing brace. Small models do all three.
 */
export function looseFields(text: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const re = /["']([a-z_]{2,20})["']\s*:\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|-?\d+(?:\.\d+)?|true|false|null)/g;
  for (const m of text.matchAll(re)) {
    if (m[1] in out) continue;
    const raw = m[2];
    if (raw.startsWith('"')) {
      try {
        out[m[1]] = JSON.parse(raw);
      } catch {
        out[m[1]] = raw.slice(1, -1);
      }
    } else if (raw.startsWith("'")) {
      out[m[1]] = raw.slice(1, -1).replace(/\\(["'\\])/g, '$1');
    } else out[m[1]] = raw === 'null' ? null : raw === 'true' ? true : raw === 'false' ? false : Number(raw);
  }
  return out;
}

export function parseVerify(text: string, fallbackCwe: string): VerifyAnswer {
  const strict = json(text);
  const obj = (strict && !Array.isArray(strict) && 'verdict' in strict ? strict : looseFields(text)) as Record<string, unknown>;
  let verdict = str(obj.verdict, 40).toLowerCase();
  if (!verdict) {
    const t = text.toLowerCase();
    verdict = /\bconfirmed\b|true[\s_-]?positive/.test(t) ? 'confirmed' : 'rejected';
  }
  const confirmed = /^(confirmed|true[\s_-]?positive|real|vulnerable|yes)$/.test(verdict);
  const cwe = obj.cwe ? normalizeCwe(obj.cwe) : fallbackCwe;
  return {
    verdict: confirmed ? 'confirmed' : 'rejected',
    sinkLine: num(obj.sink_line ?? obj.line),
    sinkCode: str(obj.sink_code ?? obj.sink, 400),
    sourceCode: str(obj.source_code ?? obj.source, 300),
    sourceLine: num(obj.source_line),
    path: str(obj.path ?? obj.data_flow, 400),
    cwe,
    severity: normalizeSeverity(obj.severity, cwe),
    confidence: conf(obj.confidence, 0.5),
    reason: str(obj.reason, 300) || '(no reason given)',
  };
}

// ─── Evidence ──────────────────────────────────────────────────────────────

/** Compare code ignoring whitespace and quote style. */
export function norm(s: string): string {
  return s.replace(/\s+/g, '').replace(/[`'"]/g, '');
}

const NO_SOURCE = /^(hardcoded|hard-coded|configuration|config|constant|n\/a|none|intrinsic|static)$/i;

/** Trim common wrappers a model puts around a quote: `line 12: `, trailing `...`. */
function unwrapQuote(s: string): string {
  // A model that ran two JSON fields together: `x(y)","source_code":"...`.
  const glued = s.search(/\\?"\s*,\s*\\?"[a-z_]{3,20}\\?"\s*:/);
  if (glued > 0) s = s.slice(0, glued);
  return s
    .replace(/^line\s*\d+\s*[:-]\s*/i, '')
    .replace(/(?:…|\.\.\.)+\s*$/, '')
    .trim();
}

/**
 * Locate a quoted snippet in the file near `around`. Multi-line quotes are
 * matched against the joined window, so `cursor.execute(\n  q)` still counts.
 */
export function locate(lines: readonly string[], quote: string, around: number, radius: number): number | null {
  const q = norm(unwrapQuote(quote));
  if (q.length < 4) return null;
  const from = Math.max(1, around - radius);
  const to = Math.min(lines.length, around + radius);
  // Single line first, nearest to `around`.
  let best: number | null = null;
  for (let n = from; n <= to; n += 1) {
    if (norm(lines[n - 1] ?? '').includes(q) || (q.length > 12 && q.includes(norm(lines[n - 1] ?? '')) && norm(lines[n - 1] ?? '').length >= 12)) {
      if (best === null || Math.abs(n - around) < Math.abs(best - around)) best = n;
    }
  }
  if (best !== null) return best;
  // Then a 4-line window.
  for (let n = from; n <= to; n += 1) {
    const joined = norm(lines.slice(n - 1, n + 3).join('\n'));
    if (joined.includes(q)) return n;
  }
  return null;
}

/** Identifier-ish tokens of a quote, for the fuzzy fallback. */
function tokens(s: string): string[] {
  return [...s.matchAll(/[A-Za-z_$][\w$]{2,}/g)].map((m) => m[0]);
}

/**
 * Fallback when the model paraphrased the sink a little (dropped a word of a
 * string literal, reordered arguments): accept the nearest line that holds
 * at least 75% of the quote's identifiers, including its first call.
 */
export function locateFuzzy(lines: readonly string[], quote: string, around: number, radius: number): number | null {
  const want = tokens(unwrapQuote(quote));
  if (want.length < 2) return null;
  const firstCall = /([A-Za-z_$][\w$]*)\s*\(/.exec(quote)?.[1];
  let best: number | null = null;
  for (let n = Math.max(1, around - radius); n <= Math.min(lines.length, around + radius); n += 1) {
    const have = new Set(tokens(lines[n - 1] ?? ''));
    if (firstCall && !have.has(firstCall)) continue;
    const hit = want.filter((t) => have.has(t)).length;
    if (hit / want.length >= 0.75 && (best === null || Math.abs(n - around) < Math.abs(best - around))) best = n;
  }
  return best;
}

export interface Citation {
  ok: boolean;
  reason: string;
  /** Set when the verifier gave no path: built from the two verified quotes. */
  path?: string;
  line?: number;
  sourceLine?: number;
}

/**
 * The rule that makes verification mean something: a confirmed finding must
 * quote its sink within a few lines of where it says, quote a source that
 * exists in the file (or say it is an intrinsic defect of a class that has
 * none), and give a path. Anything else is dropped, whatever the model's
 * confidence.
 */
export function enforceCitation(
  lines: readonly string[],
  c: Candidate,
  a: VerifyAnswer,
  /** Files linked to this one by imports, where a cross-file source may live. */
  neighbours: readonly (readonly string[])[] = [],
): Citation {
  if (a.verdict !== 'confirmed') return { ok: false, reason: `rejected by verifier: ${a.reason}` };
  const at = a.sinkLine ?? c.line;
  const sinkLine =
    locate(lines, a.sinkCode, at, 4) ??
    locate(lines, a.sinkCode, c.line, 6) ??
    locateFuzzy(lines, a.sinkCode, at, 3) ??
    locateFuzzy(lines, a.sinkCode, c.line, 3);
  if (!sinkLine) {
    return { ok: false, reason: `sink not found in file near line ${at}: ${a.sinkCode.slice(0, 80) || '(none quoted)'}` };
  }
  // The path is the verifier's explanation. When it left it out but both ends
  // check out against the file, the path is those two verified quotes.
  const hasPath = a.path && a.path.length >= 5;
  const sinkQ = unwrapQuote(a.sinkCode).slice(0, 120);
  const intrinsic = isIntrinsic(a.cwe) || isIntrinsic(c.cwe);
  const src = unwrapQuote(a.sourceCode);
  if (!src || NO_SOURCE.test(src)) {
    if (intrinsic) return { ok: true, reason: 'intrinsic defect', line: sinkLine, path: hasPath ? undefined : `${src || 'hardcoded'} -> ${sinkQ} (line ${sinkLine})` };
    return { ok: false, reason: `${a.cwe} needs an attacker source; verifier gave "${src || 'none'}"` };
  }
  const sourceLine = locate(lines, src, a.sourceLine ?? sinkLine, 100_000) ?? locateFuzzy(lines, src, a.sourceLine ?? sinkLine, 100_000);
  const built = (srcAt: string) => (hasPath ? undefined : `${src.slice(0, 120)} (${srcAt}) -> ${sinkQ} (line ${sinkLine})`);
  if (!sourceLine && neighbours.some((other) => (locate(other, src, 1, 100_000) ?? locateFuzzy(other, src, 1, 100_000)) !== null)) {
    // Interprocedural: the request is read in a caller (e.g. the route) and passed in.
    return { ok: true, reason: 'cited (source in an importing/imported file)', line: sinkLine, path: built('caller') };
  }
  if (!sourceLine) {
    if (intrinsic) return { ok: true, reason: 'intrinsic defect', line: sinkLine, path: hasPath ? undefined : `${sinkQ} (line ${sinkLine})` };
    return { ok: false, reason: `source not found in file: ${src.slice(0, 80)}` };
  }
  return { ok: true, reason: 'cited', line: sinkLine, sourceLine, path: built(`line ${sourceLine}`) };
}
