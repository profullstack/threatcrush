/**
 * The agent firewall engine.
 *
 *   1. Deterministic checks over every string in the payload: secrets, PII,
 *      prompt-injection markers (results), destructive actions (calls), and
 *      the org's own regex policies. Built-in rules can be switched off or
 *      re-actioned by `builtin` policies.
 *   2. Only when nothing above blocked and a plain-English policy applies to
 *      this tool and direction: the judge (a model), with secrets and PII
 *      already replaced by placeholders, cached per (policy hash, input hash).
 *   3. Verdicts merge to the strongest: block > redact > flag > allow.
 */
import { createHash } from 'node:crypto';
import { LruVerdictCache } from './cache';
import { BUILTIN_RULES, isDeleteTool, MASS_EMAIL_THRESHOLD, matchString, recipientCount, type BuiltinRule, type Match } from './rules';
import type { CheckInput, CheckResult, Direction, Finding, Judge, JudgeAnswer, Policy, RuleAction, Verdict, VerdictCache } from './types';
import { globMatch, mapStrings, stableStringify, walkEntries, walkStrings } from './walk';

/** Below this length a value's hash could be reversed by guessing, so it gets no fingerprint. */
const MIN_FINGERPRINT_LENGTH = 16;

/**
 * Markers of documentation and test credentials, including near-copies of
 * AWS's published example key pair (testers change a character so the exact
 * placeholder, which is exempt, still trips the rule).
 */
const TEST_VALUE = /EXAMPL|SAMPLE|DUMMY|FAKE|TEST|PLACEHOLDER|CHANGEME|REPLACE_?ME|YOUR_?|X{6,}|0{10,}|IOSFODNN7|wJalrXUtnFEMI/i;

/** Investigation hints for a matched secret. Neither carries the value. */
export function secretHints(value: string): Pick<Finding, 'fingerprint' | 'test_value'> {
  const out: Pick<Finding, 'fingerprint' | 'test_value'> = {};
  if (value.length >= MIN_FINGERPRINT_LENGTH) out.fingerprint = createHash('sha256').update(value).digest('hex').slice(0, 12);
  if (TEST_VALUE.test(value)) out.test_value = true;
  return out;
}

const RANK: Record<Verdict, number> = { allow: 0, flag: 1, redact: 2, block: 3 };

/** The strongest of a set of verdicts. */
export function mergeVerdicts(verdicts: Iterable<Verdict>): Verdict {
  let out: Verdict = 'allow';
  for (const v of verdicts) if (RANK[v] > RANK[out]) out = v;
  return out;
}

export interface FirewallOptions {
  policies?: Policy[];
  /** Plain-English policies are skipped (with a flag) when no judge is given. */
  judge?: Judge;
  cache?: VerdictCache;
  now?: () => number;
  /** Strings beyond this many characters in total are not inspected. Default 2,000,000. */
  maxInspectChars?: number;
}

export class InputError extends Error {}

const DIRECTIONS = new Set(['call', 'result']);

/** Validate a wire body into a CheckInput, or throw InputError. */
export function parseCheckInput(raw: unknown): CheckInput {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new InputError('body must be a JSON object');
  const o = raw as Record<string, unknown>;
  if (typeof o.direction !== 'string' || !DIRECTIONS.has(o.direction)) throw new InputError('direction must be "call" or "result"');
  if (typeof o.tool !== 'string' || !o.tool.trim() || o.tool.length > 200) throw new InputError('tool must be a non-empty string (max 200 chars)');
  const payload = 'payload' in o ? o.payload : 'args' in o ? o.args : o.result;
  const ctx = o.context && typeof o.context === 'object' && !Array.isArray(o.context) ? (o.context as Record<string, unknown>) : {};
  const str = (v: unknown, max: number) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : undefined);
  return {
    direction: o.direction as Direction,
    tool: o.tool.trim(),
    payload: payload ?? null,
    context: { owner: str(ctx.owner, 200), session: str(ctx.session, 200), source: str(ctx.source, 60), agent: str(ctx.agent, 120) },
  };
}

/** Does a policy apply to this tool and direction? */
export function policyApplies(p: Policy, tool: string, direction: Direction): boolean {
  if (!p.enabled) return false;
  if (p.direction && p.direction !== direction) return false;
  if (p.tools && p.tools.length && !p.tools.some((g) => globMatch(g, tool))) return false;
  return true;
}

/** The action a built-in rule takes for this call, after `builtin` overrides; null = off. */
export function effectiveAction(rule: BuiltinRule, direction: Direction, overrides: Policy[]): RuleAction | null {
  let action: RuleAction | 'off' | undefined = rule.defaults[direction];
  for (const p of overrides) if (p.text === `category:${rule.category}`) action = p.action;
  for (const p of overrides) if (p.text === rule.id) action = p.action;
  return !action || action === 'off' ? null : action;
}

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

/** Cache key for a judged verdict: (policy hash, normalized input hash). */
export function verdictCacheKey(policies: Array<{ id: string; text: string }>, direction: Direction, tool: string, payload: string): string {
  const ph = sha256(stableStringify([...policies].sort((a, b) => a.id.localeCompare(b.id)).map((p) => [p.id, p.text.trim()])));
  const ih = sha256(`${direction}\n${tool.toLowerCase()}\n${payload}`);
  return `${ph}:${ih}`;
}

type Span = { start: number; end: number; type: string };

/** Replace spans with [REDACTED:type], merging overlaps (the earliest-starting span names the merged one). */
export function redactSpans(text: string, spans: Span[]): string {
  if (!spans.length) return text;
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: Span[] = [];
  for (const s of sorted) {
    const last = merged[merged.length - 1];
    if (last && s.start < last.end) last.end = Math.max(last.end, s.end);
    else merged.push({ ...s });
  }
  let out = '';
  let pos = 0;
  for (const s of merged) {
    out += text.slice(pos, s.start) + `[REDACTED:${s.type}]`;
    pos = s.end;
  }
  return out + text.slice(pos);
}

function compilePattern(p: Policy): RegExp | null {
  if (!p.text || p.text.length > 500) return null;
  try {
    return new RegExp(p.text, 'gi');
  } catch {
    return null;
  }
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 40) || 'custom';

const defaultCache = new LruVerdictCache();

export async function checkPayload(input: CheckInput, opts: FirewallOptions = {}): Promise<CheckResult> {
  const now = opts.now ?? Date.now;
  const t0 = now();
  const { direction, tool, payload } = input;
  const policies = (opts.policies ?? []).filter((p) => policyApplies(p, tool, direction));
  const overrides = policies.filter((p) => p.kind === 'builtin');
  const patterns = policies.filter((p) => p.kind === 'pattern' && p.action !== 'off');
  const natural = policies.filter((p) => p.kind === 'natural' && p.text.trim() && p.action !== 'off');

  const actions = new Map<string, RuleAction | null>();
  for (const r of BUILTIN_RULES) actions.set(r.id, effectiveAction(r, direction, overrides));
  const active = (r: BuiltinRule) => Boolean(actions.get(r.id));

  const findings: Finding[] = [];
  const spans = new Map<string, Span[]>();
  const addSpan = (path: string, span: Span) => {
    const list = spans.get(path) ?? [];
    list.push(span);
    spans.set(path, list);
  };

  // 1. Strings.
  let budget = opts.maxInspectChars ?? 2_000_000;
  let truncated = false;
  const compiled = patterns.map((p) => ({ p, re: compilePattern(p) })).filter((x): x is { p: Policy; re: RegExp } => x.re !== null);
  walkStrings(payload, (path, text) => {
    if (budget <= 0) {
      truncated = true;
      return;
    }
    const slice = text.length > budget ? text.slice(0, budget) : text;
    budget -= slice.length;
    const matches: Match[] = matchString(slice, active);
    for (const m of matches) {
      const action = actions.get(m.rule_id)!;
      const finding: Finding = { rule_id: m.rule_id, category: m.category, action, reason: `${m.reason} at ${path}`, path, type: m.type };
      if (m.category === 'secret') Object.assign(finding, secretHints(slice.slice(m.start, m.end)));
      findings.push(finding);
      if (action === 'redact') addSpan(path, { start: m.start, end: m.end, type: m.type });
    }
    for (const { p, re } of compiled) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      let guard = 0;
      const sample = slice.length > 100_000 ? slice.slice(0, 100_000) : slice;
      while ((m = re.exec(sample)) && guard++ < 200) {
        if (!m[0].length) {
          re.lastIndex++;
          continue;
        }
        const action = p.action as RuleAction;
        findings.push({ rule_id: `policy:${p.id}`, category: 'pattern', action, reason: `Matches policy "${p.name}" at ${path}`, path, type: slug(p.name) });
        if (action === 'redact') addSpan(path, { start: m.index, end: m.index + m[0].length, type: slug(p.name) });
      }
    }
  });
  if (truncated) findings.push({ rule_id: 'payload-too-large', category: 'pattern', action: 'flag', reason: 'Payload larger than the inspection limit; the rest was not inspected' });

  // 2. Structure: the tool name and recipient counts.
  if (direction === 'call') {
    const del = actions.get('destructive-delete-resource');
    if (del && isDeleteTool(tool)) {
      findings.push({ rule_id: 'destructive-delete-resource', category: 'destructive', action: del, reason: `Tool "${tool}" deletes a resource` });
    }
    const mass = actions.get('destructive-mass-email');
    if (mass) {
      const n = recipientCount(tool, payload, walkEntries);
      if (n >= MASS_EMAIL_THRESHOLD) {
        findings.push({ rule_id: 'destructive-mass-email', category: 'destructive', action: mass, reason: `Sends to ${n} recipients (limit ${MASS_EMAIL_THRESHOLD - 1})` });
      }
    }
  }

  let verdict = mergeVerdicts(findings.map((f) => f.action));
  let llm: CheckResult['llm'];

  // 3. Plain-English policies, only if nothing blocked.
  if (verdict !== 'block' && natural.length) {
    if (!opts.judge) {
      findings.push({ rule_id: 'policy-judge-unavailable', category: 'policy', action: 'flag', reason: 'Plain-English policies apply but no judge is configured' });
    } else {
      // The model sees secrets and PII as placeholders, whatever their action.
      // Emails keep their domain: "only email @acme.com" must stay judgeable.
      const sensitive = (r: BuiltinRule) => r.category === 'secret' || r.category === 'pii';
      const view = mapStrings(payload, (_path, text) =>
        redactSpans(
          text,
          matchString(text, sensitive).map((m) => (m.type === 'email' ? { ...m, end: m.start + text.slice(m.start, m.end).indexOf('@') } : m)),
        ),
      );
      const viewText = stableStringify(view);
      const judged = natural.map((p) => ({ id: p.id, text: p.text }));
      const key = verdictCacheKey(judged, direction, tool, viewText);
      const cache = opts.cache ?? defaultCache;
      let answer: JudgeAnswer | undefined = cache.get(key);
      const cached = Boolean(answer);
      try {
        if (!answer) {
          answer = await opts.judge({ direction, tool, payload: viewText, policies: judged });
          cache.set(key, answer);
        }
        llm = { provider: answer.provider, model: answer.model, tokens: cached ? 0 : answer.tokens, cached };
        for (const v of answer.violations) {
          const p = natural.find((n) => n.id === v.id)!;
          const action = p.action as RuleAction;
          findings.push({ rule_id: `policy:${p.id}`, category: 'policy', action: action === 'redact' ? 'block' : action, reason: `Policy "${p.name}": ${v.reason}` });
        }
      } catch (err) {
        // A judge that refuses for a reason the caller must see (no credit) ends the check.
        if ((err as { fatal?: boolean }).fatal) throw err;
        const message = (err as Error).message?.slice(0, 200) || 'judge failed';
        llm = { provider: 'none', model: 'none', tokens: 0, cached: false, error: message };
        // Each policy's on_error decides; the strictest wins.
        const fallback = mergeVerdicts(natural.map((p) => p.on_error ?? 'flag'));
        if (fallback !== 'allow') {
          findings.push({ rule_id: 'policy-judge-error', category: 'policy', action: fallback as RuleAction, reason: `Could not judge plain-English policies (${message})` });
        }
      }
    }
    verdict = mergeVerdicts(findings.map((f) => f.action));
  }

  const redacted = verdict === 'redact' ? mapStrings(payload, (path, text) => redactSpans(text, spans.get(path) ?? [])) : null;
  const reasons = [...new Set(findings.filter((f) => f.action === verdict || verdict === 'redact' || verdict === 'flag').map((f) => f.reason))];

  return {
    verdict,
    reasons: verdict === 'block' ? [...new Set(findings.filter((f) => f.action === 'block').map((f) => f.reason))] : reasons,
    rule_ids: [...new Set(findings.map((f) => f.rule_id))],
    redacted,
    latency_ms: Math.max(0, Math.round(now() - t0)),
    findings,
    ...(llm ? { llm } : {}),
  };
}

/** A firewall bound to one set of policies, judge and cache. */
export function createFirewall(opts: FirewallOptions = {}) {
  const cache = opts.cache ?? new LruVerdictCache();
  return {
    check: (input: CheckInput, extra: Partial<FirewallOptions> = {}) => checkPayload(input, { ...opts, cache, ...extra }),
  };
}
