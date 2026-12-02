/**
 * Types shared by the engine, the API and every surface that calls it.
 *
 * The wire shape (`CheckInput` in, `CheckResult` out) is the contract the
 * ThreatCrush API and the c0mpute tool executor both speak:
 *
 *   in:  { direction, tool, payload, context: { owner, session, source, agent } }
 *   out: { verdict, reasons, rule_ids, redacted, latency_ms }
 */

export type Direction = 'call' | 'result';

/** Ordered weakest to strongest: merging keeps the strongest. */
export type Verdict = 'allow' | 'flag' | 'redact' | 'block';

/** What a rule asks for when it matches. `off` disables a built-in rule. */
export type RuleAction = 'flag' | 'redact' | 'block';

export type Category = 'secret' | 'pii' | 'injection' | 'destructive' | 'pattern' | 'policy';

export interface CheckContext {
  /** Who the agent acts for: a CoinPay `sub`, a user id, any stable string. */
  owner?: string;
  /** One agent run / conversation. Incident rate limits are per session. */
  session?: string;
  /** The calling platform, e.g. "c0mpute", "mcp-proxy", "cli". */
  source?: string;
  /** The agent's name, when the caller has one. */
  agent?: string;
}

export interface CheckInput {
  direction: Direction;
  /** Tool name, e.g. "github.create_issue" or an MCP tool name. */
  tool: string;
  /** Tool arguments (direction "call") or tool result (direction "result"). Any JSON. */
  payload: unknown;
  context?: CheckContext;
}

/** One thing a check found. Never carries the matched value. */
export interface Finding {
  rule_id: string;
  category: Category;
  action: RuleAction;
  /** Human-readable, safe to log: names the kind and where, never the value. */
  reason: string;
  /** JSON path of the string that matched, e.g. "$.body" or "$.items[2].text". */
  path?: string;
  /** Placeholder type used when redacting, e.g. "aws_key". */
  type?: string;
  /**
   * Secrets only: the first 12 hex characters of the SHA-256 of the matched
   * value, so the same credential can be correlated across events without
   * storing it. Not set for short values, where a hash could be brute-forced.
   */
  fingerprint?: string;
  /**
   * Secrets only: the value looks like documentation or test material (an
   * "EXAMPLE"/"TEST"/"DUMMY" marker, or a near-copy of a published example
   * key). A hint for investigation; it never changes the verdict.
   */
  test_value?: boolean;
}

export interface CheckResult {
  verdict: Verdict;
  reasons: string[];
  rule_ids: string[];
  /** The payload with matches replaced by [REDACTED:type], when verdict is "redact"; else null. */
  redacted: unknown | null;
  latency_ms: number;
  /** Detail behind `reasons`, for logs and dashboards. */
  findings: Finding[];
  /** Set when a plain-English policy was judged by a model. */
  llm?: LlmUsage;
}

export interface LlmUsage {
  provider: string;
  model: string;
  /** Prompt + completion tokens, estimated when the provider does not report them. */
  tokens: number;
  cached: boolean;
  /** The judge failed (timeout, every provider down) and `on_error` decided. */
  error?: string;
}

/**
 * A policy row. Three kinds:
 *  - natural: plain English ("never send email outside @acme.com"), judged by a model
 *    only after every deterministic check passed;
 *  - pattern: a regular expression of your own, matched against every string;
 *  - builtin: switches a built-in rule or a whole category off, or changes its action.
 */
export interface Policy {
  id: string;
  name: string;
  kind: 'natural' | 'pattern' | 'builtin';
  enabled: boolean;
  /** natural: the policy text. pattern: the regex source. builtin: a rule id or "category:<name>". */
  text: string;
  /** What a match does. builtin also accepts "off". */
  action: RuleAction | 'off';
  /** Limit to one direction; omitted = both. */
  direction?: Direction | null;
  /** Tool globs ("github.*", "*.delete_*"); omitted or empty = every tool. */
  tools?: string[] | null;
  /** natural only: what happens when the judge cannot answer. Default "flag". */
  on_error?: 'allow' | 'flag' | 'block';
}

export interface JudgeRequest {
  direction: Direction;
  tool: string;
  /** The payload, already redacted of secrets and PII, as JSON text. */
  payload: string;
  policies: Array<{ id: string; text: string }>;
}

export interface JudgeAnswer {
  violations: Array<{ id: string; reason: string }>;
  provider: string;
  model: string;
  tokens: number;
}

/**
 * Judges plain-English policies. The engine never calls it unless one applies.
 * A thrown error with `fatal: true` propagates out of checkPayload; any other
 * error is a judge failure the policies' `on_error` decides.
 */
export type Judge = (req: JudgeRequest) => Promise<JudgeAnswer>;

/** Verdict cache keyed by (policy hash, normalized input hash). */
export interface VerdictCache {
  get(key: string): JudgeAnswer | undefined;
  set(key: string, value: JudgeAnswer): void;
}
