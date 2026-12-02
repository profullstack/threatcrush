/**
 * Shared vocabulary for the agentic SAST pipeline.
 *
 * The pipeline is five phases, each a plain function over these types:
 *
 *   1. map       repo map + threat model (no model calls needed)
 *   2. discover  chunked model review, highest-risk code first, under a budget
 *   3. verify    a second pass that must cite file:line and a source->sink path
 *   4. triage    CWE, severity, confidence, dedupe across chunks and models
 *   5. variants  grep the repo for each confirmed sink, re-verify the hits
 *
 * Nothing in here knows which model provider is behind an `Llm`. The CLI wires
 * the house router (c0mpute first, paid fallback) or a local endpoint.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** One model "lane". An ensemble is several lanes. */
export interface Llm {
  /** Human label for reports, e.g. `c0mpute:qwen2.5-coder:7b` or `router`. */
  readonly label: string;
  generate(req: LlmRequest): Promise<LlmResponse>;
}

export interface LlmRequest {
  system: string;
  user: string;
  maxTokens: number;
  temperature?: number;
  json?: boolean;
  feature?: string;
}

export interface LlmResponse {
  text: string;
  /** Model that actually answered (after any fallback). */
  model: string;
  /** Provider that actually answered (`c0mpute`, `anthropic`, `openai`, `local`). */
  provider: string;
  inputTokens: number;
  outputTokens: number;
}

export interface FileInfo {
  /** POSIX path relative to the scan root. */
  path: string;
  language: string;
  loc: number;
  bytes: number;
  isTest: boolean;
  isDoc: boolean;
  /** Lines that look like request handlers / CLI entry points. */
  entryLines: number[];
  /** Lines that read attacker-reachable input. */
  sourceLines: number[];
  /** Lines with a dangerous sink, keyed by sink class. */
  sinkLines: { line: number; kind: string }[];
  /** Pattern-SAST hits from @threatcrush/scan on this file. */
  sastLines: { line: number; ruleId: string; cwe?: string }[];
  /** Local files this one imports (resolved paths). */
  imports: string[];
  /** Computed by the threat model: higher reviews first. */
  priority: number;
  /** True when some entry point reaches this file through local imports. */
  reachable: boolean;
}

export interface ThreatModel {
  root: string;
  files: FileInfo[];
  totals: { files: number; loc: number; codeFiles: number; codeLoc: number };
  languages: Record<string, number>;
  entryPoints: { file: string; line: number }[];
  /** Short prose for prompts: what the app is, where the boundaries are. */
  summary: string;
  sinkCounts: Record<string, number>;
}

export interface Chunk {
  id: string;
  /** One or more file windows packed together. */
  parts: { file: string; startLine: number; endLine: number }[];
  /** Estimated input tokens for the code alone. */
  tokens: number;
  priority: number;
}

/** What a model claims before verification. */
export interface Candidate {
  file: string;
  line: number;
  cwe: string;
  title: string;
  severity: Severity;
  source: string;
  sink: string;
  description: string;
  confidence: number;
  /** Lane label that proposed it. */
  foundBy: string;
  /** `discovery` (model read the code), `variant` (variant hunt), `sink-sweep` (unread risky call site), `pattern` (pattern-SAST hit). */
  origin: 'discovery' | 'variant' | 'sink-sweep' | 'pattern';
  variantOf?: string;
}

export interface Vote {
  lane: string;
  provider: string;
  model: string;
  verdict: 'confirmed' | 'rejected' | 'dropped' | 'error';
  confidence: number;
  reason: string;
}

export interface AgenticFinding {
  id: string;
  file: string;
  line: number;
  endLine: number;
  cwe: string;
  title: string;
  severity: Severity;
  /** 0..1 after triage (model confidence x ensemble agreement). */
  confidence: number;
  message: string;
  /** Verbatim attacker-controlled expression (or `hardcoded`/`configuration`). */
  source: string;
  sourceLine?: number;
  /** Verbatim sink expression at `line`. */
  sink: string;
  /** source -> ... -> sink, as cited by the verifier. */
  path: string;
  excerpt: string;
  origin: Candidate['origin'];
  variantOf?: string;
  /** Distinct (provider, model) pairs that confirmed / that voted at all. */
  agreement: { confirmed: number; voted: number; lanes: string[] };
  votes: Vote[];
}

export interface Budget {
  /** Total token budget (input + output, estimated) across all phases. */
  tokens: number;
  /** Fractions of `tokens` reserved for each phase. Defaults 0.6 / 0.3 / 0.1. */
  discoveryShare?: number;
  verifyShare?: number;
  variantShare?: number;
}

export interface Coverage {
  filesTotal: number;
  filesReviewed: number;
  locTotal: number;
  locReviewed: number;
  /** Of the files the threat model ranked risky (has a sink or SAST hit), how many were read. */
  riskyFiles: number;
  riskyReviewed: number;
  /** Files only covered by the cheap sink sweep, not a full read. */
  sweptFiles: number;
  truncated: boolean;
}

export interface PhaseStats {
  calls: number;
  errors: number;
  /** Calls retried after a busy/rate-limit answer. */
  retries?: number;
  inputTokens: number;
  outputTokens: number;
  ms: number;
}

export interface AgenticReport {
  root: string;
  findings: AgenticFinding[];
  /** Candidates the verifier rejected or that cited nothing checkable. */
  dropped: { candidate: Candidate; reason: string }[];
  threatModel: Pick<ThreatModel, 'totals' | 'languages' | 'entryPoints' | 'summary' | 'sinkCounts'>;
  coverage: Coverage;
  phases: Record<'threatModel' | 'discovery' | 'verify' | 'variants', PhaseStats>;
  lanes: string[];
  /** Providers/models that actually answered at least once. */
  answered: string[];
  budget: { tokens: number; used: number };
  errors: string[];
  /** Wall-clock time of the whole scan. */
  elapsedMs?: number;
}

export interface AgenticOptions {
  lanes: Llm[];
  budget?: Budget;
  /** Globs to skip (gitignore-flavoured), merged with `.threatcrushignore`. */
  exclude?: readonly string[];
  /** Calls in flight per lane. Default 4. */
  concurrency?: number;
  /** Max code tokens per discovery chunk. Default 3500. */
  chunkTokens?: number;
  /** Ensemble rule: keep findings confirmed by `any` lane (default) or a `majority`. */
  consensus?: 'any' | 'majority';
  /** Include test/doc/example files in discovery. Default false. */
  includeTests?: boolean;
  /** Max discovery passes over the whole repo while budget allows (later passes look for what earlier ones missed). Default 3. */
  discoveryPasses?: number;
  /** Do not queue pattern-SAST hits for verification. */
  noPatternCandidates?: boolean;
  /** Skip the variant hunt. */
  noVariants?: boolean;
  /** Ask a model for a short threat-model narrative (1 call). Default true. */
  modelThreatModel?: boolean;
  onProgress?: (phase: string, done: number, total: number) => void;
  /** Debug hook: every model call and its raw answer (or error). */
  trace?: (phase: string, lane: string, req: LlmRequest, res: LlmResponse | null, error?: string) => void;
  /** Retries per call on busy/rate-limit errors (shared backoff). Default 8. */
  maxRetries?: number;
  /** Test seam for waiting. */
  sleep?: (ms: number) => Promise<void>;
  /** Test seam for the clock. */
  now?: () => number;
}
