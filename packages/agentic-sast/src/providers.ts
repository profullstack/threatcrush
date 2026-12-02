/**
 * Model lanes for the agentic scan, on the house router.
 *
 * House rule: c0mpute first, OpenAI/Anthropic only as fallbacks (alternating
 * per call, via @profullstack/ai-providers), with a c0mpute timeout short
 * enough that the fallback actually helps. A paid fallback is only ever used
 * when its key is in the environment, i.e. the operator configured it; and
 * `--no-paid-fallback` (or AI_PAID_FALLBACK=off) keeps code on c0mpute.
 *
 * `--ai-url` points at any OpenAI-compatible endpoint (a local Ollama, say):
 * then that is the only destination and no code leaves the machine.
 */
import { AiRouter, OpenAIProvider, createAiProviders } from '@profullstack/ai-providers';
import type { Llm, LlmRequest, LlmResponse } from './types';

export interface LaneOptions {
  /** `--models a,b`: one lane each. Prefix with c0mpute:, anthropic:, openai: or local:. */
  models?: string[];
  aiUrl?: string;
  aiKey?: string;
  /** Default true (house rule), but only for keys present in env. */
  paidFallback?: boolean;
  /** Per-call c0mpute timeout. Default 30 s; the stall timer is half that (min 15 s). */
  c0mputeTimeoutMs?: number;
  env?: Record<string, string | undefined>;
  /** c0mpute jobs in flight for the whole scan. Default 8 (the library default of 2 starves a scan). */
  c0mputeConcurrency?: number;
  /** Test seam. */
  router?: AiRouter;
}

export interface LaneSetup {
  lanes: Llm[];
  /** Every place code chunks may be sent, for the consent line. */
  destinations: string[];
  local: boolean;
}

type Target = 'c0mpute' | 'openai' | 'anthropic' | 'local';

export function parseModelSpec(spec: string): { target: Target; model: string } {
  const s = spec.trim();
  const m = /^(c0mpute|compute|anthropic|claude|openai|local|ollama):(.+)$/i.exec(s);
  if (m) {
    const p = m[1].toLowerCase();
    const target: Target = p === 'claude' ? 'anthropic' : p === 'compute' ? 'c0mpute' : p === 'ollama' ? 'local' : (p as Target);
    return { target, model: m[2].trim() };
  }
  if (/^claude-/i.test(s)) return { target: 'anthropic', model: s };
  if (/^(gpt-|o\d|chatgpt)/i.test(s)) return { target: 'openai', model: s };
  return { target: 'c0mpute', model: s };
}

class RouterLane implements Llm {
  constructor(
    readonly label: string,
    private readonly router: AiRouter,
    private readonly pin: { only?: string[]; models?: { c0mpute?: string; openai?: string; anthropic?: string } },
  ) {}

  async generate(req: LlmRequest): Promise<LlmResponse> {
    const r = await this.router.generateText({
      system: req.system,
      user: req.user,
      maxTokens: req.maxTokens,
      temperature: req.temperature,
      json: req.json,
      feature: req.feature,
      ...(this.pin.models ? { models: this.pin.models } : {}),
      ...(this.pin.only ? { only: this.pin.only } : {}),
    } as Parameters<AiRouter['generateText']>[0]);
    return {
      text: r.text,
      model: r.model,
      provider: r.provider,
      inputTokens: r.usage?.inputTokens ?? 0,
      outputTokens: r.usage?.outputTokens ?? 0,
    };
  }
}

class LocalLane implements Llm {
  private readonly p: OpenAIProvider;
  constructor(
    readonly label: string,
    baseUrl: string,
    apiKey: string,
    private readonly model: string,
  ) {
    this.p = new OpenAIProvider({ baseUrl, apiKey, model, timeoutMs: 300_000 });
  }

  async generate(req: LlmRequest): Promise<LlmResponse> {
    const r = await this.p.generate({ system: req.system, user: req.user, maxTokens: req.maxTokens, temperature: req.temperature, json: req.json });
    return { text: r.text, model: r.model || this.model, provider: 'local', inputTokens: r.usage?.inputTokens ?? 0, outputTokens: r.usage?.outputTokens ?? 0 };
  }
}

export function buildLanes(opts: LaneOptions = {}): LaneSetup {
  const env = opts.env ?? process.env;
  const specs = (opts.models ?? []).map((s) => s.trim()).filter(Boolean);
  const aiUrl = opts.aiUrl || env.THREATCRUSH_AI_URL;
  const aiKey = opts.aiKey || env.THREATCRUSH_AI_KEY || 'local';

  if (aiUrl && specs.every((s) => parseModelSpec(s).target === 'c0mpute' || parseModelSpec(s).target === 'local')) {
    const models = specs.length ? specs.map((s) => parseModelSpec(s).model) : [env.THREATCRUSH_AI_MODEL || 'qwen2.5-coder:7b'];
    return {
      lanes: models.map((m) => new LocalLane(`local:${m}`, aiUrl, aiKey, m)),
      destinations: [`${aiUrl} (your endpoint)`],
      local: true,
    };
  }

  const timeoutMs = opts.c0mputeTimeoutMs ?? 30_000;
  const paid = opts.paidFallback ?? !/^(0|off|false|no)$/i.test(env.AI_PAID_FALLBACK ?? '');
  const router =
    opts.router ??
    createAiProviders({
      env,
      paidFallback: paid,
      // A scan retries busy answers itself (engine backoff). The library's 30 s
      // park after one 429 left both providers idle for minutes on a big repo.
      router: { capacityMs: 5_000, capacityMaxMs: 60_000 },
      c0mpute: {
        timeoutMs,
        stallMs: Math.max(15_000, Math.floor(timeoutMs / 2)),
        concurrency: opts.c0mputeConcurrency ?? (Number(env.C0MPUTE_CONCURRENCY) || 8),
      },
    });
  const names = new Set(router.providers.map((p) => p.name));
  const destinations: string[] = [];
  if (names.has('c0mpute')) destinations.push('c0mpute peer network (infernetprotocol.com)');
  if (names.has('openai')) destinations.push('OpenAI (fallback, OPENAI_API_KEY)');
  if (names.has('anthropic')) destinations.push('Anthropic (fallback, ANTHROPIC_API_KEY)');
  if (destinations.length === 0) throw new Error('no model provider is configured (c0mpute disabled and no paid key)');

  if (specs.length === 0) {
    return { lanes: [new RouterLane('house-router', router, {})], destinations, local: false };
  }
  const lanes: Llm[] = specs.map((spec) => {
    const { target, model } = parseModelSpec(spec);
    if (target === 'local') {
      if (!aiUrl) throw new Error(`model "${spec}" needs --ai-url`);
      return new LocalLane(`local:${model}`, aiUrl, aiKey, model);
    }
    if (target === 'c0mpute') return new RouterLane(`c0mpute:${model}`, router, { models: { c0mpute: model } });
    if (!names.has(target)) throw new Error(`model "${spec}" needs ${target === 'openai' ? 'OPENAI_API_KEY' : 'ANTHROPIC_API_KEY'} (and paid fallback enabled)`);
    return new RouterLane(`${target}:${model}`, router, { only: [target], models: { [target]: model } });
  });
  if (aiUrl) destinations.push(`${aiUrl} (your endpoint)`);
  return { lanes, destinations, local: false };
}
