/**
 * `@threatcrush/agent-firewall`: inspect AI agent tool calls and tool results.
 *
 *   import { checkPayload, createAiJudge } from '@threatcrush/agent-firewall';
 *   const r = await checkPayload(
 *     { direction: 'result', tool: 'github.get_issue', payload },
 *     { policies, judge: createAiJudge() },
 *   );
 *   // r.verdict: allow | flag | redact | block; r.redacted when "redact"
 */
export { checkPayload, createFirewall, effectiveAction, InputError, mergeVerdicts, parseCheckInput, policyApplies, redactSpans, secretHints, verdictCacheKey } from './engine';
export type { FirewallOptions } from './engine';
export { LruVerdictCache } from './cache';
export { buildJudgePrompt, createAiJudge, parseJudgeObject } from './judge';
export type { AiJudgeOptions } from './judge';
export { BUILTIN_RULES, ibanValid, isDeleteTool, luhn, MASS_EMAIL_THRESHOLD, matchString } from './rules';
export type { BuiltinRule, Match } from './rules';
export { globMatch, mapStrings, stableStringify, walkStrings } from './walk';
export type * from './types';
