import "server-only";
import { randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  checkPayload,
  createAiJudge,
  InputError,
  LruVerdictCache,
  parseCheckInput,
  type CheckInput,
  type CheckResult,
  type Finding,
  type Judge,
} from "@threatcrush/agent-firewall";
import { balanceOf } from "@/lib/credit-codes";
import { notifyIncident } from "@/lib/incidents/notify";
import { pageable, upsertIncident } from "@/lib/incidents/store";
import { emitToOrg } from "@/lib/webhooks/hub";
import type { FirewallCaller } from "./auth";
import { FirewallError, policiesForCheck } from "./store";

/**
 * POST /api/v1/firewall/check, behind every surface (REST, MCP, CLI remote
 * mode, the c0mpute tool executor).
 *
 * Pricing (billed to the org owner's ThreatCrush credit balance, topped up via
 * CoinPay; no card processor):
 *   - deterministic checks: free up to FREE_CHECKS_PER_DAY per org, then
 *     PRICE_PER_1K_CHECKS_USD per thousand;
 *   - plain-English policies (the model path): free up to
 *     FREE_LLM_TOKENS_PER_MONTH tokens inspected per org, then
 *     PRICE_PER_1M_TOKENS_USD per million. Cached verdicts are free.
 * Over an allowance with no credit, the check is HTTP 402.
 */
export const FREE_CHECKS_PER_DAY = 100_000;
export const PRICE_PER_1K_CHECKS_USD = 0.02;
export const FREE_LLM_TOKENS_PER_MONTH = 1_000_000;
export const PRICE_PER_1M_TOKENS_USD = 2;
export const MAX_PAYLOAD_BYTES = 1_000_000;
export const INCIDENT_WINDOW_MS = 10 * 60 * 1000;

export interface ContractResult {
  verdict: CheckResult["verdict"];
  reasons: string[];
  rule_ids: string[];
  redacted: unknown | null;
  latency_ms: number;
  event_id: string;
}

// ─── Allowance counters: loaded from the event log once per process, then counted here ───

const dayKey = () => new Date().toISOString().slice(0, 10);
const monthKey = () => new Date().toISOString().slice(0, 7);
const checksToday = new Map<string, { day: string; n: number }>();
const tokensThisMonth = new Map<string, { month: string; n: number }>();

async function countChecksToday(admin: SupabaseClient, orgId: string): Promise<number> {
  const day = dayKey();
  const hit = checksToday.get(orgId);
  if (hit && hit.day === day) return hit.n;
  const { count } = await admin
    .from("firewall_events")
    .select("id", { count: "exact", head: true })
    .eq("org_id", orgId)
    .gte("created_at", `${day}T00:00:00.000Z`);
  const n = count ?? 0;
  checksToday.set(orgId, { day, n });
  return n;
}

async function llmTokensThisMonth(admin: SupabaseClient, orgId: string): Promise<number> {
  const month = monthKey();
  const hit = tokensThisMonth.get(orgId);
  if (hit && hit.month === month) return hit.n;
  const { data } = await admin
    .from("firewall_events")
    .select("total:llm_tokens.sum()")
    .eq("org_id", orgId)
    .gte("created_at", `${month}-01T00:00:00.000Z`)
    .single();
  const n = Number((data as { total?: number } | null)?.total) || 0;
  tokensThisMonth.set(orgId, { month, n });
  return n;
}

// ─── Who pays: the org's creator (its owner) ───

const payers = new Map<string, { at: number; userId: string; email: string }>();

async function payerOf(admin: SupabaseClient, orgId: string): Promise<{ userId: string; email: string } | null> {
  const hit = payers.get(orgId);
  if (hit && Date.now() - hit.at < 10 * 60_000) return hit;
  const { data: org } = await admin.from("organizations").select("created_by").eq("id", orgId).maybeSingle();
  const userId = (org as { created_by?: string } | null)?.created_by;
  if (!userId) return null;
  const { data } = await admin.auth.admin.getUserById(userId);
  const payer = { at: Date.now(), userId, email: data?.user?.email ?? "" };
  payers.set(orgId, payer);
  return payer;
}

const balances = new Map<string, { at: number; usd: number }>();

async function hasCredit(admin: SupabaseClient, orgId: string): Promise<boolean> {
  const payer = await payerOf(admin, orgId);
  if (!payer) return false;
  const hit = balances.get(payer.userId);
  if (hit && Date.now() - hit.at < 60_000) return hit.usd > 0;
  const usd = await balanceOf(admin, payer.userId);
  balances.set(payer.userId, { at: Date.now(), usd });
  return usd > 0;
}

class PaymentRequired extends Error {
  fatal = true;
}

const NO_CREDIT = "The free allowance for this organization is used and its ThreatCrush credit balance is empty. Top up at https://threatcrush.com/usage (CoinPay).";

// ─── The judge: one router and one verdict cache per process ───

let defaultJudge: Judge | null = null;
const verdictCache = new LruVerdictCache(20_000, 6 * 60 * 60 * 1000);
let judgeForTests: Judge | null = null;

export function setJudgeForTests(judge: Judge | null): void {
  judgeForTests = judge;
}

function judge(): Judge {
  if (judgeForTests) return judgeForTests;
  defaultJudge ??= createAiJudge();
  return defaultJudge;
}

// ─── The check ───

export async function runFirewallCheck(
  admin: SupabaseClient,
  caller: FirewallCaller,
  raw: unknown,
  defer: (task: () => Promise<unknown>) => void,
): Promise<ContractResult> {
  let input: CheckInput;
  try {
    input = parseCheckInput(raw);
  } catch (err) {
    if (err instanceof InputError) throw new FirewallError(400, err.message);
    throw err;
  }
  const payloadBytes = Buffer.byteLength(JSON.stringify(input.payload ?? null));
  if (payloadBytes > MAX_PAYLOAD_BYTES) throw new FirewallError(400, `payload is ${payloadBytes} bytes; the limit is ${MAX_PAYLOAD_BYTES}`);
  if (!input.context?.source && caller.p.kind === "agent") input.context = { ...input.context, source: caller.p.name };

  const { orgId } = caller;
  const used = await countChecksToday(admin, orgId);
  const billedCheck = used >= FREE_CHECKS_PER_DAY;
  if (billedCheck && !(await hasCredit(admin, orgId))) throw new FirewallError(402, NO_CREDIT);

  const policies = await policiesForCheck(admin, orgId, input.context?.owner);
  let billedTokens = false;
  const gatedJudge: Judge = async (req) => {
    if ((await llmTokensThisMonth(admin, orgId)) >= FREE_LLM_TOKENS_PER_MONTH) {
      if (!(await hasCredit(admin, orgId))) throw new PaymentRequired(NO_CREDIT);
      billedTokens = true;
    }
    return judge()(req);
  };

  let result: CheckResult;
  try {
    result = await checkPayload(input, { policies, judge: gatedJudge, cache: verdictCache });
  } catch (err) {
    if (err instanceof PaymentRequired) throw new FirewallError(402, err.message);
    throw err;
  }

  // Count now, so the next request in this process sees it.
  const day = checksToday.get(orgId);
  if (day) day.n++;
  const tokens = result.llm?.tokens ?? 0;
  const month = tokensThisMonth.get(orgId);
  if (month && tokens) month.n += tokens;

  const cost = (billedCheck ? PRICE_PER_1K_CHECKS_USD / 1000 : 0) + (billedTokens ? (tokens / 1_000_000) * PRICE_PER_1M_TOKENS_USD : 0);
  const eventId = randomUUID();
  defer(() => recordCheck(admin, caller, input, result, { eventId, payloadBytes, cost }));

  return {
    verdict: result.verdict,
    reasons: result.reasons,
    rule_ids: result.rule_ids,
    redacted: result.redacted,
    latency_ms: result.latency_ms,
    event_id: eventId,
  };
}

/** Findings without anything that came from the payload (they never carry values anyway). */
const safeFindings = (findings: Finding[]) =>
  findings.slice(0, 100).map((f) => ({
    rule_id: f.rule_id,
    category: f.category,
    action: f.action,
    reason: f.reason.slice(0, 300),
    path: f.path?.slice(0, 200),
    type: f.type,
    ...(f.fingerprint ? { fingerprint: f.fingerprint } : {}),
    ...(f.test_value ? { test_value: true } : {}),
  }));

/** The log row, the bill, and for a block the incident and the webhook. Runs after the response. */
export async function recordCheck(
  admin: SupabaseClient,
  caller: FirewallCaller,
  input: CheckInput,
  result: CheckResult,
  meta: { eventId: string; payloadBytes: number; cost: number },
): Promise<void> {
  const { orgId, p } = caller;
  const ctx = input.context ?? {};
  let incidentId: string | null = null;
  try {
    if (result.verdict === "block") incidentId = await raiseBlockIncident(admin, caller, input, result, meta.eventId);
  } catch (err) {
    console.error("[firewall] incident failed:", (err as Error).message);
  }

  const { error } = await admin.from("firewall_events").insert({
    id: meta.eventId,
    org_id: orgId,
    agent_key_id: p.kind === "agent" ? p.keyId : null,
    user_id: p.kind === "user" ? p.userId : null,
    owner: ctx.owner ?? null,
    session: ctx.session ?? null,
    source: ctx.source ?? null,
    agent: ctx.agent ?? null,
    direction: input.direction,
    tool: input.tool.slice(0, 200),
    verdict: result.verdict,
    reasons: result.reasons.slice(0, 50),
    rule_ids: result.rule_ids.slice(0, 100),
    findings: safeFindings(result.findings),
    payload_bytes: meta.payloadBytes,
    latency_ms: result.latency_ms,
    llm_provider: result.llm?.provider ?? null,
    llm_model: result.llm?.model ?? null,
    llm_tokens: result.llm?.tokens ?? 0,
    llm_cached: result.llm?.cached ?? false,
    cost_usd: meta.cost,
    incident_id: incidentId,
  });
  if (error) console.error("[firewall] event insert failed:", error.message);

  if (meta.cost > 0) {
    const payer = await payerOf(admin, orgId);
    if (payer) {
      const { error: billErr } = await admin.from("usage_events").insert({
        user_id: payer.userId,
        email: payer.email,
        module: "agent-firewall",
        action: result.llm && !result.llm.cached ? "policy-check" : "check",
        cost_usd: meta.cost,
        request_count: 1,
        metadata: { org_id: orgId, event_id: meta.eventId, llm_tokens: result.llm?.tokens ?? 0, provider: result.llm?.provider ?? null },
      });
      if (billErr) console.error("[firewall] usage insert failed:", billErr.message);
      const b = balances.get(payer.userId);
      if (b) b.usd -= meta.cost;
    }
  }
}

const SEVERE = new Set(["secret", "destructive"]);
const recentIncidents = new Map<string, number>();

/**
 * One incident per rule per session per 10 minutes (the event log is the
 * record; this process also remembers, so a burst does not race the insert).
 * Org webhooks get firewall.blocked for every incident raised.
 */
async function raiseBlockIncident(admin: SupabaseClient, caller: FirewallCaller, input: CheckInput, result: CheckResult, eventId: string): Promise<string | null> {
  const { orgId, p } = caller;
  const ctx = input.context ?? {};
  const blocking = result.findings.filter((f) => f.action === "block");
  const rule = blocking[0]?.rule_id ?? "blocked";
  const session = ctx.session ?? "";
  const key = `${orgId}|${session}|${rule}`;
  const now = Date.now();
  const last = recentIncidents.get(key);
  if (last && now - last < INCIDENT_WINDOW_MS) return null;
  let q = admin
    .from("firewall_events")
    .select("id")
    .eq("org_id", orgId)
    .not("incident_id", "is", null)
    .contains("rule_ids", [rule])
    .gte("created_at", new Date(now - INCIDENT_WINDOW_MS).toISOString())
    .limit(1);
  q = session ? q.eq("session", session) : q.is("session", null);
  const { data: prior } = await q;
  if (prior && prior.length) {
    recentIncidents.set(key, now);
    return null;
  }
  recentIncidents.set(key, now);
  if (recentIncidents.size > 20_000) recentIncidents.delete(recentIncidents.keys().next().value as string);

  const severity = blocking.some((f) => SEVERE.has(f.category)) ? "high" : "medium";
  const at = new Date(now).toISOString();
  const who = [ctx.source && `source ${ctx.source}`, ctx.owner && `owner ${ctx.owner}`, session && `session ${session}`].filter(Boolean).join(", ");
  const out = await upsertIncident(
    admin,
    orgId,
    p.kind === "agent" ? p.teamId : null,
    {
      team_id: null,
      server_id: null,
      title: `Agent firewall blocked ${input.direction === "call" ? "a call to" : "a result from"} ${input.tool}`.slice(0, 200),
      severity,
      source: "firewall",
      dedupe_key: `firewall:${session || "-"}:${rule}`.slice(0, 200),
      summary: `${result.reasons.join("; ")}${who ? ` (${who})` : ""}`.slice(0, 4000),
      verdict: "blocked by the agent firewall",
      host: null,
      findings: blocking.slice(0, 20).map((f) => ({
        id: f.rule_id.slice(0, 120),
        module: "agent-firewall",
        severity: SEVERE.has(f.category) ? "high" : "medium",
        title: f.reason.slice(0, 300),
        evidence: "evidence" as const,
        at,
      })),
      timeline: [{ at, module: "agent-firewall", summary: `Blocked ${input.direction} of ${input.tool} (event ${eventId})`, evidence: true }],
      recommendations: [
        { action: "Review the firewall event and the agent session that produced it", target: `/api/v1/firewall/events?session=${encodeURIComponent(session)}`, priority: "soon" },
      ],
    },
    { userId: p.kind === "user" ? p.userId : null, agentKeyId: p.kind === "agent" ? p.keyId : null },
  );
  if (out.page && severity === "high") await notifyIncident(pageable(out.incident), admin).catch(() => null);

  await emitToOrg(orgId, [
    {
      type: "firewall.blocked",
      subject: eventId,
      legacy: {
        event: "firewall.blocked",
        title: out.incident.title,
        severity,
        message: result.reasons.join("; "),
        timestamp: at,
        url: `https://threatcrush.com/api/v1/firewall/events?session=${encodeURIComponent(session)}`,
        firewall: {
          event_id: eventId,
          incident_id: out.incident.id,
          tool: input.tool,
          direction: input.direction,
          owner: ctx.owner ?? null,
          session: ctx.session ?? null,
          source: ctx.source ?? null,
          rule_ids: result.rule_ids,
          reasons: result.reasons,
        },
      },
    },
  ]);
  return out.incident.id;
}
