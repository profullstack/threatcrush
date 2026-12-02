import "server-only";
import type { SupabaseClient } from "@supabase/supabase-js";
import { BUILTIN_RULES, type Policy } from "@threatcrush/agent-firewall";

/** Policies and events for the agent firewall (supabase/migrations/*_agent_firewall.sql). */

export const MAX_POLICIES_PER_ORG = 200;

export class FirewallError extends Error {
  constructor(public status: 400 | 402 | 404 | 409 | 429 | 500, message: string) {
    super(message);
  }
}

export interface PolicyRow extends Policy {
  org_id: string;
  owner: string | null;
  created_at: string;
  updated_at: string;
}

const COLUMNS = "id, org_id, owner, name, kind, text, action, direction, tools, on_error, enabled, created_at, updated_at";
const KINDS = new Set(["natural", "pattern", "builtin"]);
const ACTIONS = new Set(["flag", "redact", "block", "off"]);
const ON_ERROR = new Set(["allow", "flag", "block"]);
const BUILTIN_TARGETS = new Set([
  ...BUILTIN_RULES.map((r) => r.id),
  ...["secret", "pii", "injection", "destructive"].map((c) => `category:${c}`),
]);

const bad = (m: string) => new FirewallError(400, m);

/** Validate a create (full) or update (partial) body into columns. */
export function parsePolicyBody(raw: unknown, partial: boolean): Record<string, unknown> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw bad("body must be a JSON object");
  const o = raw as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  const has = (k: string) => o[k] !== undefined;

  if (!partial || has("kind")) {
    if (typeof o.kind !== "string" || !KINDS.has(o.kind)) throw bad("kind must be natural, pattern or builtin");
    out.kind = o.kind;
  }
  if (!partial || has("text")) {
    if (typeof o.text !== "string" || !o.text.trim() || o.text.length > 2000) throw bad("text must be 1-2000 characters");
    out.text = o.text.trim();
  }
  if (!partial || has("name")) {
    const name = typeof o.name === "string" && o.name.trim() ? o.name.trim() : typeof out.text === "string" ? out.text.slice(0, 60) : "";
    if (!name || name.length > 120) throw bad("name must be 1-120 characters");
    out.name = name;
  }
  if (has("action")) {
    if (typeof o.action !== "string" || !ACTIONS.has(o.action)) throw bad("action must be flag, redact, block or off");
    out.action = o.action;
  } else if (!partial) out.action = "block";
  if (has("direction")) {
    if (o.direction !== null && o.direction !== "call" && o.direction !== "result") throw bad('direction must be "call", "result" or null');
    out.direction = o.direction;
  }
  if (has("tools")) {
    if (!Array.isArray(o.tools) || o.tools.length > 50 || o.tools.some((t) => typeof t !== "string" || !t.trim() || t.length > 200)) {
      throw bad("tools must be an array of up to 50 tool globs");
    }
    out.tools = (o.tools as string[]).map((t) => t.trim());
  }
  if (has("on_error")) {
    if (typeof o.on_error !== "string" || !ON_ERROR.has(o.on_error)) throw bad("on_error must be allow, flag or block");
    out.on_error = o.on_error;
  }
  if (has("enabled")) {
    if (typeof o.enabled !== "boolean") throw bad("enabled must be a boolean");
    out.enabled = o.enabled;
  }
  if (has("owner")) {
    if (o.owner !== null && (typeof o.owner !== "string" || !o.owner.trim() || o.owner.length > 200)) throw bad("owner must be a string or null");
    out.owner = typeof o.owner === "string" ? o.owner.trim() : null;
  }
  return out;
}

/** Cross-field checks once kind/text/action are known. */
export function checkPolicyShape(p: { kind: string; text: string; action: string }): void {
  if (p.kind === "pattern") {
    if (p.text.length > 500) throw bad("a pattern policy's regex must be at most 500 characters");
    try {
      new RegExp(p.text, "gi");
    } catch (err) {
      throw bad(`invalid regular expression: ${(err as Error).message}`);
    }
    if (p.action === "off") throw bad("a pattern policy's action must be flag, redact or block");
  }
  if (p.kind === "builtin" && !BUILTIN_TARGETS.has(p.text)) {
    throw bad("a builtin policy's text must be a built-in rule id or category:secret|pii|injection|destructive (GET /api/v1/firewall/policies lists them)");
  }
  if (p.kind === "natural" && p.action === "off") throw bad("a natural policy's action must be flag or block");
}

export async function listPolicies(admin: SupabaseClient, orgId: string): Promise<PolicyRow[]> {
  const { data, error } = await admin.from("firewall_policies").select(COLUMNS).eq("org_id", orgId).order("created_at", { ascending: true }).limit(MAX_POLICIES_PER_ORG);
  if (error) throw new Error(`firewall policies: ${error.message}`);
  return (data ?? []) as unknown as PolicyRow[];
}

export async function getPolicy(admin: SupabaseClient, orgId: string, id: string): Promise<PolicyRow> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw new FirewallError(404, "No such policy");
  const { data } = await admin.from("firewall_policies").select(COLUMNS).eq("org_id", orgId).eq("id", id).maybeSingle();
  if (!data) throw new FirewallError(404, "No such policy");
  return data as unknown as PolicyRow;
}

export async function createPolicy(admin: SupabaseClient, orgId: string, userId: string | null, raw: unknown): Promise<PolicyRow> {
  const cols = parsePolicyBody(raw, false);
  checkPolicyShape(cols as { kind: string; text: string; action: string });
  const { count } = await admin.from("firewall_policies").select("id", { count: "exact", head: true }).eq("org_id", orgId);
  if ((count ?? 0) >= MAX_POLICIES_PER_ORG) throw new FirewallError(409, `At most ${MAX_POLICIES_PER_ORG} policies per organization`);
  const { data, error } = await admin.from("firewall_policies").insert({ ...cols, org_id: orgId, created_by: userId }).select(COLUMNS).single();
  if (error) throw new Error(`firewall policy insert: ${error.message}`);
  invalidatePolicies(orgId);
  return data as unknown as PolicyRow;
}

export async function updatePolicy(admin: SupabaseClient, orgId: string, id: string, raw: unknown): Promise<PolicyRow> {
  const current = await getPolicy(admin, orgId, id);
  const cols = parsePolicyBody(raw, true);
  checkPolicyShape({ ...current, ...cols } as { kind: string; text: string; action: string });
  const { data, error } = await admin
    .from("firewall_policies")
    .update({ ...cols, updated_at: new Date().toISOString() })
    .eq("org_id", orgId)
    .eq("id", id)
    .select(COLUMNS)
    .single();
  if (error) throw new Error(`firewall policy update: ${error.message}`);
  invalidatePolicies(orgId);
  return data as unknown as PolicyRow;
}

export async function deletePolicy(admin: SupabaseClient, orgId: string, id: string): Promise<{ deleted: string }> {
  await getPolicy(admin, orgId, id);
  const { error } = await admin.from("firewall_policies").delete().eq("org_id", orgId).eq("id", id);
  if (error) throw new Error(`firewall policy delete: ${error.message}`);
  invalidatePolicies(orgId);
  return { deleted: id };
}

// ─── Policies for a check: cached per org for a few seconds (every check reads them) ───

const POLICY_TTL_MS = 15_000;
const policyCache = new Map<string, { at: number; rows: PolicyRow[] }>();

export function invalidatePolicies(orgId: string): void {
  policyCache.delete(orgId);
}

/** The org's enabled policies that apply to this owner (org-wide ones plus the owner's own). */
export async function policiesForCheck(admin: SupabaseClient, orgId: string, owner: string | undefined): Promise<PolicyRow[]> {
  let hit = policyCache.get(orgId);
  if (!hit || Date.now() - hit.at > POLICY_TTL_MS) {
    const { data, error } = await admin.from("firewall_policies").select(COLUMNS).eq("org_id", orgId).eq("enabled", true).limit(MAX_POLICIES_PER_ORG);
    if (error) throw new Error(`firewall policies: ${error.message}`);
    hit = { at: Date.now(), rows: (data ?? []) as unknown as PolicyRow[] };
    policyCache.set(orgId, hit);
    if (policyCache.size > 5000) policyCache.delete(policyCache.keys().next().value as string);
  }
  return hit.rows.filter((r) => !r.owner || r.owner === owner);
}

// ─── Events ───

export interface EventQuery {
  verdict?: unknown;
  tool?: unknown;
  owner?: unknown;
  session?: unknown;
  since?: unknown;
  limit?: unknown;
}

export async function listEvents(admin: SupabaseClient, orgId: string, q: EventQuery) {
  const limit = Math.min(500, Math.max(1, Number(q.limit) || 100));
  let query = admin
    .from("firewall_events")
    .select("id, created_at, owner, session, source, agent, direction, tool, verdict, reasons, rule_ids, payload_bytes, latency_ms, llm_provider, llm_model, llm_tokens, llm_cached, cost_usd, incident_id")
    .eq("org_id", orgId)
    .order("created_at", { ascending: false })
    .limit(limit);
  if (typeof q.verdict === "string" && q.verdict && q.verdict !== "all") {
    const verdicts = q.verdict.split(",").filter((v) => ["allow", "flag", "redact", "block"].includes(v));
    if (verdicts.length) query = query.in("verdict", verdicts);
  }
  if (typeof q.tool === "string" && q.tool) query = query.eq("tool", q.tool);
  if (typeof q.owner === "string" && q.owner) query = query.eq("owner", q.owner);
  if (typeof q.session === "string" && q.session) query = query.eq("session", q.session);
  if (typeof q.since === "string" && q.since) {
    const since = new Date(q.since);
    if (!Number.isFinite(since.getTime())) throw bad("since must be a date");
    query = query.gte("created_at", since.toISOString());
  }
  const { data, error } = await query;
  if (error) throw new Error(`firewall events: ${error.message}`);
  return { events: data ?? [] };
}
