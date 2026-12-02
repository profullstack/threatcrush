import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import type { Principal } from "@/lib/access";

// ─── Fakes: a chainable Supabase query that answers from `tables`, and records writes ───

let principal: Principal | null = null;
let tables: Record<string, Array<Record<string, unknown>>> = {};
let todayCount = 0;
const inserts: Array<{ table: string; row: Record<string, unknown> }> = [];
const deferred: Array<Promise<unknown>> = [];
const upsertIncident = vi.fn();
const emitToOrg = vi.fn();

function query(table: string) {
  let head = false;
  let single = false;
  let insertRow: Record<string, unknown> | null = null;
  const q: Record<string, unknown> = {};
  const chain = () => q;
  for (const m of ["eq", "in", "is", "not", "gte", "order", "limit", "contains", "update", "delete"]) q[m] = chain;
  q.select = (_cols?: string, opts?: { head?: boolean }) => {
    head = Boolean(opts?.head);
    return q;
  };
  q.insert = (row: Record<string, unknown>) => {
    insertRow = row;
    inserts.push({ table, row });
    return q;
  };
  q.single = () => {
    single = true;
    return q;
  };
  q.maybeSingle = q.single;
  q.then = (resolve: (v: unknown) => void) => {
    if (head) return resolve({ count: table === "firewall_events" ? todayCount : 0, error: null });
    const rows = insertRow ? [{ id: "new-id", ...insertRow }] : tables[table] ?? [];
    return resolve({ data: single ? rows[0] ?? null : rows, error: null });
  };
  return q;
}

vi.mock("next/server", async (orig) => ({
  ...(await orig<typeof import("next/server")>()),
  after: (task: () => Promise<unknown>) => {
    deferred.push(task());
  },
}));
vi.mock("@/lib/feed-auth", () => ({ feedPrincipal: async () => principal }));
vi.mock("@/lib/supabase", () => ({
  getSupabaseAdmin: () => ({
    from: (table: string) => query(table),
    auth: { admin: { getUserById: async () => ({ data: { user: { email: "owner@example.com" } } }) } },
  }),
}));
vi.mock("@/lib/incidents/store", () => ({ upsertIncident: (...a: unknown[]) => upsertIncident(...a), pageable: (x: unknown) => x }));
vi.mock("@/lib/incidents/notify", () => ({ notifyIncident: async () => null }));
vi.mock("@/lib/webhooks/hub", () => ({ emitToOrg: (...a: unknown[]) => emitToOrg(...a) }));
vi.mock("@/lib/credit-codes", () => ({ balanceOf: async () => 0 }));

import { POST as check } from "../check/route";
import { GET as listPoliciesRoute, POST as createPolicyRoute } from "../policies/route";
import { invalidatePolicies } from "@/lib/firewall/store";
import { setJudgeForTests } from "@/lib/firewall/service";

const agent = (role: "read" | "write" | "admin", orgId = "org-1"): Principal => ({ kind: "agent", keyId: "k1", orgId, teamId: "t1", role, name: "c0mpute-platform" });
const post = (path: string, body: unknown, key = "tc_agent_test") =>
  new NextRequest(`http://localhost/api/v1/firewall${path}`, {
    method: "POST",
    headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  } as never);

// Assembled at runtime: no secret-shaped literal in the source.
const AWS_KEY = ["AK", "IA", "Q3EGRT7XWZPL5N2M"].join("");

beforeEach(() => {
  principal = agent("read");
  tables = {};
  todayCount = 0;
  inserts.length = 0;
  deferred.length = 0;
  upsertIncident.mockReset().mockResolvedValue({ incident: { id: "inc-1", title: "t" }, created: true, page: false });
  emitToOrg.mockReset().mockResolvedValue(1);
  invalidatePolicies("org-1");
  setJudgeForTests(null);
});

describe("POST /api/v1/firewall/check", () => {
  it("is 401 without a credential", async () => {
    principal = null;
    const r = await check(post("/check", { direction: "call", tool: "x", payload: {} }, ""));
    expect(r.status).toBe(401);
  });

  it("is 400 on a bad body", async () => {
    const r = await check(post("/check", { direction: "sideways", tool: "x" }));
    expect(r.status).toBe(400);
  });

  it("is 403 when the key asks for another org", async () => {
    const r = await check(post("/check", { org_id: "org-2", direction: "call", tool: "x", payload: {} }));
    expect(r.status).toBe(403);
  });

  it("allows a clean call and logs it, with exactly the contract fields", async () => {
    const r = await check(post("/check", { direction: "call", tool: "github.create_issue", payload: { title: "Bug", body: "It breaks" }, context: { owner: "did:ex:1", session: "s1", source: "c0mpute" } }));
    expect(r.status).toBe(200);
    const body = await r.json();
    expect(body).toMatchObject({ verdict: "allow", reasons: [], rule_ids: [], redacted: null });
    expect(typeof body.latency_ms).toBe("number");
    expect(Object.keys(body).sort()).toEqual(["event_id", "latency_ms", "reasons", "redacted", "rule_ids", "verdict"]);
    await Promise.all(deferred);
    const ev = inserts.find((i) => i.table === "firewall_events")!.row;
    expect(ev).toMatchObject({ org_id: "org-1", agent_key_id: "k1", owner: "did:ex:1", session: "s1", source: "c0mpute", verdict: "allow", cost_usd: 0 });
    expect(upsertIncident).not.toHaveBeenCalled();
  });

  it("redacts a secret in a result and never stores the value", async () => {
    const r = await check(post("/check", { direction: "result", tool: "github.get_file", payload: { content: `AWS=${AWS_KEY}` } }));
    const body = await r.json();
    expect(body.verdict).toBe("redact");
    expect(body.redacted).toEqual({ content: "AWS=[REDACTED:aws_key]" });
    await Promise.all(deferred);
    expect(JSON.stringify(inserts)).not.toContain(AWS_KEY);
  });

  it("blocks, raises one incident per rule per session, and fires the webhook", async () => {
    const r = await check(post("/check", { direction: "call", tool: "shell.exec", payload: { cmd: "rm -rf /srv/data" }, context: { session: "s9" } }));
    const body = await r.json();
    expect(body.verdict).toBe("block");
    expect(body.rule_ids).toContain("destructive-rm-rf");
    await Promise.all(deferred);
    expect(upsertIncident).toHaveBeenCalledTimes(1);
    const report = upsertIncident.mock.calls[0][3];
    expect(report).toMatchObject({ source: "firewall", severity: "high", dedupe_key: "firewall:s9:destructive-rm-rf" });
    expect(emitToOrg).toHaveBeenCalledWith("org-1", [expect.objectContaining({ type: "firewall.blocked" })]);
    expect(inserts.find((i) => i.table === "firewall_events")!.row.incident_id).toBe("inc-1");

    // Same rule, same session, inside 10 minutes: logged, no second incident.
    deferred.length = 0;
    await check(post("/check", { direction: "call", tool: "shell.exec", payload: { cmd: "rm -rf /srv/other" }, context: { session: "s9" } }));
    await Promise.all(deferred);
    expect(upsertIncident).toHaveBeenCalledTimes(1);
  });

  it("applies the org's plain-English policies through the judge, scoped by owner", async () => {
    tables.firewall_policies = [
      { id: "p1", org_id: "org-1", owner: "did:ex:alice", name: "Acme mail only", kind: "natural", text: "never send email outside @acme.com", action: "block", direction: "call", tools: ["gmail.*"], on_error: "flag", enabled: true },
    ];
    const judge = vi.fn(async () => ({ violations: [{ id: "p1", reason: "recipient is outside acme.com" }], provider: "c0mpute", model: "m", tokens: 300 }));
    setJudgeForTests(judge);
    const payload = { to: "x@elsewhere.example", body: "hi" };
    const alice = await (await check(post("/check", { direction: "call", tool: "gmail.send", payload, context: { owner: "did:ex:alice" } }))).json();
    expect(alice.verdict).toBe("block");
    expect(alice.rule_ids).toContain("policy:p1");
    const bob = await (await check(post("/check", { direction: "call", tool: "gmail.send", payload, context: { owner: "did:ex:bob" } }))).json();
    expect(bob.verdict).toBe("allow");
    expect(judge).toHaveBeenCalledTimes(1);
  });

  it("is 402 past the free daily allowance with no credit", async () => {
    todayCount = 100_000;
    principal = agent("read", "org-402");
    const r = await check(post("/check", { direction: "call", tool: "x", payload: {} }));
    expect(r.status).toBe(402);
  });
});

describe("/api/v1/firewall/policies", () => {
  it("lists policies and the built-in rules", async () => {
    const body = await (await listPoliciesRoute(new NextRequest("http://localhost/api/v1/firewall/policies", { headers: { authorization: "Bearer tc_agent_x" } } as never))).json();
    expect(body.policies).toEqual([]);
    expect(body.builtin_rules.map((r: { id: string }) => r.id)).toContain("pii-card-number");
  });

  it("needs write to create, and validates", async () => {
    expect((await createPolicyRoute(post("/policies", { kind: "natural", text: "no repo deletes" }))).status).toBe(403);
    principal = agent("write");
    expect((await createPolicyRoute(post("/policies", { kind: "pattern", text: "([" }))).status).toBe(400);
    expect((await createPolicyRoute(post("/policies", { kind: "builtin", text: "not-a-rule", action: "off" }))).status).toBe(400);
    const r = await createPolicyRoute(post("/policies", { kind: "natural", text: "no repo deletes", tools: ["github.*"] }));
    expect(r.status).toBe(201);
    expect(inserts.find((i) => i.table === "firewall_policies")!.row).toMatchObject({ org_id: "org-1", kind: "natural", action: "block", tools: ["github.*"] });
  });
});
