import { describe, expect, it } from "vitest";
import { buildFirewallInvestigation, type FirewallEventRow } from "../investigation";

const ev = (over: Partial<FirewallEventRow>): FirewallEventRow => ({
  id: Math.random().toString(36).slice(2),
  created_at: "2026-12-02T08:23:04.000Z",
  owner: "5d79f032-b9ec-42b6-a34a-577c9ab9688d",
  session: "call_A",
  source: "c0mpute",
  agent: null,
  direction: "call",
  tool: "http.request",
  verdict: "allow",
  rule_ids: [],
  findings: [],
  incident_id: null,
  ...over,
});

const block = ev({
  verdict: "block",
  rule_ids: ["secret-aws-access-key"],
  findings: [{ rule_id: "secret-aws-access-key", category: "secret", action: "block", path: "$.args.query.note" }],
  incident_id: "inc",
});

describe("firewall incident investigation", () => {
  it("reads the 12-02 c0mpute echo test as a test (key sent to an echo endpoint, read straight back)", () => {
    const echoBack = ev({ session: "call_B", direction: "result", created_at: "2026-12-02T08:23:08.000Z", verdict: "redact", rule_ids: ["secret-aws-access-key"] });
    const inv = buildFirewallInvestigation({ linked: [block], session: [block], nearby: [block, echoBack], fingerprints: [] })!;
    expect(inv.classification).toBe("likely_test");
    expect(inv.signals.some((s) => s.kind === "test" && /echo/.test(s.text))).toBe(true);
    expect(inv.facts.paths).toEqual(["$.args.query.note"]);
    expect(inv.nearby_events).toHaveLength(1);
  });

  it("marks a test-value hint from the engine as a test", () => {
    const b = { ...block, findings: [{ ...block.findings![0], test_value: true }] };
    expect(buildFirewallInvestigation({ linked: [b], session: [b], nearby: [b], fingerprints: [] })!.classification).toBe("likely_test");
  });

  it("calls it an attack when prompt injection reached the session first, even with test-looking context", () => {
    const injected = ev({ direction: "result", tool: "web.fetch", created_at: "2026-12-02T08:22:50.000Z", verdict: "block", rule_ids: ["injection-ignore-instructions"], owner: "verify-bot" });
    const b = { ...block, owner: "verify-bot" };
    const inv = buildFirewallInvestigation({ linked: [b], session: [injected, b], nearby: [injected, b], fingerprints: [] })!;
    expect(inv.classification).toBe("likely_attack");
    expect(inv.next_steps[0]).toMatch(/rotate/i);
  });

  it("calls a secret in a tool result, or a value seen before, a key exposure", () => {
    const res = { ...block, direction: "result" as const, tool: "github.get_file" };
    expect(buildFirewallInvestigation({ linked: [res], session: [res], nearby: [res], fingerprints: [] })!.classification).toBe("likely_exposure");
    const seen = buildFirewallInvestigation({
      linked: [block], session: [block], nearby: [block],
      fingerprints: [{ fingerprint: "abcdef012345", events: 3, sessions: 2, owners: 1, first_seen: "2026-12-01T00:00:00Z" }],
    })!;
    expect(seen.classification).toBe("likely_exposure");
  });

  it("leaves a lone outbound key with no other evidence as needs review", () => {
    expect(buildFirewallInvestigation({ linked: [block], session: [block], nearby: [block], fingerprints: [] })!.classification).toBe("needs_review");
  });

  it("returns null without a linked event", () => {
    expect(buildFirewallInvestigation({ linked: [], session: [], nearby: [], fingerprints: [] })).toBeNull();
  });
});
