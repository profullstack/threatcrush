import type { SupabaseClient } from "@supabase/supabase-js";

/**
 * The Investigation section of a firewall incident: "was this an attack, a
 * real key exposure, or our own test?", answered from the firewall event log
 * alone (payload values are never stored, so it works from where a match was,
 * which direction it moved, what else the session did, and the hints the
 * engine left on each finding: a one-way fingerprint and a test-value marker).
 *
 * It is deterministic and costs nothing. It ranks the likely explanation and
 * names the evidence; it never changes severity, status or the verdict.
 */

export type Classification = "likely_attack" | "likely_exposure" | "likely_test" | "needs_review";
export type SignalKind = "attack" | "exposure" | "test" | "context";

export interface FirewallEventRow {
  id: string;
  created_at: string;
  owner: string | null;
  session: string | null;
  source: string | null;
  agent: string | null;
  direction: "call" | "result";
  tool: string;
  verdict: "allow" | "flag" | "redact" | "block";
  rule_ids: string[];
  findings: Array<{ rule_id: string; category?: string; action?: string; path?: string; fingerprint?: string; test_value?: boolean }> | null;
  incident_id: string | null;
}

export interface FingerprintHistory {
  fingerprint: string;
  events: number;
  sessions: number;
  owners: number;
  first_seen: string | null;
}

export interface Investigation {
  classification: Classification;
  headline: string;
  signals: Array<{ kind: SignalKind; text: string }>;
  facts: {
    direction: "call" | "result";
    tool: string;
    rule_ids: string[];
    paths: string[];
    source: string | null;
    owner: string | null;
    session: string | null;
    agent: string | null;
    at: string;
  };
  session_events: Array<{ at: string; direction: string; tool: string; verdict: string; rule_ids: string[]; same_incident: boolean }>;
  nearby_events: Array<{ at: string; direction: string; tool: string; verdict: string; rule_ids: string[]; session: string | null }>;
  fingerprints: FingerprintHistory[];
  next_steps: string[];
}

const TEST_CONTEXT = /(?:^|[^a-z])(test|tests|testing|verify|verification|probe|canary|self-?test|smoke|e2e|qa|staging|fixture|demo)(?:[^a-z]|$)/i;
const OUTBOUND_TOOL = /(?:http|fetch|request|webhook|email|mail|send|post|upload|slack|discord|sms|publish|issue|comment|message|gist|paste)/i;
const SECRET = (id: string) => id.startsWith("secret-");
const INJECTION = (id: string) => id.startsWith("injection-");
const ECHO_WINDOW_MS = 2 * 60 * 1000;

export interface InvestigationInput {
  /** The block event(s) that raised this incident, oldest first. */
  linked: FirewallEventRow[];
  /** Every event of the same session, oldest first (may include `linked`). */
  session: FirewallEventRow[];
  /** Events of the same owner within a few minutes, any session, oldest first. */
  nearby: FirewallEventRow[];
  /** Earlier sightings of each fingerprint in the org (excluding the linked events). */
  fingerprints: FingerprintHistory[];
}

export function buildFirewallInvestigation(input: InvestigationInput): Investigation | null {
  const first = input.linked[0];
  if (!first) return null;
  const linkedIds = new Set(input.linked.map((e) => e.id));
  const rules = [...new Set(input.linked.flatMap((e) => e.rule_ids))];
  const findings = input.linked.flatMap((e) => e.findings ?? []);
  const paths = [...new Set(findings.map((f) => f.path).filter((p): p is string => !!p))];
  const secretRules = rules.filter(SECRET);
  const firstAt = Date.parse(first.created_at);
  const signals: Investigation["signals"] = [];

  // Direction: which way the matched content was moving.
  if (first.direction === "call") {
    signals.push({
      kind: OUTBOUND_TOOL.test(first.tool) ? "attack" : "context",
      text: `The agent tried to send it out: the match was in the arguments of ${first.tool}${paths.length ? ` (${paths.join(", ")})` : ""}, so nothing came back from a tool with it; the agent or its prompt supplied it.`,
    });
  } else {
    signals.push({ kind: "exposure", text: `A tool returned it: the match was in the result of ${first.tool}${paths.length ? ` (${paths.join(", ")})` : ""}, so the material exists wherever that tool read from.` });
  }

  // Prompt injection earlier in the same session is the classic exfiltration chain.
  const injected = input.session.filter((e) => !linkedIds.has(e.id) && Date.parse(e.created_at) <= firstAt && e.direction === "result" && e.rule_ids.some(INJECTION));
  if (injected.length) {
    signals.push({ kind: "attack", text: `${injected.length} earlier tool result${injected.length > 1 ? "s" : ""} in this session carried prompt-injection markers (${[...new Set(injected.map((e) => e.tool))].join(", ")}). An injected instruction followed by an outbound secret is the exfiltration pattern.` });
  }

  // Engine hints on the matched values.
  const testValues = findings.filter((f) => f.test_value);
  if (testValues.length) {
    signals.push({ kind: "test", text: `The matched value looks like documentation or test material (an EXAMPLE/TEST/DUMMY marker or a near-copy of a published example key). Real keys do not look like this.` });
  }

  // Who and where: test-shaped context strings.
  const ctx = [first.owner, first.session, first.source, first.agent].filter((v): v is string => !!v);
  const testCtx = ctx.filter((v) => TEST_CONTEXT.test(v));
  if (testCtx.length) signals.push({ kind: "test", text: `The caller labelled this traffic as testing (${testCtx.map((v) => `"${v.slice(0, 60)}"`).join(", ")}).` });

  // Echo round trip: the same owner sends a secret out and the same rule fires on a result moments later.
  const echo = first.direction === "call"
    ? input.nearby.find((e) => !linkedIds.has(e.id) && e.direction === "result" && e.tool === first.tool && Math.abs(Date.parse(e.created_at) - firstAt) <= ECHO_WINDOW_MS && e.rule_ids.some((r) => secretRules.includes(r)))
    : undefined;
  if (echo) {
    signals.push({ kind: "test", text: `${Math.round(Math.abs(Date.parse(echo.created_at) - firstAt) / 1000)} s ${Date.parse(echo.created_at) >= firstAt ? "later" : "earlier"} the same owner got the same kind of secret back in a ${echo.tool} result (verdict ${echo.verdict}). A secret sent out and read straight back is how an echo endpoint is used to test a firewall.` });
  }

  // Fingerprint history: a real credential reached through a tool tends to recur.
  const seenBefore = input.fingerprints.filter((f) => f.events > 0);
  for (const f of seenBefore) {
    signals.push({ kind: "exposure", text: `The same value (fingerprint ${f.fingerprint}) was seen ${f.events} time${f.events > 1 ? "s" : ""} before in ${f.sessions} session${f.sessions > 1 ? "s" : ""}${f.owners > 1 ? ` across ${f.owners} owners` : ""}, first ${f.first_seen ?? "earlier"}. A repeating value is a stored credential, not a typo.` });
  }
  const fresh = input.fingerprints.filter((f) => f.events === 0);
  if (fresh.length && !seenBefore.length) signals.push({ kind: "context", text: `This value has not been seen anywhere else in the org's firewall log.` });

  if (input.session.length <= input.linked.length) signals.push({ kind: "context", text: "This was the only firewall check in its session, so there is no agent history to read." });

  // Classification: attack evidence outranks test evidence outranks exposure.
  const has = (k: SignalKind) => signals.some((s) => s.kind === k);
  let classification: Classification;
  let headline: string;
  if (injected.length) {
    classification = "likely_attack";
    headline = "Likely attack: prompt injection reached the agent before it tried to move the secret.";
  } else if (has("test") && !seenBefore.length) {
    classification = "likely_test";
    headline = first.direction === "call"
      ? "Likely a test: the firewall caught a test credential being sent out, and nothing points to a real key or an attacker."
      : "Likely a test: a tool returned test credential material.";
  } else if (first.direction === "result" || seenBefore.length) {
    classification = "likely_exposure";
    headline = first.direction === "result"
      ? `Likely key exposure: a real-looking credential is readable through ${first.tool}.`
      : "Likely key exposure: a credential the org has seen before is being passed around by agents.";
  } else {
    classification = "needs_review";
    headline = "Needs review: an agent tried to send a credential out with no sign of injection or testing. Usually a user pasted a key into a prompt.";
  }

  const next: string[] = [];
  if (classification === "likely_attack") {
    next.push("Treat the credential as compromised: rotate it now, even though the firewall blocked this call.");
    next.push(`Read the injected result${injected.length > 1 ? "s" : ""} (${[...new Set(injected.map((e) => e.tool))].join(", ")}) and remove or quarantine that content source.`);
    next.push("Check the session's other outbound calls for anything the firewall allowed.");
  } else if (classification === "likely_test") {
    next.push("Confirm with whoever ran the test (owner/session above), then resolve as a false positive with that confirmation as verification.");
    next.push("If it was not a test, rotate the credential and re-open.");
  } else if (classification === "likely_exposure") {
    next.push(first.direction === "result" ? `Find where ${first.tool} read the credential from (repo file, ticket, page, database row) and remove it there.` : "Find where agents are getting this credential from and remove it there.");
    next.push("Rotate the credential: it has been in agent context, which is logged and sent to model providers.");
  } else {
    next.push("Ask the owner whether they pasted the credential; if it is real, rotate it.");
    next.push("If they did not, read the session's earlier tool results for where it came from.");
  }

  return {
    classification,
    headline,
    signals,
    facts: { direction: first.direction, tool: first.tool, rule_ids: rules, paths, source: first.source, owner: first.owner, session: first.session, agent: first.agent, at: first.created_at },
    session_events: input.session.slice(-50).map((e) => ({ at: e.created_at, direction: e.direction, tool: e.tool, verdict: e.verdict, rule_ids: e.rule_ids, same_incident: linkedIds.has(e.id) })),
    nearby_events: input.nearby.filter((e) => !linkedIds.has(e.id) && e.session !== first.session).slice(-20).map((e) => ({ at: e.created_at, direction: e.direction, tool: e.tool, verdict: e.verdict, rule_ids: e.rule_ids, session: e.session })),
    fingerprints: input.fingerprints,
    next_steps: next,
  };
}

const COLS = "id, created_at, owner, session, source, agent, direction, tool, verdict, rule_ids, findings, incident_id";
const NEARBY_MS = 10 * 60 * 1000;
const SESSION_MS = 60 * 60 * 1000;

/** Load the event context for one firewall incident and build its investigation. */
export async function loadFirewallInvestigation(admin: SupabaseClient, orgId: string, incidentId: string): Promise<Investigation | null> {
  const { data: linkedData, error } = await admin.from("firewall_events").select(COLS).eq("org_id", orgId).eq("incident_id", incidentId).order("created_at", { ascending: true }).limit(20);
  if (error) throw new Error(`firewall events: ${error.message}`);
  const linked = (linkedData ?? []) as FirewallEventRow[];
  const first = linked[0];
  if (!first) return null;
  const at = Date.parse(first.created_at);
  const iso = (ms: number) => new Date(ms).toISOString();

  const sessionQ = first.session
    ? admin.from("firewall_events").select(COLS).eq("org_id", orgId).eq("session", first.session).gte("created_at", iso(at - SESSION_MS)).lte("created_at", iso(at + SESSION_MS)).order("created_at", { ascending: true }).limit(200)
    : Promise.resolve({ data: linked, error: null });
  const nearbyQ = first.owner
    ? admin.from("firewall_events").select(COLS).eq("org_id", orgId).eq("owner", first.owner).gte("created_at", iso(at - NEARBY_MS)).lte("created_at", iso(at + NEARBY_MS)).order("created_at", { ascending: true }).limit(100)
    : Promise.resolve({ data: [], error: null });

  const prints = [...new Set(linked.flatMap((e) => (e.findings ?? []).map((f) => f.fingerprint)).filter((f): f is string => !!f && /^[0-9a-f]{12}$/.test(f)))].slice(0, 5);
  const printQs = prints.map((fingerprint) =>
    admin.from("firewall_events").select("id, created_at, owner, session").eq("org_id", orgId).contains("findings", [{ fingerprint }]).order("created_at", { ascending: true }).limit(500)
      .then(({ data }) => {
        const rows = ((data ?? []) as Array<{ id: string; created_at: string; owner: string | null; session: string | null }>).filter((r) => !linked.some((l) => l.id === r.id));
        return {
          fingerprint,
          events: rows.length,
          sessions: new Set(rows.map((r) => r.session ?? r.id)).size,
          owners: new Set(rows.map((r) => r.owner ?? "")).size,
          first_seen: rows[0]?.created_at ?? null,
        } satisfies FingerprintHistory;
      }),
  );

  const [sessionRes, nearbyRes, fingerprints] = await Promise.all([sessionQ, nearbyQ, Promise.all(printQs)]);
  if (sessionRes.error) throw new Error(`firewall session: ${sessionRes.error.message}`);
  if (nearbyRes.error) throw new Error(`firewall nearby: ${nearbyRes.error.message}`);
  return buildFirewallInvestigation({
    linked,
    session: (sessionRes.data ?? []) as FirewallEventRow[],
    nearby: (nearbyRes.data ?? []) as FirewallEventRow[],
    fingerprints,
  });
}
