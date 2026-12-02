import "server-only";
import { randomInt, randomUUID } from "node:crypto";
import { isIP } from "node:net";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  atLeast,
  findingsRoleOf,
  incidentRoleInScope,
  incidentRoleOf,
  incidentScopeIn,
  serverRoleOf,
  teamRoleOf,
  type Principal,
  type TeamRole,
} from "@/lib/access";
import {
  IncidentError,
  isStatus,
  isUuid,
  mergeReport,
  parseIncidentReport,
  SEVERITY_RANK,
  type IncidentReport,
  type ReportFinding,
  type Recommendation,
  type Severity,
  type TimelineEntry,
} from "./report";
import type { PageableIncident } from "./notify";
import { forensicEvidence, type DetectionEvidence } from "./forensics";
import { loadFirewallInvestigation, type Investigation } from "@/lib/firewall/investigation";
import { findSecret } from "./secret-guard";
import { ipsInText, summarizeBans, type BanAction, type IpBanSummary } from "./bans";
import { deployKeyOf, describeOrigin, describeOriginsDetailed, detectionSourceIp, isKnownAutomationOrigin, type AddressFacts } from "./origin";

export { IncidentError } from "./report";

export interface IncidentRow {
  id: string;
  short_code: string;
  human_code: string;
  org_id: string;
  team_id: string | null;
  server_id: string | null;
  title: string;
  severity: Severity;
  source: string;
  status: "open" | "acknowledged" | "resolved";
  dedupe_key: string;
  summary: string;
  verdict: string | null;
  triage?: IncidentTriage | null;
  ai_triage?: IncidentAiTriage | null;
  host: string | null;
  findings: ReportFinding[];
  timeline: TimelineEntry[];
  recommendations: Recommendation[];
  raise_count: number;
  assignee_id: string | null;
  fix_status: FixStatus;
  fix_pr_url: string | null;
  fix_test_status: FixTestStatus;
  fix_test_summary: string | null;
  fix_test_url: string | null;
  fix_verification: string | null;
  fix_blocked_reason: string | null;
  fix_updated_at: string | null;
  fix_updated_by_user: string | null;
  fix_updated_by_agent_key: string | null;
  created_by_user: string | null;
  created_by_agent_key: string | null;
  first_seen_at: string;
  last_seen_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
  resolution?: { reason: string; action: string; verification: string; actor_user_id: string | null; actor_agent_key_id: string | null; at: string } | null;
  last_notified_at: string | null;
  created_at: string;
  updated_at: string;
}

export type FixStatus = "unassigned" | "assigned" | "in_progress" | "blocked" | "pr_open" | "testing" | "tested" | "fixed" | "false_positive";
export type FixTestStatus = "not_run" | "running" | "passed" | "failed" | "skipped";
export interface IncidentTriage {
  version: number;
  engine: string;
  category: string;
  priority: "P1" | "P2" | "P3";
  confidence: number;
  disposition: string;
  needs_human_review: boolean;
  summary: string;
  next_action: string;
  severity_preserved: boolean;
  triaged_at: string;
}
export interface IncidentAiTriage {
  version: 1;
  engine: 'openai/gpt-5.6-luna';
  disposition: 'likely_benign' | 'likely_real' | 'unclear';
  confidence: number;
  summary: string;
  recommended_action: string;
  action: 'block_source_ip' | 'acknowledge' | 'review' | 'none';
  evidence_ids: string[];
  triaged_at: string;
  triaged_by_user: string;
}
type FixWorkValues = { status: FixStatus; pr_url: string | null; test_status: FixTestStatus; test_summary: string | null; test_url: string | null; verification: string | null; blocked_reason: string | null };

const FIX_STATUSES: FixStatus[] = ["unassigned", "assigned", "in_progress", "blocked", "pr_open", "testing", "tested", "fixed", "false_positive"];
const FIX_TEST_STATUSES: FixTestStatus[] = ["not_run", "running", "passed", "failed", "skipped"];

/** What the caller should do after a raise: page (new, or escalated to critical) or not. */
export interface RaiseOutcome {
  incident: IncidentRow;
  created: boolean;
  page: boolean;
}

const SUMMARY_COLUMNS =
  "id, short_code, human_code, org_id, team_id, server_id, title, severity, source, status, host, raise_count, assignee_id, fix_status, fix_test_status, triage, ai_triage, first_seen_at, last_seen_at, acknowledged_at, resolved_at, last_notified_at, created_at, updated_at";
const MAX_NOTE = 4000;
const FIX_WORK_FIELDS = new Set(["status", "pr_url", "test_status", "test_summary", "test_url", "verification", "blocked_reason"]);

function validHttpsUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && Boolean(url.hostname) && !url.username && !url.password;
  } catch {
    return false;
  }
}

function incidentShortCode(title: string, id: string): string {
  const prefix = title.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 16) || "incident";
  return `${prefix}${id.replace(/-/g, "").slice(-14)}`;
}

async function availableHumanCode(admin: SupabaseClient): Promise<string> {
  for (let attempt = 0; attempt < 100; attempt++) {
    const code = randomInt(0, 1_000_000).toString().padStart(6, "0");
    const { data, error } = await admin.from("incidents").select("id").eq("human_code", code).maybeSingle();
    if (error) throw new Error(`incident code lookup: ${error.message}`);
    if (!data) return code;
  }
  throw new Error("could not allocate a unique six-digit incident code");
}

export function pageable(row: IncidentRow): PageableIncident {
  return {
    id: row.id,
    short_code: row.short_code,
    human_code: row.human_code,
    org_id: row.org_id,
    team_id: row.team_id,
    title: row.title,
    severity: row.severity,
    host: row.host,
    summary: row.summary,
    findings_count: Array.isArray(row.findings) ? row.findings.length : 0,
  };
}

/** Which team an incident belongs to, and that the caller may raise it there. */
async function resolveTeam(admin: SupabaseClient, p: Principal, orgId: string, report: IncidentReport): Promise<string | null> {
  if (report.team_id) {
    const { data: team } = await admin.from("teams").select("id, org_id").eq("id", report.team_id).eq("org_id", orgId).maybeSingle();
    if (!team || !atLeast(await teamRoleOf(admin, p, team as { id: string; org_id: string }), "write")) {
      throw new IncidentError(404, "Team not found");
    }
    return report.team_id;
  }
  if (report.server_id) {
    const { data: server } = await admin.from("servers").select("id, org_id, fleet_id").eq("id", report.server_id).eq("org_id", orgId).maybeSingle();
    const s = server as { id: string; org_id: string; fleet_id: string | null } | null;
    if (!s || !atLeast(await serverRoleOf(admin, p, s), "write")) throw new IncidentError(404, "Server not found");
    if (!s.fleet_id) return null;
    const { data: fleet } = await admin.from("fleets").select("team_id").eq("id", s.fleet_id).maybeSingle();
    return (fleet as { team_id?: string } | null)?.team_id ?? null;
  }
  if (p.kind === "agent") {
    if (p.orgId !== orgId || !atLeast(p.role, "write")) throw new IncidentError(403, "Not authorized");
    return p.teamId;
  }
  if (!atLeast(await findingsRoleOf(admin, p, orgId), "write")) throw new IncidentError(403, "Not authorized");
  return null;
}

/**
 * Store a report: a new incident, or folded into the live one with the same
 * dedupe key. Access must already be settled; `by` records who raised it.
 */
export async function upsertIncident(
  admin: SupabaseClient,
  orgId: string,
  teamId: string | null,
  report: IncidentReport,
  by: { userId: string | null; agentKeyId: string | null },
): Promise<RaiseOutcome> {
  const now = new Date().toISOString();
  const live = async () => {
    const { data } = await admin
      .from("incidents")
      .select("*")
      .eq("org_id", orgId)
      .eq("dedupe_key", report.dedupe_key)
      .neq("status", "resolved")
      .maybeSingle();
    return data as IncidentRow | null;
  };

  let existing = await live();
  if (!existing) {
    const id = randomUUID();
    for (let attempt = 0; attempt < 10; attempt++) {
      const humanCode = await availableHumanCode(admin);
      const { data, error } = await admin
        .from("incidents")
        .insert({
          id,
          short_code: incidentShortCode(report.title, id),
          human_code: humanCode,
          org_id: orgId,
          team_id: teamId,
          server_id: report.server_id,
          title: report.title,
          severity: report.severity,
          source: report.source,
          dedupe_key: report.dedupe_key,
          summary: report.summary,
          verdict: report.verdict,
          host: report.host,
          findings: report.findings,
          timeline: report.timeline,
          recommendations: report.recommendations,
          created_by_user: by.userId,
          created_by_agent_key: by.agentKeyId,
          first_seen_at: now,
          last_seen_at: now,
        })
        .select("*")
        .single();
      if (!error && data) return { incident: data as IncidentRow, created: true, page: true };
      // A concurrent raise of the same dedupe key should fold into its row.
      if ((error as { code?: string } | null)?.code !== "23505") throw new Error(`incident insert: ${error?.message}`);
      existing = await live();
      if (existing) break;
      const { data: collision, error: collisionError } = await admin
        .from("incidents").select("id").eq("human_code", humanCode).maybeSingle();
      if (collisionError) throw new Error(`incident code collision check: ${collisionError.message}`);
      if (collision) continue;
      throw new Error(`incident insert: ${error?.message}`);
    }
    if (!existing) throw new Error("incident code allocation retries exhausted");
  }

  const merged = mergeReport(existing, report);
  const severity = SEVERITY_RANK[report.severity] > SEVERITY_RANK[existing.severity] ? report.severity : existing.severity;
  const escalated = severity === "critical" && existing.severity !== "critical";
  const { data, error } = await admin
    .from("incidents")
    .update({
      title: report.title,
      summary: report.summary || existing.summary,
      verdict: report.verdict ?? existing.verdict,
      host: report.host ?? existing.host,
      severity,
      ...merged,
      raise_count: (existing.raise_count ?? 1) + 1,
      last_seen_at: now,
      updated_at: now,
    })
    .eq("id", existing.id)
    .select("*")
    .single();
  if (error || !data) throw new Error(`incident update: ${error?.message}`);
  return { incident: data as IncidentRow, created: false, page: escalated };
}

/** POST /api/orgs/[id]/incidents and MCP incidents_raise. */
export async function raiseIncident(admin: SupabaseClient, p: Principal, orgId: string, raw: unknown): Promise<RaiseOutcome> {
  const report = parseIncidentReport(raw);
  const teamId = await resolveTeam(admin, p, orgId, report);
  return upsertIncident(admin, orgId, teamId, report, {
    userId: p.kind === "user" ? p.userId : null,
    agentKeyId: p.kind === "agent" ? p.keyId : null,
  });
}

export async function listIncidents(
  admin: SupabaseClient,
  p: Principal,
  orgId: string,
  q: { status?: unknown; team_id?: unknown; limit?: unknown; since?: unknown; host?: unknown },
): Promise<{
  incidents: Array<Record<string, unknown>>;
  counts: Record<"open" | "acknowledged" | "resolved", number>;
  triage_counts: { P1: number; P2: number; P3: number; untriaged: number };
}> {
  const scope = await incidentScopeIn(admin, p, orgId);
  if (!scope) throw new IncidentError(403, "Not a member of this organization");
  const limit = Math.min(500, Math.max(1, Number(q.limit) || 100));

  // Everything the caller can see (counts), then the page they asked for.
  const since = typeof q.since === "string" && q.since ? new Date(q.since) : null;
  if (since && !Number.isFinite(since.getTime())) throw new IncidentError(400, "since must be a valid date or timestamp");
  const hostFilter = typeof q.host === "string" ? q.host.trim().toLocaleLowerCase() : "";
  const incidentQuery = admin
    .from("incidents")
    .select(`${SUMMARY_COLUMNS}, findings`)
    .eq("org_id", orgId)
    .order("last_seen_at", { ascending: false });
  if (since) incidentQuery.gte("last_seen_at", since.toISOString());
  const query = await incidentQuery.limit(2000);
  let data = query.data as unknown as IncidentRow[] | null;
  let error: typeof query.error = query.error;
  // The app may deploy just before the separately applied schema migration.
  // Keep incident reads available during that short rollout window.
  if (error && (error as { code?: string }).code === "42703" && error.message.includes("triage")) {
    const legacyColumns = SUMMARY_COLUMNS.replace(", ai_triage", "").replace(", triage", "");
    const legacyQuery = admin.from("incidents").select(`${legacyColumns}, findings`).eq("org_id", orgId).order("last_seen_at", { ascending: false });
    if (since) legacyQuery.gte("last_seen_at", since.toISOString());
    const legacy = await legacyQuery.limit(2000);
    data = legacy.data as unknown as IncidentRow[] | null;
    error = legacy.error;
  }
  if (error) throw new Error(`incidents list: ${error.message}`);
  const visible = ((data ?? []) as Array<IncidentRow>).filter((r) => incidentRoleInScope(scope, r) !== null);

  const counts = { open: 0, acknowledged: 0, resolved: 0 };
  const triageCounts = { P1: 0, P2: 0, P3: 0, untriaged: 0 };
  for (const r of visible) counts[r.status]++;
  for (const r of visible) {
    if (r.status === "resolved") continue;
    const priority = r.triage?.priority;
    if (priority === "P1" || priority === "P2" || priority === "P3") triageCounts[priority]++;
    else triageCounts.untriaged++;
  }

  const statuses = typeof q.status === "string" && q.status && q.status !== "all"
    ? q.status.split(",").filter(isStatus)
    : null;
  const teamFilter = typeof q.team_id === "string" && q.team_id ? q.team_id : null;
  const rows = visible
    .filter((r) => (!statuses || statuses.includes(r.status)) && (!teamFilter || r.team_id === teamFilter)
      && (!hostFilter || (r.host ?? "").toLocaleLowerCase().includes(hostFilter)))
    .sort((a, b) => {
      const rank = (r: IncidentRow) => r.triage?.priority === "P1" ? 1 : r.triage?.priority === "P2" ? 2 : r.triage?.priority === "P3" ? 3 : 4;
      return rank(a) - rank(b) || b.last_seen_at.localeCompare(a.last_seen_at);
    })
    .slice(0, limit);

  const teamIds = [...new Set(rows.map((r) => r.team_id).filter(Boolean))] as string[];
  const teams = new Map<string, string>();
  if (teamIds.length) {
    const { data: t } = await admin.from("teams").select("id, name").in("id", teamIds);
    for (const team of (t ?? []) as Array<{ id: string; name: string }>) teams.set(team.id, team.name);
  }
  const rowIds = rows.map((r) => r.id);
  const { data: assignmentRows, error: assignmentError } = rowIds.length
    ? await admin.from("incident_fix_assignees").select("incident_id, user_id, sort_order").in("incident_id", rowIds).order("sort_order", { ascending: true })
    : { data: [], error: null };
  if (assignmentError) throw new Error(`incidents assignees: ${assignmentError.message}`);
  const assigneeIds = [...new Set(((assignmentRows ?? []) as Array<{ user_id: string }>).map((a) => a.user_id))];
  const memberNames = new Map<string, { name: string; email: string | null }>();
  if (assigneeIds.length) {
    const { data: profiles, error: profileError } = await admin.from("user_profiles").select("id, email, display_name").in("id", assigneeIds);
    if (profileError) throw new Error(`incidents assignee profiles: ${profileError.message}`);
    for (const profile of (profiles ?? []) as Array<{ id: string; email: string | null; display_name: string | null }>) {
      memberNames.set(profile.id, { name: profile.display_name || profile.email || profile.id.slice(0, 8), email: profile.email });
    }
  }
  const assigneesByIncident = new Map<string, Array<{ user_id: string; name: string; email: string | null }>>();
  for (const a of (assignmentRows ?? []) as Array<{ incident_id: string; user_id: string }>) {
    const profile = memberNames.get(a.user_id);
    const list = assigneesByIncident.get(a.incident_id) ?? [];
    list.push({ user_id: a.user_id, name: profile?.name ?? a.user_id.slice(0, 8), email: profile?.email ?? null });
    assigneesByIncident.set(a.incident_id, list);
  }
  return {
    incidents: rows.map(({ findings, ...r }) => ({
      ...r,
      role: incidentRoleInScope(scope, r),
      team_name: r.team_id ? teams.get(r.team_id) ?? null : null,
      assignees: assigneesByIncident.get(r.id) ?? [],
      findings_count: Array.isArray(findings) ? findings.length : 0,
    })),
    counts,
    triage_counts: triageCounts,
  };
}

async function loadWithRole(admin: SupabaseClient, p: Principal, orgId: string, id: string, min: TeamRole) {
  if (!isUuid(id)) throw new IncidentError(404, "Incident not found");
  const { data } = await admin.from("incidents").select("*").eq("id", id).eq("org_id", orgId).maybeSingle();
  const row = data as IncidentRow | null;
  const role = row ? await incidentRoleOf(admin, p, row) : null;
  if (!row || !role) throw new IncidentError(404, "Incident not found");
  if (!atLeast(role, min)) throw new IncidentError(403, `This needs ${min} access to the incident`);
  return { row, role };
}

export async function getIncident(admin: SupabaseClient, p: Principal, orgId: string, id: string) {
  const { row, role } = await loadWithRole(admin, p, orgId, id, "read");
  const [notes, notifications, team, assignedRows, fixEvents] = await Promise.all([
    admin.from("incident_notes").select("id, author_id, body, created_at").eq("incident_id", id).order("created_at", { ascending: true }),
    admin
      .from("incident_notifications")
      .select("id, user_id, channel, status, detail, created_at")
      .eq("incident_id", id)
      .order("created_at", { ascending: false })
      .limit(200),
    row.team_id ? admin.from("teams").select("id, name").eq("id", row.team_id).maybeSingle() : Promise.resolve({ data: null }),
    admin.from("incident_fix_assignees").select("user_id, assigned_at, sort_order").eq("incident_id", id).order("sort_order", { ascending: true }).order("assigned_at", { ascending: true }),
    admin.from("incident_fix_events").select("id, actor_label, event_type, details, created_at").eq("incident_id", id).order("created_at", { ascending: false }).limit(100),
  ]);
  if (assignedRows.error) throw new Error(`incident assignees: ${assignedRows.error.message}`);
  if (fixEvents.error) throw new Error(`incident fix history: ${fixEvents.error.message}`);
  const people = new Set<string>();
  for (const n of (notes.data ?? []) as Array<{ author_id: string | null }>) if (n.author_id) people.add(n.author_id);
  for (const n of (notifications.data ?? []) as Array<{ user_id: string }>) people.add(n.user_id);
  for (const a of (assignedRows.data ?? []) as Array<{ user_id: string }>) people.add(a.user_id);
  if (row.assignee_id) people.add(row.assignee_id);
  const members = await assignableMembers(admin, row);
  for (const m of members) people.delete(m.user_id);
  const names = new Map(members.map((m) => [m.user_id, m.name]));
  if (people.size) {
    const { data: prof } = await admin.from("user_profiles").select("id, email, display_name").in("id", [...people]);
    for (const x of (prof ?? []) as Array<{ id: string; email: string | null; display_name: string | null }>) {
      names.set(x.id, x.display_name || x.email || x.id.slice(0, 8));
    }
  }
  if (row.resolution?.actor_user_id && !names.has(row.resolution.actor_user_id)) {
    const { data: actor } = await admin.from("user_profiles").select("id, display_name, email").eq("id", row.resolution.actor_user_id).maybeSingle();
    if (actor) names.set(actor.id, actor.display_name || actor.email || actor.id.slice(0, 8));
  }
  const refs = [...new Set((row.timeline ?? []).map((t) => /^detection:([0-9a-f-]{36})$/i.exec(t.ref ?? "")?.[1]).filter((id): id is string => !!id && isUuid(id)))].slice(-100);
  let forensics: ReturnType<typeof forensicEvidence>[] = [];
  if (refs.length && row.server_id) {
    const { data, error } = await admin.from("detections")
      .select("id, server_id, rule_id, detected_at, source_ip, username, raw_metadata")
      .eq("organization_id", orgId).eq("server_id", row.server_id).in("id", refs);
    if (error) throw new Error(`incident evidence: ${error.message}`);
    forensics = ((data ?? []) as DetectionEvidence[]).map(forensicEvidence).map((e) => {
      // Old agents may have uploaded secrets. Omit any secret-bearing scalar before returning it.
      return Object.fromEntries(Object.entries(e).map(([k, v]) => [k, typeof v === "string" && findSecret({ [k]: v }) ? "[redacted secret material]" : v])) as ReturnType<typeof forensicEvidence>;
    });
  }
  let ipContext: { source_ip: string; recent_events: Array<Record<string, unknown>>; ban_history: Array<Record<string, unknown>> } | null = null;
  const sourceIps = [...new Set(forensics.map((event) => event.source_ip).filter((value): value is string => !!value && isIP(value) !== 0))];
  if (sourceIps.length === 1 && row.server_id) {
    const sourceIp = sourceIps[0];
    const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();
    const [recentResult, banResult] = await Promise.all([
      admin.from("detections")
        .select("id, server_id, rule_id, detected_at, source_ip, username, raw_metadata, severity, title, description, status")
        .eq("organization_id", orgId).eq("server_id", row.server_id).eq("source_ip", sourceIp)
        .gte("detected_at", since).order("detected_at", { ascending: false }).limit(20),
      admin.from("remediation_actions")
        .select("id, detection_id, action_type, target_value, status, created_at, executed_at, expires_at")
        .eq("organization_id", orgId).eq("server_id", row.server_id).eq("action_type", "block").eq("target_value", sourceIp)
        .order("created_at", { ascending: false }).limit(20),
    ]);
    if (recentResult.error) throw new Error(`recent IP evidence: ${recentResult.error.message}`);
    if (banResult.error) throw new Error(`IP ban history: ${banResult.error.message}`);
    const recentEvents = ((recentResult.data ?? []) as Array<DetectionEvidence & { severity: string; title: string; description: string | null; status: string }>).map((item) => {
      const safe = { ...forensicEvidence(item), severity: item.severity, title: item.title, description: item.description, status: item.status };
      return Object.fromEntries(Object.entries(safe).map(([key, value]) => [key, typeof value === "string" && findSecret({ [key]: value }) ? "[redacted secret material]" : value]));
    });
    const banHistory = ((banResult.data ?? []) as Array<Record<string, unknown>>).map((item) =>
      Object.fromEntries(Object.entries(item).map(([key, value]) => [key, typeof value === "string" && findSecret({ [key]: value }) ? "[redacted secret material]" : value])),
    );
    ipContext = { source_ip: sourceIp, recent_events: recentEvents, ban_history: banHistory };
  }
  // Several attackers share one incident (one per server+rule), so report the block state of every
  // address it names, not only the single-IP case above. Daemon bans live in remediation_actions.
  let bans: IpBanSummary[] = [];
  const incidentIps = [...new Set([
    ...forensics.map((event) => event.source_ip).filter((value): value is string => !!value && isIP(value) !== 0),
    ...(row.timeline ?? []).flatMap((t) => ipsInText(t.summary)),
    ...ipsInText(row.summary),
  ])].slice(0, 50);
  if (incidentIps.length && row.server_id) {
    const firstSeen = Date.parse(row.first_seen_at);
    const earliest = Math.min(Number.isNaN(firstSeen) ? Date.now() : firstSeen, ...(row.timeline ?? []).map((t) => Date.parse(t.at)).filter((n) => !Number.isNaN(n)));
    const since = new Date(earliest - 60 * 60 * 1000).toISOString();
    const { data, error } = await admin.from("remediation_actions")
      .select("action_type, target_value, status, created_at, executed_at, expires_at, metadata")
      .eq("organization_id", orgId).eq("server_id", row.server_id).in("action_type", ["block", "unblock"]).in("target_value", incidentIps)
      .gte("created_at", since).order("created_at", { ascending: true }).limit(1000);
    if (error) throw new Error(`incident bans: ${error.message}`);
    bans = summarizeBans(incidentIps, (data ?? []) as BanAction[]);
  }
  // High-severity firewall blocks get an automatic investigation: attack, exposure or test?
  let investigation: Investigation | null = null;
  if (row.source === "firewall" && (row.severity === "high" || row.severity === "critical")) {
    investigation = await loadFirewallInvestigation(admin, orgId, id).catch((err: Error) => {
      console.error("[incidents] firewall investigation failed:", err.message);
      return null;
    });
  }
  const nameOf = (id: string | null) => (id ? names.get(id) ?? null : null);
  const memberById = new Map(members.map((m) => [m.user_id, m]));
  const assignees = ((assignedRows.data ?? []) as Array<{ user_id: string; assigned_at: string }>).map((a) => ({
    user_id: a.user_id,
    name: memberById.get(a.user_id)?.name ?? nameOf(a.user_id) ?? a.user_id.slice(0, 8),
    email: memberById.get(a.user_id)?.email ?? null,
    assigned_at: a.assigned_at,
  }));
  return {
    incident: { ...row, team_name: (team.data as { name?: string } | null)?.name ?? null, assignee_name: nameOf(row.assignee_id), assignees },
    role,
    forensics,
    ip_context: ipContext,
    bans,
    investigation,
    resolution_actor_name: nameOf(row.resolution?.actor_user_id ?? null),
    members,
    fix_events: fixEvents.data ?? [],
    notes: ((notes.data ?? []) as Array<{ author_id: string | null }>).map((n) => ({ ...n, author_name: nameOf(n.author_id) })),
    notifications: ((notifications.data ?? []) as Array<{ user_id: string }>).map((n) => ({ ...n, user_name: nameOf(n.user_id) })),
  };
}

/** Who an incident can be assigned to: its team's members, or the org's members when it has no team. */
async function assignableMembers(admin: SupabaseClient, row: { org_id: string; team_id: string | null }) {
  let ids: string[];
  if (row.team_id) {
    const { data } = await admin.from("team_members").select("user_id").eq("team_id", row.team_id);
    ids = ((data ?? []) as Array<{ user_id: string }>).map((m) => m.user_id);
  } else {
    const [orgMembers, teamMembers] = await Promise.all([
      admin.from("organization_members").select("user_id").eq("org_id", row.org_id).in("role", ["owner", "admin", "member"]),
      admin.from("team_members").select("user_id, teams!inner(org_id)").eq("teams.org_id", row.org_id),
    ]);
    ids = [...new Set([
      ...((orgMembers.data ?? []) as Array<{ user_id: string }>).map((m) => m.user_id),
      ...((teamMembers.data ?? []) as Array<{ user_id: string }>).map((m) => m.user_id),
    ])];
  }
  if (!ids.length) return [];
  const { data: prof } = await admin.from("user_profiles").select("id, email, display_name").in("id", ids);
  const byId = new Map(((prof ?? []) as Array<{ id: string; email: string | null; display_name: string | null }>).map((x) => [x.id, x]));
  return ids.map((id) => ({ user_id: id, name: byId.get(id)?.display_name || byId.get(id)?.email || id.slice(0, 8), email: byId.get(id)?.email ?? null }));
}

export async function updateIncident(admin: SupabaseClient, p: Principal, orgId: string, id: string, body: Record<string, unknown>) {
  const { row } = await loadWithRole(admin, p, orgId, id, "write");
  const now = new Date().toISOString();
  const patch: Record<string, unknown> = {};
  if (body.status !== undefined && !isStatus(body.status)) throw new IncidentError(400, "status must be open, acknowledged or resolved");
  const actorLabel = p.kind === "agent" ? p.name : p.email || "team member";
  const actorUserId = p.kind === "user" ? p.userId : null;
  const actorAgentKeyId = p.kind === "agent" ? p.keyId : null;

  const fixInput = body.fix_work;
  if (fixInput !== undefined && (!fixInput || typeof fixInput !== "object" || Array.isArray(fixInput))) {
    throw new IncidentError(400, "fix_work must be an object");
  }
  const fixWork = (fixInput ?? {}) as Record<string, unknown>;
  for (const key of Object.keys(fixWork)) if (!FIX_WORK_FIELDS.has(key)) throw new IncidentError(400, `fix_work.${key} is not supported`);
  const fixPatch: Record<string, unknown> = {};
  const nextFix: FixWorkValues = {
    status: row.fix_status,
    pr_url: row.fix_pr_url,
    test_status: row.fix_test_status,
    test_summary: row.fix_test_summary,
    test_url: row.fix_test_url,
    verification: row.fix_verification,
    blocked_reason: row.fix_blocked_reason,
  };
  type FixChange = { from: unknown; to: unknown };
  const fixChanges: Partial<Record<keyof FixWorkValues, FixChange>> = {};
  const recordFixChange = (key: keyof FixWorkValues, change: FixChange) => {
    switch (key) {
      case "status": fixChanges.status = change; break;
      case "pr_url": fixChanges.pr_url = change; break;
      case "test_status": fixChanges.test_status = change; break;
      case "test_summary": fixChanges.test_summary = change; break;
      case "test_url": fixChanges.test_url = change; break;
      case "verification": fixChanges.verification = change; break;
      case "blocked_reason": fixChanges.blocked_reason = change; break;
    }
  };
  for (const [key, value] of Object.entries(fixWork)) {
    if (key === "status") {
      if (typeof value !== "string" || !FIX_STATUSES.includes(value as FixStatus)) {
        throw new IncidentError(400, `fix_work.status must be one of ${FIX_STATUSES.join(", ")}`);
      }
      nextFix.status = value as FixStatus;
    } else if (key === "test_status") {
      if (typeof value !== "string" || !FIX_TEST_STATUSES.includes(value as FixTestStatus)) {
        throw new IncidentError(400, `fix_work.test_status must be one of ${FIX_TEST_STATUSES.join(", ")}`);
      }
      nextFix.test_status = value as FixTestStatus;
    } else {
      if (value !== null && typeof value !== "string") throw new IncidentError(400, `fix_work.${key} must be a string or null`);
      const textValue = typeof value === "string" ? value.trim() : null;
      const max = key === "test_summary" ? 4000 : 2000;
      if (textValue && textValue.length > max) throw new IncidentError(400, `fix_work.${key} is longer than ${max} characters`);
      if ((key === "pr_url" || key === "test_url") && textValue && !validHttpsUrl(textValue)) {
        throw new IncidentError(400, `fix_work.${key} must be a public https URL`);
      }
      if (textValue && findSecret(textValue, `fix_work.${key}`)) throw new IncidentError(422, "Fix progress must not contain secret material");
      switch (key) {
        case "pr_url": nextFix.pr_url = textValue; break;
        case "test_summary": nextFix.test_summary = textValue; break;
        case "test_url": nextFix.test_url = textValue; break;
        case "verification": nextFix.verification = textValue; break;
        case "blocked_reason": nextFix.blocked_reason = textValue; break;
        default: throw new IncidentError(400, `fix_work.${key} is not supported`);
      }
    }
  }
  if (Object.keys(fixWork).length) {
    if (nextFix.status === "blocked" && !(nextFix.blocked_reason as string | null)?.trim()) {
      throw new IncidentError(400, "A blocked incident needs fix_work.blocked_reason");
    }
    if (nextFix.status === "tested" && nextFix.test_status !== "passed") {
      throw new IncidentError(400, "Mark the fix tested only after fix_work.test_status is passed");
    }
    if (["passed", "failed", "skipped"].includes(String(nextFix.test_status)) && !(nextFix.test_summary as string | null)?.trim()) {
      throw new IncidentError(400, "Record a short fix_work.test_summary for passed, failed or skipped tests");
    }
    if (nextFix.status !== row.fix_status) {
      fixPatch.fix_status = nextFix.status;
      recordFixChange("status", { from: row.fix_status ?? null, to: nextFix.status });
    }
    if (nextFix.pr_url !== row.fix_pr_url) {
      fixPatch.fix_pr_url = nextFix.pr_url;
      recordFixChange("pr_url", { from: row.fix_pr_url ?? null, to: nextFix.pr_url });
    }
    if (nextFix.test_status !== row.fix_test_status) {
      fixPatch.fix_test_status = nextFix.test_status;
      recordFixChange("test_status", { from: row.fix_test_status ?? null, to: nextFix.test_status });
    }
    if (nextFix.test_summary !== row.fix_test_summary) {
      fixPatch.fix_test_summary = nextFix.test_summary;
      recordFixChange("test_summary", { from: row.fix_test_summary ?? null, to: nextFix.test_summary });
    }
    if (nextFix.test_url !== row.fix_test_url) {
      fixPatch.fix_test_url = nextFix.test_url;
      recordFixChange("test_url", { from: row.fix_test_url ?? null, to: nextFix.test_url });
    }
    if (nextFix.verification !== row.fix_verification) {
      fixPatch.fix_verification = nextFix.verification;
      recordFixChange("verification", { from: row.fix_verification ?? null, to: nextFix.verification });
    }
    if (nextFix.blocked_reason !== row.fix_blocked_reason) {
      fixPatch.fix_blocked_reason = nextFix.blocked_reason;
      recordFixChange("blocked_reason", { from: row.fix_blocked_reason ?? null, to: nextFix.blocked_reason });
    }
    if (Object.keys(fixPatch).length) {
      patch.fix_updated_at = now;
      patch.fix_updated_by_user = actorUserId;
      patch.fix_updated_by_agent_key = actorAgentKeyId;
      Object.assign(patch, fixPatch);
    }
  }

  let requestedAssigneeIds: string[] | null = null;
  if (body.assignee_ids !== undefined && body.assignee_id !== undefined) {
    throw new IncidentError(400, "Pass assignee_ids or the legacy assignee_id, not both");
  }
  if (body.assignee_ids !== undefined) {
    if (!Array.isArray(body.assignee_ids) || body.assignee_ids.length > 50 || body.assignee_ids.some((x) => !isUuid(x))) {
      throw new IncidentError(400, "assignee_ids must be an array of at most 50 user UUIDs");
    }
    requestedAssigneeIds = [...new Set(body.assignee_ids as string[])];
  } else if (body.assignee_id !== undefined) {
    if (body.assignee_id === null) requestedAssigneeIds = [];
    else if (!isUuid(body.assignee_id)) throw new IncidentError(400, "assignee_id must be a uuid or null");
    else requestedAssigneeIds = [body.assignee_id];
  }
  let assigneeChanges: { added: Array<{ user_id: string; name: string; email: string | null }>; removed: Array<{ user_id: string; name: string; email: string | null }> } | null = null;
  let pendingAssigneeWrite: { added: Array<Record<string, unknown>>; reordered: Array<{ user_id: string; sort_order: number }>; removed: string[] } | null = null;
  if (requestedAssigneeIds !== null) {
    const members = await assignableMembers(admin, row);
    const memberById = new Map(members.map((m) => [m.user_id, m]));
    if (requestedAssigneeIds.some((userId) => !memberById.has(userId))) {
      throw new IncidentError(400, row.team_id ? "Every assignee must be on the incident's team" : "Every assignee must be a member of the org");
    }
    const { data: prior, error } = await admin.from("incident_fix_assignees").select("user_id").eq("incident_id", id);
    if (error) throw new Error(`incident assignees: ${error.message}`);
    const priorIds = ((prior ?? []) as Array<{ user_id: string }>).map((a) => a.user_id);
    const priorSet = new Set(priorIds);
    const requestedSet = new Set(requestedAssigneeIds);
    const added = requestedAssigneeIds.filter((userId) => !priorSet.has(userId));
    const removed = priorIds.filter((userId) => !requestedSet.has(userId));
    const addedRows = requestedAssigneeIds.filter((userId) => !priorSet.has(userId)).map((userId) => ({
      incident_id: id,
      user_id: userId,
      sort_order: requestedAssigneeIds!.indexOf(userId),
      assigned_by_user: actorUserId,
      assigned_by_agent_key: actorAgentKeyId,
      assigned_at: now,
    }));
    const reordered = requestedAssigneeIds.filter((userId) => priorSet.has(userId)).map((userId) => ({
      user_id: userId,
      sort_order: requestedAssigneeIds!.indexOf(userId),
    }));
    pendingAssigneeWrite = { added: addedRows, reordered, removed };
    patch.assignee_id = requestedAssigneeIds[0] ?? null;
    if (requestedAssigneeIds.length && nextFix.status === "unassigned") {
      nextFix.status = "assigned";
      patch.fix_status = "assigned";
      fixChanges.status = { from: row.fix_status, to: "assigned" };
    } else if (!requestedAssigneeIds.length && nextFix.status === "assigned") {
      nextFix.status = "unassigned";
      patch.fix_status = "unassigned";
      fixChanges.status = { from: row.fix_status, to: "unassigned" };
    }
    assigneeChanges = {
      added: added.map((user_id) => ({ user_id, name: memberById.get(user_id)!.name, email: memberById.get(user_id)!.email })),
      removed: removed.map((user_id) => ({ user_id, name: memberById.get(user_id)?.name ?? user_id.slice(0, 8), email: memberById.get(user_id)?.email ?? null })),
    };
    if (added.length || removed.length) {
      patch.fix_updated_at = now;
      patch.fix_updated_by_user = actorUserId;
      patch.fix_updated_by_agent_key = actorAgentKeyId;
    }
  }

  if (body.status !== undefined) {
    patch.status = body.status;
    if (body.status === "acknowledged") patch.acknowledged_at = row.acknowledged_at ?? now;
    if (body.status === "resolved" && row.status !== "resolved") {
      const finalFixStatus = (nextFix.status ?? row.fix_status) as FixStatus;
      const finalTestStatus = (nextFix.test_status ?? row.fix_test_status) as FixTestStatus;
      const verification = (nextFix.verification ?? row.fix_verification) as string | null;
      const closure = body.resolution;
      const closeFields = closure && typeof closure === "object" && !Array.isArray(closure) ? closure as Record<string, unknown> : {};
      // Old schemas and legacy clients have no structured fix fields. Keep their
      // closure path compatible until the incident workflow migration is present.
      if (typeof row.fix_status === "string") {
        if (finalFixStatus === "fixed" && (finalTestStatus !== "passed" || !verification?.trim())) {
          throw new IncidentError(409, "Before closing a fixed incident, record passing tests and fix_work.verification");
        }
        if (finalFixStatus !== "fixed" && finalFixStatus !== "false_positive") {
          throw new IncidentError(409, "Before closing, mark the fix fixed or false_positive and record verification");
        }
        if (!verification?.trim() && !(typeof closeFields.verification === "string" && closeFields.verification.trim())) {
          throw new IncidentError(409, "Record fix_work.verification before closing");
      }
      }
      const r = body.resolution;
      if (!r || typeof r !== "object" || Array.isArray(r)) throw new IncidentError(400, "Record the resolution reason, action taken and verification before resolving");
      const input = r as Record<string, unknown>;
      const fields: Record<string, string> = {};
      for (const key of ["reason", "action", "verification"]) {
        if (typeof input[key] !== "string" || !input[key].trim() || input[key].length > 2000) throw new IncidentError(400, `resolution.${key} must be 1–2000 characters`);
        fields[key] = input[key].trim();
      }
      if (findSecret(fields)) throw new IncidentError(422, "Resolution must not contain secret material");
      if (finalFixStatus === "false_positive" && !verification?.trim()) {
        patch.fix_verification = fields.verification;
        patch.fix_updated_at = now;
        patch.fix_updated_by_user = actorUserId;
        patch.fix_updated_by_agent_key = actorAgentKeyId;
        fixChanges.verification = { from: null, to: fields.verification };
      }
      patch.resolved_at = now;
      patch.resolution = { ...fields, actor_user_id: actorUserId, actor_agent_key_id: actorAgentKeyId, at: now };
    }
    if (body.status === "open") patch.resolved_at = null;
    if (body.status === "open" && row.status === "resolved") {
      // Reopening must not collide with a newer live incident on the same key.
      const { data: clash } = await admin
        .from("incidents").select("id").eq("org_id", orgId).eq("dedupe_key", row.dedupe_key).neq("status", "resolved").neq("id", id).maybeSingle();
      if (clash) throw new IncidentError(409, "A newer open incident has the same key; work on that one");
    }
  }
  let note: string | null = null;
  if (body.note !== undefined) {
    if (typeof body.note !== "string" || !body.note.trim()) throw new IncidentError(400, "note must be a non-empty string");
    if (body.note.length > MAX_NOTE) throw new IncidentError(400, `note is longer than ${MAX_NOTE} characters`);
    note = body.note.trim();
    if (findSecret({ note })) throw new IncidentError(422, "Notes must not contain secret material");
  }
  if (!Object.keys(patch).length && note === null && requestedAssigneeIds === null && !Object.keys(fixWork).length) throw new IncidentError(400, "Nothing to change: pass status, assignee_ids, fix_work or note");

  if (pendingAssigneeWrite?.added.length) {
    const { error } = await admin.from("incident_fix_assignees").insert(pendingAssigneeWrite.added);
    if (error) throw new Error(`incident assignees: ${error.message}`);
  }
  for (const a of pendingAssigneeWrite?.reordered ?? []) {
    const { error } = await admin.from("incident_fix_assignees").update({ sort_order: a.sort_order }).eq("incident_id", id).eq("user_id", a.user_id);
    if (error) throw new Error(`incident assignees: ${error.message}`);
  }
  if (pendingAssigneeWrite?.removed.length) {
    const { error } = await admin.from("incident_fix_assignees").delete().eq("incident_id", id).in("user_id", pendingAssigneeWrite.removed);
    if (error) throw new Error(`incident assignees: ${error.message}`);
  }

  let incident = row;
  if (Object.keys(patch).length) {
    const { data, error } = await admin.from("incidents").update({ ...patch, updated_at: now }).eq("id", id).select("*").single();
    if (error || !data) {
      if ((error as { code?: string } | null)?.code === "23505") throw new IncidentError(409, "A newer open incident has the same key; work on that one");
      throw new Error(`incident update: ${error?.message}`);
    }
    incident = data as IncidentRow;
  }
  if (note !== null) {
    const { error } = await admin.from("incident_notes").insert({ incident_id: id, author_id: p.kind === "user" ? p.userId : null, body: note });
    if (error) throw new Error(`incident note: ${error.message}`);
  }
  if (assigneeChanges && (assigneeChanges.added.length || assigneeChanges.removed.length)) {
    const { error } = await admin.from("incident_fix_events").insert({
      incident_id: id,
      actor_user_id: actorUserId,
      actor_agent_key_id: actorAgentKeyId,
      actor_label: actorLabel,
      event_type: "assignees_changed",
      details: assigneeChanges,
      created_at: now,
    });
    if (error) throw new Error(`incident fix history: ${error.message}`);
  }
  if (Object.keys(fixChanges).length) {
    const { error } = await admin.from("incident_fix_events").insert({
      incident_id: id,
      actor_user_id: actorUserId,
      actor_agent_key_id: actorAgentKeyId,
      actor_label: actorLabel,
      event_type: "work_updated",
      details: { changes: fixChanges },
      created_at: now,
    });
    if (error) throw new Error(`incident fix history: ${error.message}`);
  }
  return { incident };
}

/** Save an operator-requested, paid AI assessment without replacing rule triage. */
export async function saveIncidentAiTriage(
  admin: SupabaseClient,
  p: Principal,
  orgId: string,
  id: string,
  raw: unknown,
) {
  if (p.kind !== 'user') throw new IncidentError(403, 'AI triage must be saved by a signed-in user');
  const { row } = await loadWithRole(admin, p, orgId, id, 'write');
  if (row.source !== 'watchdog' || !['high', 'critical'].includes(row.severity)) {
    throw new IncidentError(409, 'AI triage is available for high and critical watchdog incidents');
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new IncidentError(400, 'AI triage result must be an object');
  const input = raw as Record<string, unknown>;
  const dispositions = ['likely_benign', 'likely_real', 'unclear'];
  const actions = ['block_source_ip', 'acknowledge', 'review', 'none'];
  if (!dispositions.includes(String(input.disposition))) throw new IncidentError(400, 'Invalid AI triage disposition');
  if (!actions.includes(String(input.action))) throw new IncidentError(400, 'Invalid AI triage action');
  if (typeof input.confidence !== 'number' || !Number.isFinite(input.confidence) || input.confidence < 0 || input.confidence > 1) {
    throw new IncidentError(400, 'AI triage confidence must be from 0 to 1');
  }
  if (typeof input.summary !== 'string' || !input.summary.trim() || input.summary.length > 1600) throw new IncidentError(400, 'AI triage summary must be 1–1600 characters');
  if (typeof input.recommended_action !== 'string' || !input.recommended_action.trim() || input.recommended_action.length > 800) {
    throw new IncidentError(400, 'AI recommended action must be 1–800 characters');
  }
  const content = { summary: input.summary.trim(), recommended_action: input.recommended_action.trim() };
  if (findSecret(content)) throw new IncidentError(422, 'AI triage must not store secret material');
  const linkedIds = [...new Set((row.timeline ?? []).map((entry) => /^detection:([0-9a-f-]{36})$/i.exec(entry.ref ?? "")?.[1]).filter((value): value is string => !!value && isUuid(value)))];
  const suppliedIds = Array.isArray(input.evidence_ids)
    ? [...new Set(input.evidence_ids.filter((value): value is string => typeof value === 'string' && isUuid(value)))].slice(0, 50)
    : [];
  const evidenceIds = suppliedIds.filter((value) => linkedIds.includes(value));
  let action = input.action as IncidentAiTriage['action'];
  if (action === 'acknowledge' && input.disposition !== 'likely_benign') action = 'review';
  if (action === 'block_source_ip') {
    const verifiedIds = linkedIds.slice(-100);
    if (!row.server_id || verifiedIds.length === 0) action = 'review';
    else {
      const { data: linkedEvidence, error: evidenceError } = await admin.from('detections')
        .select('id, source_ip').eq('organization_id', orgId).eq('server_id', row.server_id).in('id', verifiedIds);
      if (evidenceError) throw new Error(`incident AI evidence check: ${evidenceError.message}`);
      const linkedRows = (linkedEvidence ?? []) as Array<{ id: string; source_ip: string | null }>;
      const observedIps = [...new Set(linkedRows.map((item) => item.source_ip).filter((value): value is string => !!value && isIP(value) !== 0))];
      if (linkedRows.length !== verifiedIds.length || linkedRows.some((item) => !item.source_ip || isIP(item.source_ip) === 0) || observedIps.length !== 1) action = 'review';
    }
  }
  const triage: IncidentAiTriage = {
    version: 1,
    engine: 'openai/gpt-5.6-luna',
    disposition: input.disposition as IncidentAiTriage['disposition'],
    confidence: input.confidence,
    ...content,
    action,
    evidence_ids: evidenceIds,
    triaged_at: new Date().toISOString(),
    triaged_by_user: p.userId,
  };
  const { data, error } = await admin.from('incidents').update({ ai_triage: triage, updated_at: triage.triaged_at })
    .eq('id', id).eq('org_id', orgId).select('*').single();
  if (error || !data) throw new Error(`incident AI triage save: ${error?.message}`);
  return { incident: data as IncidentRow };
}

/**
 * Failed SSH attempts page too, not only critical detections (Anthony,
 * 2026-11-02: "let's enable attempt notifications until its too much"). They
 * keep their own severity (high), which still texts and rings.
 */
export const PAGED_ATTEMPT_RULES: ReadonlySet<string> = new Set(["ssh-brute-force", "ssh-user-enumeration", "ssh-root-login"]);

/** Whether an ingested detection becomes an incident that pages. */
export function isPagedDetection(d: { severity: string; rule_id: string | null }): boolean {
  return d.severity === "critical" || (!!d.rule_id && PAGED_ATTEMPT_RULES.has(d.rule_id));
}

/**
 * An open detection incident pages once when it opens. Without more, every
 * later login or attempt only bumped raise_count: dev2's "SSH Login Accepted"
 * was raised 1,246 times over five days and paged once. It now pages again
 * when the newest event comes from an outside address (not one of the org's
 * servers, not private), at most once per this window, so the call names
 * where the latest one came from.
 */
export const REPAGE_MS = 15 * 60 * 1000;

/**
 * Take the re-page slot for an incident: one conditional UPDATE that only
 * matches when the last page is older than REPAGE_MS (or never happened).
 * Postgres re-checks the WHERE after the row lock, so of N ingest batches
 * racing on the same incident exactly one wins. A read-then-decide check let a
 * daemon flushing its spool after an outage (dev2, 2026-11-02 17:59:18) page
 * the same incident four times in one second.
 */
export async function claimRepage(admin: SupabaseClient, incidentId: string): Promise<boolean> {
  const now = new Date().toISOString();
  const cutoff = new Date(Date.now() - REPAGE_MS).toISOString();
  try {
    const older = await admin.from("incidents").update({ last_notified_at: now }).eq("id", incidentId).lt("last_notified_at", cutoff).select("id");
    if ((older.data ?? []).length > 0) return true;
    const never = await admin.from("incidents").update({ last_notified_at: now }).eq("id", incidentId).is("last_notified_at", null).select("id");
    return (never.data ?? []).length > 0;
  } catch (err) {
    console.error(`[incidents] re-page claim failed for ${incidentId}:`, (err as Error).message);
    return false;
  }
}

/** Whether an origin line names an address outside the org (worth a fresh page). */
export function isOutsideOrigin(origin: string | null): boolean {
  return !!origin && !isKnownAutomationOrigin(origin) && !/one of your own servers|a private or local address/.test(origin);
}

/** A paged detection from ingest becomes (or bumps) an incident for the server's team. */
export interface CriticalDetection {
  id: string;
  organization_id: string;
  server_id: string;
  severity: Severity;
  title: string;
  description: string | null;
  source_ip: string | null;
  rule_id: string | null;
  detected_at: string;
}

export async function raiseDetectionIncidents(
  admin: SupabaseClient,
  detections: CriticalDetection[],
  servers: Map<string, { fleet_id: string | null; name: string | null }>,
): Promise<RaiseOutcome[]> {
  const out: RaiseOutcome[] = [];
  const fleetTeams = new Map<string, string | null>();
  // What actually happened: daemons 0.13.61+ attach the triggering line as
  // raw_metadata.evidence. Without it an incident could only repeat the rule's
  // description ("a critical log message"), which is what got paged.
  const evidence = new Map<string, Record<string, unknown> & { message?: string; at?: string; module?: string }>();
  const ids = detections.filter(isPagedDetection).map((d) => d.id);
  if (ids.length) {
    const { data } = await admin.from("detections").select("id, username, raw_metadata").in("id", ids);
    for (const r of (data ?? []) as Array<{
      id: string;
      username: string | null;
      raw_metadata: { evidence?: Record<string, unknown> & { message?: string; at?: string; module?: string } } | null;
    }>) {
      const ev = r.raw_metadata?.evidence;
      if (ev) evidence.set(r.id, { ...ev, username: r.username ?? undefined });
    }
  }
  // Where it came from, said first: "From dev2 (…), one of your own servers"
  // reads as your automation, "From … in <country>, NOT one of your servers"
  // as a possible compromise. Without this the page named no source at all.
  const sourceOf = new Map<string, string>();
  const ipsByOrg = new Map<string, string[]>();
  for (const d of detections) {
    if (!isPagedDetection(d)) continue;
    const ip = detectionSourceIp(d.source_ip, evidence.get(d.id));
    if (!ip) continue;
    sourceOf.set(d.id, ip);
    ipsByOrg.set(d.organization_id, [...(ipsByOrg.get(d.organization_id) ?? []), ip]);
  }
  const originByOrg = new Map<string, Map<string, AddressFacts>>();
  for (const [orgId, ips] of ipsByOrg) {
    originByOrg.set(orgId, await describeOriginsDetailed(admin, orgId, ips).catch(() => new Map<string, AddressFacts>()));
  }
  for (const d of detections) {
    if (!isPagedDetection(d)) continue;
    try {
      const server = servers.get(d.server_id);
      let teamId: string | null = null;
      if (server?.fleet_id) {
        if (!fleetTeams.has(server.fleet_id)) {
          const { data } = await admin.from("fleets").select("team_id").eq("id", server.fleet_id).maybeSingle();
          fleetTeams.set(server.fleet_id, (data as { team_id?: string } | null)?.team_id ?? null);
        }
        teamId = fleetTeams.get(server.fleet_id) ?? null;
      }
      const key = `detection:${d.server_id}:${d.rule_id || d.title}`.slice(0, 200);
      const at = new Date(d.detected_at).toISOString();
      const ev = evidence.get(d.id);
      const line = typeof ev?.message === "string" ? ev.message.slice(0, 500) : null;
      const targetAccount = [ev?.username, ev?.user, ev?.ssh_user, ev?.account].find((x) => typeof x === "string" && x.trim()) as string | undefined;
      const systemAccount = typeof ev?.system_account === "string" ? ev.system_account : null;
      const systemUid = typeof ev?.system_uid === "string" || typeof ev?.system_uid === "number" ? String(ev.system_uid) : null;
      const accountLines = [
        targetAccount ? `Target account: ${targetAccount}` : null,
        systemAccount ? `System account: ${systemAccount}${systemUid ? ` (uid ${systemUid})` : ""}` : null,
        !systemAccount && systemUid ? `System account UID: ${systemUid} (name unavailable)` : null,
        typeof ev?.key_type === "string" || typeof ev?.fingerprint === "string"
          ? `SSH key: ${[ev.key_type, ev.fingerprint].filter((x) => typeof x === "string").join(" ")}`
          : null,
      ].filter((x): x is string => Boolean(x));
      const sourceIp = sourceOf.get(d.id);
      // A GitHub Actions runner address plus one of our deploy keys (the
      // daemon names the key from authorized_keys) is a CI deploy: tagged
      // known automation and never paged.
      const facts = sourceIp ? originByOrg.get(d.organization_id)?.get(sourceIp) : undefined;
      const origin = sourceIp ? (facts ? describeOrigin({ ...facts, deployKey: deployKeyOf(ev) }) : `From ${sourceIp}`) : null;
      const knownAutomation = isKnownAutomationOrigin(origin);
      const summaryAccounts = accountLines.filter((entry) => entry.startsWith("Target account:") || entry.startsWith("System account"));
      const summary = [origin, ...summaryAccounts, line ?? d.title].filter(Boolean).join(" — ").slice(0, 1000);
      const details = [line, origin, d.description, ...accountLines].filter(Boolean).join("\n\n").slice(0, 4000);
      const severity: Severity = d.severity === "critical" ? "critical" : "high";
      const outcome = await upsertIncident(
          admin,
          d.organization_id,
          teamId,
          {
            team_id: teamId,
            server_id: d.server_id,
            title: d.title.slice(0, 300),
            severity,
            source: "daemon",
            dedupe_key: key,
            summary: [summary, d.description].filter(Boolean).join("\n\n").slice(0, 4000),
            verdict: null,
            host: server?.name ?? null,
            findings: [{ id: `detection:${d.rule_id || d.title}`.slice(0, 120), module: "daemon", severity, title: d.title.slice(0, 300), ...(details ? { detail: details } : {}), evidence: "evidence", at }],
            timeline: [{ at, module: "daemon", summary, evidence: true, ref: `detection:${d.id}` }],
            recommendations: [],
          },
          { userId: null, agentKeyId: null },
      );
      if (knownAutomation) outcome.page = false;
      else if (!outcome.page && isOutsideOrigin(origin)) outcome.page = await claimRepage(admin, outcome.incident.id);
      out.push(outcome);
    } catch (err) {
      console.error(`[incidents] detection ${d.id} -> incident failed:`, (err as Error).message);
    }
  }
  return out;
}
