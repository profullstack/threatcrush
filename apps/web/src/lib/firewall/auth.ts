import "server-only";
import type { NextRequest } from "next/server";
import type { SupabaseClient } from "@supabase/supabase-js";
import { atLeast, findingsRoleOf, type Principal, type TeamRole } from "@/lib/access";
import { feedPrincipal } from "@/lib/feed-auth";
import { ACCESS_PREFIX, resolveAccessToken } from "@/lib/mcp-oauth";

/**
 * Who is calling the firewall API, and for which org.
 *
 * Accepted credentials (Bearer, X-API-Key or ?key=):
 *   - a tc_agent_ key: acts in its own org with its role. This is the
 *     "platform key": a platform (c0mpute) keeps one key for its ThreatCrush
 *     org and passes each end user as context.owner; owner-scoped policies
 *     and the event log separate them;
 *   - a session token (threatcrush login, the web app): ?org_id= / X-Org-Id /
 *     body org_id, else the person's first org;
 *   - an OAuth access token (tc_oat_) from the MCP connector flow, as the user
 *     who approved it.
 * Roles follow scan findings: org owner/admin admin, member write, guest
 * nothing; an agent key has its own role. check needs read, policy writes need
 * write.
 */
export interface FirewallCaller {
  p: Principal;
  orgId: string;
  role: TeamRole;
}

export class FirewallAuthError extends Error {
  constructor(public status: 401 | 403 | 404, message: string) {
    super(message);
  }
}

function bearerOf(req: NextRequest): string {
  return (
    req.headers.get("authorization")?.replace(/^Bearer\s+/i, "").trim() ||
    req.headers.get("x-api-key")?.trim() ||
    new URL(req.url).searchParams.get("key")?.trim() ||
    ""
  );
}

export async function firewallPrincipal(req: NextRequest, admin: SupabaseClient): Promise<Principal | null> {
  const token = bearerOf(req);
  if (!token) return null;
  if (token.startsWith(ACCESS_PREFIX)) return resolveAccessToken(admin, token);
  return feedPrincipal(req);
}

/** The org a principal acts on: asked, else its key's, else the person's first. */
export async function firewallOrgFor(admin: SupabaseClient, p: Principal, asked: string | null | undefined, min: TeamRole): Promise<FirewallCaller> {
  let orgId = asked || null;
  if (p.kind === "agent") {
    if (orgId && orgId !== p.orgId) throw new FirewallAuthError(403, "This key belongs to another organization");
    orgId = p.orgId;
  } else if (!orgId) {
    const { data } = await admin
      .from("organization_members")
      .select("org_id")
      .eq("user_id", p.userId)
      .order("joined_at", { ascending: true })
      .limit(1);
    orgId = (data as { org_id: string }[] | null)?.[0]?.org_id ?? null;
    if (!orgId) throw new FirewallAuthError(404, "No organization: create one at threatcrush.com or pass org_id");
  }
  const role = await findingsRoleOf(admin, p, orgId);
  if (!role) throw new FirewallAuthError(403, "Not a member of this organization");
  if (!atLeast(role, min)) throw new FirewallAuthError(403, `This needs the ${min} role on the organization`);
  return { p, orgId, role };
}

export async function requireFirewallCaller(
  req: NextRequest,
  admin: SupabaseClient,
  min: TeamRole,
  askedOrg?: string | null,
): Promise<FirewallCaller> {
  const p = await firewallPrincipal(req, admin);
  if (!p) throw new FirewallAuthError(401, "Not authenticated: send a tc_agent_ key, a session token or an OAuth token as the Bearer token");
  const asked = askedOrg || new URL(req.url).searchParams.get("org_id") || req.headers.get("x-org-id");
  return firewallOrgFor(admin, p, asked, min);
}
