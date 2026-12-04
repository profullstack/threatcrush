import "server-only";
import { NextRequest, NextResponse } from "next/server";
import type { User } from "@supabase/supabase-js";
import { getSupabaseAdmin, getSupabaseClient } from "@/lib/supabase";
import { ACCESS_PREFIX, EXTENSION_SCOPE, resolveAccessToken } from "@/lib/mcp-oauth";

export type AuthenticatedRequest = {
  userId: string;
  email: string | null;
  /** The GitHub login behind a GitHub sign-in, or null for every other provider. */
  githubLogin: string | null;
};

/**
 * The Supabase user behind the request's Bearer token:
 *
 *   - a session token (the web app, `threatcrush login`), on any method;
 *   - an OAuth access token of the `extension` scope (the browser extension's
 *     "Sign in with ThreatCrush"), on GET and HEAD only: that grant is
 *     read-only, so it can never change the account or approve another grant.
 *
 * An `mcp` scope token is not accepted here; it stays on /api/mcp.
 */
export async function getRequestUser(request: NextRequest): Promise<User | null> {
  const token = request.headers.get("authorization")?.replace(/^Bearer\s+/i, "").trim();
  if (!token) return null;

  if (token.startsWith(ACCESS_PREFIX)) {
    if (request.method !== "GET" && request.method !== "HEAD") return null;
    const admin = getSupabaseAdmin();
    const p = await resolveAccessToken(admin, token, EXTENSION_SCOPE);
    if (!p || p.kind !== "user") return null;
    const { data, error } = await admin.auth.admin.getUserById(p.userId);
    return error || !data?.user ? null : data.user;
  }

  const { data: { user }, error } = await getSupabaseClient().auth.getUser(token);
  return error || !user ? null : user;
}

export async function getAuthenticatedRequestUser(
  request: NextRequest,
): Promise<AuthenticatedRequest | null> {
  const user = await getRequestUser(request);
  if (!user) return null;

  const meta = (user.user_metadata ?? {}) as Record<string, unknown>;
  const login = meta.user_name ?? meta.preferred_username;

  return {
    userId: user.id,
    email: user.email ?? null,
    githubLogin: typeof login === "string" && login.trim() ? login.trim() : null,
  };
}

export function unauthorized(message = "Not authenticated") {
  return NextResponse.json({ error: message }, { status: 401 });
}

export function getAdminClient() {
  return getSupabaseAdmin();
}
