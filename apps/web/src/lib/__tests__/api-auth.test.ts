import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

// Who a Bearer token is, by kind: a Supabase session on any method, the
// browser extension's OAuth token on reads only, an MCP OAuth token never.
const sessionUser = { id: "session-user", email: "s@example.com", user_metadata: { user_name: "octocat" } };
const extensionUser = { id: "ext-user", email: "e@example.com", user_metadata: {} };

const getUser = vi.fn(async (token: string) =>
  token === "session-jwt" ? { data: { user: sessionUser }, error: null } : { data: { user: null }, error: new Error("bad jwt") },
);
const getUserById = vi.fn(async (id: string) =>
  id === "ext-user" ? { data: { user: extensionUser }, error: null } : { data: { user: null }, error: new Error("gone") },
);
const resolveAccessToken = vi.fn(async (_admin: unknown, token: string, scope: string) => {
  if (token === "tc_oat_ext" && scope === "extension") return { kind: "user", userId: "ext-user", email: null };
  if (token === "tc_oat_deleted" && scope === "extension") return { kind: "user", userId: "deleted-user", email: null };
  return null; // tc_oat_mcp is an mcp-scope token: never an extension one.
});

vi.mock("@/lib/supabase", () => ({
  getSupabaseClient: () => ({ auth: { getUser } }),
  getSupabaseAdmin: () => ({ auth: { admin: { getUserById } } }),
}));
vi.mock("@/lib/mcp-oauth", () => ({ ACCESS_PREFIX: "tc_oat_", EXTENSION_SCOPE: "extension", resolveAccessToken }));

const { getAuthenticatedRequestUser, getRequestUser } = await import("@/lib/api-auth");

const req = (token: string | null, method = "GET") =>
  new NextRequest("https://threatcrush.com/api/orgs", { method, headers: token ? { authorization: `Bearer ${token}` } : {} });

beforeEach(() => {
  getUser.mockClear();
  getUserById.mockClear();
  resolveAccessToken.mockClear();
});

describe("getRequestUser", () => {
  it("is null without a token", async () => {
    expect(await getRequestUser(req(null))).toBeNull();
  });

  it("resolves a session token on any method", async () => {
    expect(await getRequestUser(req("session-jwt"))).toBe(sessionUser);
    expect(await getRequestUser(req("session-jwt", "POST"))).toBe(sessionUser);
    expect(resolveAccessToken).not.toHaveBeenCalled();
  });

  it("resolves the extension's OAuth token on GET, asking for the extension scope", async () => {
    expect(await getRequestUser(req("tc_oat_ext"))).toBe(extensionUser);
    expect(resolveAccessToken).toHaveBeenCalledWith(expect.anything(), "tc_oat_ext", "extension");
    // Never handed to Supabase as if it were a session JWT.
    expect(getUser).not.toHaveBeenCalled();
  });

  it("is read-only: the extension's token is refused on every writing method", async () => {
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      expect(await getRequestUser(req("tc_oat_ext", method))).toBeNull();
    }
    expect(resolveAccessToken).not.toHaveBeenCalled();
  });

  it("refuses an mcp-scope OAuth token", async () => {
    expect(await getRequestUser(req("tc_oat_mcp"))).toBeNull();
    expect(getUser).not.toHaveBeenCalled();
  });

  it("refuses a grant whose user no longer exists", async () => {
    expect(await getRequestUser(req("tc_oat_deleted"))).toBeNull();
  });
});

describe("getAuthenticatedRequestUser", () => {
  it("maps a session user, with the GitHub login", async () => {
    expect(await getAuthenticatedRequestUser(req("session-jwt"))).toEqual({ userId: "session-user", email: "s@example.com", githubLogin: "octocat" });
  });

  it("maps the extension's user on GET and nothing on POST", async () => {
    expect(await getAuthenticatedRequestUser(req("tc_oat_ext"))).toEqual({ userId: "ext-user", email: "e@example.com", githubLogin: null });
    expect(await getAuthenticatedRequestUser(req("tc_oat_ext", "POST"))).toBeNull();
  });
});
