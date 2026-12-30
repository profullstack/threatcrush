import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { createHash, randomBytes } from "node:crypto";

// In-memory tables behind a query builder with just the calls lib/mcp-oauth.ts
// makes: insert/select/update, eq/is/gt filters, order, maybeSingle.
type Row = Record<string, unknown>;
const tables: Record<string, Row[]> = {};
let signedInAs: string | null = null;

function builder(table: string) {
  const filters: Array<(r: Row) => boolean> = [];
  let op: "select" | "insert" | "update" | "delete" = "select";
  let payload: Row = {};
  const rows = () => (tables[table] ??= []);

  const run = (): Row[] => {
    if (op === "insert") {
      const row: Row = { id: crypto.randomUUID(), created_at: new Date().toISOString(), revoked_at: null, used_at: null, last_used_at: null, ...payload };
      rows().push(row);
      return [row];
    }
    const matched = rows().filter((r) => filters.every((f) => f(r)));
    if (op === "delete") tables[table] = rows().filter((r) => !matched.includes(r));
    if (op === "update") for (const r of matched) Object.assign(r, payload);
    return matched.map((r) => (table === "oauth_tokens" ? { ...r, oauth_clients: (tables.oauth_clients ?? []).find((c) => c.client_id === r.client_id) } : r));
  };

  const b = {
    insert(p: Row) { op = "insert"; payload = p; return Promise.resolve({ data: null, error: (run(), null) }); },
    delete() { op = "delete"; return b; },
    lt(col: string, val: string) { filters.push((r) => String(r[col]) < val); return b; },
    update(p: Row) { op = "update"; payload = p; return b; },
    select() { return b; },
    order() { return b; },
    eq(col: string, val: unknown) { filters.push((r) => r[col] === val); return b; },
    is(col: string, val: unknown) { filters.push((r) => (r[col] ?? null) === val); return b; },
    gt(col: string, val: string) { filters.push((r) => String(r[col]) > val); return b; },
    async maybeSingle() { const [r] = run(); return { data: r ?? null, error: null }; },
    then(resolve: (v: { data: Row[]; error: null }) => void) { resolve({ data: run(), error: null }); },
  };
  return b;
}

vi.mock("@/lib/supabase", () => ({ getSupabaseAdmin: () => ({ from: (t: string) => builder(t) }) }));
vi.mock("@/lib/api-auth", () => ({
  getAuthenticatedRequestUser: async () => (signedInAs ? { userId: signedInAs, email: null, githubLogin: null } : null),
  unauthorized: () => new Response(JSON.stringify({ error: "Not authenticated" }), { status: 401 }),
}));

const { POST: register } = await import("../register/route");
const { POST: startDevice } = await import("../device/route");
const { POST: decideDevice } = await import("../device/approve/route");
const { POST: token } = await import("../token/route");
const { GET: checkReq, POST: decide } = await import("../authorize/route");
const { GET: listGrants, DELETE: dropGrant } = await import("../grants/route");
const { POST: revoke } = await import("../revoke/route");
const { GET: resourceMeta } = await import("../../../.well-known/oauth-protected-resource/route");
const { GET: asMeta } = await import("../../../.well-known/oauth-authorization-server/route");
const oauth = await import("@/lib/mcp-oauth");

const CLAUDE = "https://claude.ai/api/mcp/auth_callback";
const json = (url: string, body: unknown, headers: Record<string, string> = {}) =>
  new NextRequest(url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
const form = (body: Record<string, string>) =>
  new NextRequest("https://threatcrush.com/api/oauth/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(body).toString(),
  });

function pkce() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

async function newClient(redirect_uris = [CLAUDE, "http://localhost:33418/callback"]) {
  const res = await register(json("https://threatcrush.com/api/oauth/register", { client_name: "Claude", redirect_uris }));
  expect(res.status).toBe(201);
  return (await res.json()) as { client_id: string };
}

async function authorize(clientId: string, challenge: string, redirect = CLAUDE) {
  signedInAs = "user-1";
  const res = await decide(
    json("https://threatcrush.com/api/oauth/authorize", {
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirect,
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "xyz",
      resource: "https://threatcrush.com/mcp",
      approve: true,
    }),
  );
  const { redirect: to } = (await res.json()) as { redirect: string };
  const u = new URL(to);
  expect(u.searchParams.get("state")).toBe("xyz");
  return u.searchParams.get("code")!;
}

beforeEach(() => {
  for (const k of Object.keys(tables)) delete tables[k];
  signedInAs = null;
});

describe("discovery", () => {
  it("serves protected-resource and authorization-server metadata", async () => {
    const r = await resourceMeta().json();
    expect(r).toMatchObject({ resource: "https://threatcrush.com/mcp", authorization_servers: ["https://threatcrush.com"], bearer_methods_supported: ["header"] });
    const a = await asMeta().json();
    expect(a).toMatchObject({
      issuer: "https://threatcrush.com",
      authorization_endpoint: "https://threatcrush.com/oauth/authorize",
      token_endpoint: "https://threatcrush.com/api/oauth/token",
      registration_endpoint: "https://threatcrush.com/api/oauth/register",
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
    });
  });
});

describe("redirect URIs", () => {
  it("allows https and loopback http, nothing else", () => {
    for (const ok of [CLAUDE, "https://claude.com/api/mcp/auth_callback", "https://chatgpt.com/connector_platform_oauth_redirect", "https://platform.openai.com/apps-manage/oauth", "http://localhost:3000/cb", "http://127.0.0.1/cb"]) {
      expect(oauth.isAllowedRedirectUri(ok)).toBe(true);
    }
    for (const bad of ["http://evil.com/cb", "javascript:alert(1)", "https://a.com/cb#frag", "https://u:p@a.com/", "custom://x", 7]) {
      expect(oauth.isAllowedRedirectUri(bad)).toBe(false);
    }
  });

  it("matches exactly, except any port on loopback", () => {
    const reg = [CLAUDE, "http://localhost:33418/callback"];
    expect(oauth.redirectUriMatches(reg, CLAUDE)).toBe(true);
    expect(oauth.redirectUriMatches(reg, "http://localhost:50123/callback")).toBe(true);
    expect(oauth.redirectUriMatches(reg, "http://localhost:50123/other")).toBe(false);
    expect(oauth.redirectUriMatches(reg, "https://claude.ai/api/mcp/auth_callback2")).toBe(false);
  });
});

describe("registration", () => {
  it("omits unset optional metadata instead of returning null (mcp-remote rejects null logo_uri)", async () => {
    const c = await newClient();
    for (const k of ["client_uri", "logo_uri", "tos_uri", "policy_uri"]) expect(c).not.toHaveProperty(k);
    expect(Object.values(c)).not.toContain(null);
    const res = await register(json("https://threatcrush.com/api/oauth/register", { redirect_uris: [CLAUDE], logo_uri: "https://example.com/logo.png" }));
    expect((await res.json()).logo_uri).toBe("https://example.com/logo.png");
  });

  it("refuses confidential clients and bad redirects", async () => {
    const conf = await register(json("https://threatcrush.com/api/oauth/register", { redirect_uris: [CLAUDE], token_endpoint_auth_method: "client_secret_basic" }));
    expect(conf.status).toBe(400);
    const bad = await register(json("https://threatcrush.com/api/oauth/register", { redirect_uris: ["http://evil.com/cb"] }));
    expect((await bad.json()).error).toBe("invalid_redirect_uri");
  });
});

describe("authorize", () => {
  it("shows an unknown client or redirect as an error, never a redirect", async () => {
    const { client_id } = await newClient();
    const unknown = await checkReq(new NextRequest("https://threatcrush.com/api/oauth/authorize?client_id=nope&redirect_uri=" + encodeURIComponent(CLAUDE)));
    expect(unknown.status).toBe(400);
    const wrongRedirect = await checkReq(
      new NextRequest(`https://threatcrush.com/api/oauth/authorize?client_id=${client_id}&redirect_uri=${encodeURIComponent("https://evil.com/cb")}`),
    );
    expect(wrongRedirect.status).toBe(400);
    expect((await wrongRedirect.json()).redirect).toBeUndefined();
  });

  it("sends a request without PKCE back to the client with an error", async () => {
    const { client_id } = await newClient();
    const res = await checkReq(
      new NextRequest(`https://threatcrush.com/api/oauth/authorize?response_type=code&client_id=${client_id}&redirect_uri=${encodeURIComponent(CLAUDE)}&state=s`),
    );
    const { redirect } = await res.json();
    expect(new URL(redirect).searchParams.get("error")).toBe("invalid_request");
    expect(new URL(redirect).searchParams.get("state")).toBe("s");
  });

  it("describes a valid request and needs a session to decide", async () => {
    const { client_id } = await newClient();
    const { challenge } = pkce();
    const q = `response_type=code&client_id=${client_id}&redirect_uri=${encodeURIComponent(CLAUDE)}&code_challenge=${challenge}&code_challenge_method=S256`;
    const info = await (await checkReq(new NextRequest(`https://threatcrush.com/api/oauth/authorize?${q}`))).json();
    expect(info).toMatchObject({ client: { name: "Claude" }, redirect_host: "claude.ai" });
    const anon = await decide(json("https://threatcrush.com/api/oauth/authorize", { ...Object.fromEntries(new URLSearchParams(q)), approve: true }));
    expect(anon.status).toBe(401);
  });

  it("deny returns access_denied to the client", async () => {
    const { client_id } = await newClient();
    signedInAs = "user-1";
    const res = await decide(
      json("https://threatcrush.com/api/oauth/authorize", {
        response_type: "code", client_id, redirect_uri: CLAUDE, code_challenge: pkce().challenge, code_challenge_method: "S256", state: "q", approve: false,
      }),
    );
    const u = new URL((await res.json()).redirect);
    expect(u.searchParams.get("error")).toBe("access_denied");
    expect(u.searchParams.get("code")).toBeNull();
  });
});

describe("token", () => {
  it("full flow: code + PKCE -> tokens -> MCP principal -> refresh rotates -> revoke", async () => {
    const { client_id } = await newClient();
    const { verifier, challenge } = pkce();
    const code = await authorize(client_id, challenge);

    // Wrong verifier burns nothing useful: the code is single use either way.
    const bad = await token(form({ grant_type: "authorization_code", code, redirect_uri: CLAUDE, client_id, code_verifier: pkce().verifier }));
    expect(bad.status).toBe(400);
    expect((await bad.json()).error).toBe("invalid_grant");

    const code2 = await authorize(client_id, challenge);
    const wrongRedirect = await token(form({ grant_type: "authorization_code", code: code2, redirect_uri: "https://claude.com/api/mcp/auth_callback", client_id, code_verifier: verifier }));
    expect(wrongRedirect.status).toBe(400);

    const code3 = await authorize(client_id, challenge);
    const res = await token(form({ grant_type: "authorization_code", code: code3, redirect_uri: CLAUDE, client_id, code_verifier: verifier }));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const t = await res.json();
    expect(t).toMatchObject({ token_type: "Bearer", expires_in: 3600, scope: "mcp" });
    expect(t.access_token.startsWith("tc_oat_")).toBe(true);
    expect(t.refresh_token.startsWith("tc_ort_")).toBe(true);

    // Only hashes are stored.
    const stored = JSON.stringify(tables.oauth_tokens);
    expect(stored).not.toContain(t.access_token);
    expect(stored).not.toContain(t.refresh_token);
    expect(JSON.stringify(tables.oauth_codes)).not.toContain(code3);

    // Replay of a used code fails.
    const replay = await token(form({ grant_type: "authorization_code", code: code3, redirect_uri: CLAUDE, client_id, code_verifier: verifier }));
    expect(replay.status).toBe(400);

    const admin = { from: (x: string) => builder(x) } as never;
    expect(await oauth.resolveAccessToken(admin, t.access_token)).toMatchObject({ kind: "user", userId: "user-1" });

    // Refresh rotates both tokens; the old refresh token and access token stop working.
    const r2 = await (await token(form({ grant_type: "refresh_token", refresh_token: t.refresh_token, client_id }))).json();
    expect(r2.access_token).not.toBe(t.access_token);
    expect(await oauth.resolveAccessToken(admin, t.access_token)).toBeNull();
    expect(await oauth.resolveAccessToken(admin, r2.access_token)).toMatchObject({ userId: "user-1" });
    const again = await token(form({ grant_type: "refresh_token", refresh_token: t.refresh_token, client_id }));
    expect(again.status).toBe(400);

    // Listed under Connected apps and revocable there.
    signedInAs = "user-1";
    const grants = (await (await listGrants(new NextRequest("https://threatcrush.com/api/oauth/grants"))).json()).grants;
    expect(grants).toHaveLength(1);
    expect(grants[0].client_name).toBe("Claude");
    signedInAs = "someone-else";
    expect((await dropGrant(new NextRequest(`https://threatcrush.com/api/oauth/grants?id=${grants[0].id}`, { method: "DELETE" }))).status).toBe(404);
    signedInAs = "user-1";
    expect((await dropGrant(new NextRequest(`https://threatcrush.com/api/oauth/grants?id=${grants[0].id}`, { method: "DELETE" }))).status).toBe(200);
    expect(await oauth.resolveAccessToken(admin, r2.access_token)).toBeNull();
  });

  it("RFC 7009 revoke ends the grant and always answers 200", async () => {
    const { client_id } = await newClient();
    const { verifier, challenge } = pkce();
    const code = await authorize(client_id, challenge);
    const t = await (await token(form({ grant_type: "authorization_code", code, redirect_uri: CLAUDE, client_id, code_verifier: verifier }))).json();
    expect((await revoke(form({ token: t.refresh_token }))).status).toBe(200);
    expect((await revoke(form({ token: "garbage" }))).status).toBe(200);
    const admin = { from: (x: string) => builder(x) } as never;
    expect(await oauth.resolveAccessToken(admin, t.access_token)).toBeNull();
  });

  it("loopback redirects work on another port (Claude Code)", async () => {
    const { client_id } = await newClient();
    const { verifier, challenge } = pkce();
    const cb = "http://localhost:50999/callback";
    const code = await authorize(client_id, challenge, cb);
    const res = await token(form({ grant_type: "authorization_code", code, redirect_uri: cb, client_id, code_verifier: verifier }));
    expect(res.status).toBe(200);
  });

  it("rejects unknown grant types", async () => {
    const res = await token(form({ grant_type: "password" }));
    expect((await res.json()).error).toBe("unsupported_grant_type");
  });
});

// The browser extension's "Sign in with ThreatCrush".
describe("extension scope", () => {
  const EXT = "https://threatcrush.com/oauth/extension/callback";
  const admin = { from: (x: string) => builder(x) } as never;

  async function authorizeExt(clientId: string, challenge: string, redirect = EXT, scope = "extension") {
    signedInAs = "user-1";
    const res = await decide(
      json("https://threatcrush.com/api/oauth/authorize", {
        response_type: "code", client_id: clientId, redirect_uri: redirect, code_challenge: challenge, code_challenge_method: "S256", state: "s", scope, approve: true,
      }),
    );
    return new URL(((await res.json()) as { redirect: string }).redirect);
  }

  it("advertises both scopes", async () => {
    expect((await asMeta().json()).scopes_supported).toEqual(["mcp", "extension"]);
  });

  it("is only issued to our own callback, so another client cannot ask for it", async () => {
    const { client_id } = await newClient([CLAUDE, EXT]);
    const back = await authorizeExt(client_id, pkce().challenge, CLAUDE);
    expect(back.origin + back.pathname).toBe(CLAUDE);
    expect(back.searchParams.get("error")).toBe("invalid_scope");
    expect(back.searchParams.get("code")).toBeNull();
    expect(tables.oauth_codes ?? []).toHaveLength(0);
  });

  it("refuses unknown scopes and more than one scope", async () => {
    const { client_id } = await newClient([EXT]);
    expect((await authorizeExt(client_id, pkce().challenge, EXT, "admin")).searchParams.get("error")).toBe("invalid_scope");
    expect((await authorizeExt(client_id, pkce().challenge, EXT, "mcp extension")).searchParams.get("error")).toBe("invalid_scope");
  });

  it("tells the consent page which scope is asked for", async () => {
    const { client_id } = await newClient([EXT]);
    const q = `response_type=code&client_id=${client_id}&redirect_uri=${encodeURIComponent(EXT)}&code_challenge=${pkce().challenge}&code_challenge_method=S256&scope=extension`;
    const info = await (await checkReq(new NextRequest(`https://threatcrush.com/api/oauth/authorize?${q}`))).json();
    expect(info).toMatchObject({ scope: "extension", redirect_host: "threatcrush.com" });
  });

  it("issues extension tokens that never resolve as mcp, and mcp tokens that never resolve as extension", async () => {
    const { client_id } = await newClient([EXT]);
    const { verifier, challenge } = pkce();
    const back = await authorizeExt(client_id, challenge);
    expect(back.origin + back.pathname).toBe(EXT);
    const res = await token(form({ grant_type: "authorization_code", code: back.searchParams.get("code")!, redirect_uri: EXT, client_id, code_verifier: verifier }));
    expect(res.status).toBe(200);
    const t = await res.json();
    expect(t.scope).toBe("extension");
    expect(await oauth.resolveAccessToken(admin, t.access_token, "extension")).toMatchObject({ kind: "user", userId: "user-1" });
    expect(await oauth.resolveAccessToken(admin, t.access_token)).toBeNull();
    expect(await oauth.resolveAccessToken(admin, t.access_token, "mcp")).toBeNull();

    // A refresh keeps the scope.
    const r2 = await (await token(form({ grant_type: "refresh_token", refresh_token: t.refresh_token, client_id }))).json();
    expect(r2.scope).toBe("extension");
    expect(await oauth.resolveAccessToken(admin, r2.access_token, "extension")).toMatchObject({ userId: "user-1" });
    expect(await oauth.resolveAccessToken(admin, r2.access_token)).toBeNull();

    // And the other way round.
    const mcp = await newClient();
    const p = pkce();
    const code = await authorize(mcp.client_id, p.challenge);
    const m = await (await token(form({ grant_type: "authorization_code", code, redirect_uri: CLAUDE, client_id: mcp.client_id, code_verifier: p.verifier }))).json();
    expect(m.scope).toBe("mcp");
    expect(await oauth.resolveAccessToken(admin, m.access_token, "extension")).toBeNull();
  });
});

describe("extension device authorization", () => {
  const client_id = "tc_browser_extension";
  const grant_type = "urn:ietf:params:oauth:grant-type:device_code";
  const admin = { from: (x: string) => builder(x) } as never;
  const start = (client = client_id, scope = "extension") =>
    startDevice(form({ client_id: client, scope }));
  const decide = (user_code: string, approve: boolean) =>
    decideDevice(json("https://threatcrush.com/api/oauth/device/approve", { user_code, approve }));
  const poll = (device_code: string, client = client_id) =>
    token(form({ grant_type, client_id: client, device_code }));

  it("advertises device authorization and issues only a read-only, revocable extension grant", async () => {
    const meta = await asMeta().json();
    expect(meta.device_authorization_endpoint).toBe("https://threatcrush.com/api/oauth/device");
    expect(meta.grant_types_supported).toContain(grant_type);
    const res = await start();
    expect(res.headers.get("cache-control")).toBe("no-store");
    const { device_code, user_code, verification_uri, verification_uri_complete, interval, expires_in } = await res.json();
    expect(device_code).toMatch(/^[\w-]{43}$/);
    expect(user_code).toMatch(/^[A-Z0-9]{4}-[A-Z0-9]{4}$/);
    expect(verification_uri).toBe("https://threatcrush.com/oauth/device");
    expect(verification_uri_complete).toBe(`${verification_uri}?user_code=${user_code}`);
    expect(interval).toBe(5);
    expect(expires_in).toBe(600);
    const stored = JSON.stringify(tables.oauth_device_codes);
    expect(stored).not.toContain(device_code);
    expect(stored).not.toContain(user_code);
    expect((await (await poll(device_code)).json()).error).toBe("authorization_pending");
    expect((await decide(user_code, true)).status).toBe(401);
    signedInAs = "user-1";
    expect((await decide(user_code, true)).status).toBe(200);
    expect((await decide(user_code, false)).status).toBe(409);

    // Competing polls cannot both receive a grant.
    const attempts = await Promise.all([poll(device_code), poll(device_code)]);
    expect(attempts.map((r) => r.status).sort()).toEqual([200, 400]);
    const grant = await attempts.find((r) => r.ok)!.json();
    expect(grant.scope).toBe("extension");
    expect(tables.oauth_tokens).toHaveLength(1);
    expect(await oauth.resolveAccessToken(admin, grant.access_token, "extension")).toMatchObject({ userId: "user-1" });
    expect(await oauth.resolveAccessToken(admin, grant.access_token, "mcp")).toBeNull();
    const rotated = await (await token(form({ grant_type: "refresh_token", client_id, refresh_token: grant.refresh_token }))).json();
    expect(rotated.scope).toBe("extension");
    expect((await revoke(form({ token: rotated.refresh_token }))).status).toBe(200);
    expect(await oauth.resolveAccessToken(admin, rotated.access_token, "extension")).toBeNull();
  });

  it("rejects unregistered clients, other scopes and code substitution", async () => {
    expect((await (await start("other")).json()).error).toBe("invalid_client");
    expect((await (await start(client_id, "mcp")).json()).error).toBe("invalid_scope");
    const { device_code, user_code } = await (await start()).json();
    signedInAs = "user-1";
    expect((await decide(device_code, true)).status).toBe(400);
    expect((await (await poll(user_code)).json()).error).toBe("invalid_grant");
    expect((await (await poll(device_code, "other")).json()).error).toBe("invalid_client");
    expect((await (await poll(device_code)).json()).error).toBe("authorization_pending");
    expect(tables.oauth_tokens ?? []).toHaveLength(0);
  });

  it("honors denial, and expiry before or after approval", async () => {
    signedInAs = "user-1";
    const denied = await (await start()).json();
    expect((await decide(denied.user_code, false)).status).toBe(200);
    expect((await (await poll(denied.device_code)).json()).error).toBe("access_denied");
    for (const approve of [true, false]) {
      const { device_code, user_code } = await (await start()).json();
      if (approve) expect((await decide(user_code, true)).status).toBe(200);
      tables.oauth_device_codes.at(-1)!.expires_at = new Date(Date.now() - 1000).toISOString();
      expect((await decide(user_code, true)).status).toBe(409);
      expect((await (await poll(device_code)).json()).error).toBe("expired_token");
    }
    expect(tables.oauth_tokens ?? []).toHaveLength(0);
  });
});

describe("the old address, /api/mcp", () => {
  it("still answers and names itself as the resource", async () => {
    const { POST } = await import("@/app/api/mcp/route");
    const { GET } = await import("@/app/.well-known/oauth-protected-resource/api/mcp/route");
    const res = await POST(new Request("https://threatcrush.com/api/mcp", { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "x" } }) }) as never);
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain("https://threatcrush.com/.well-known/oauth-protected-resource/api/mcp");
    expect((await GET().json()).resource).toBe("https://threatcrush.com/api/mcp");
  });
});
