import { randomBytes } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import { generateUserCode } from "@/lib/cli-login";
import { CORS_HEADERS, DEVICE_CLIENT, EXTENSION_SCOPE, hashToken, siteOrigin } from "@/lib/mcp-oauth";
import { getSupabaseAdmin } from "@/lib/supabase";

const headers = { ...CORS_HEADERS, "cache-control": "no-store", pragma: "no-cache" };
const TTL_SECONDS = 600;

export async function POST(req: NextRequest) {
  const params = new URLSearchParams(await req.text());
  if (params.get("client_id") !== DEVICE_CLIENT) {
    return NextResponse.json({ error: "invalid_client" }, { status: 400, headers });
  }
  if (params.get("scope") !== EXTENSION_SCOPE) {
    return NextResponse.json({ error: "invalid_scope" }, { status: 400, headers });
  }

  const deviceCode = randomBytes(32).toString("base64url");
  const userCode = generateUserCode();
  const admin = getSupabaseAdmin();
  // Keep the short codes reusable after expiry.
  await admin.from("oauth_device_codes").delete().lt("expires_at", new Date().toISOString());
  const { error } = await admin.from("oauth_device_codes").insert({
    device_hash: hashToken(deviceCode),
    user_code_hash: hashToken(userCode),
    status: "pending",
    expires_at: new Date(Date.now() + TTL_SECONDS * 1000).toISOString(),
  });
  if (error) return NextResponse.json({ error: "temporarily_unavailable" }, { status: 503, headers });

  // Only the human-readable code may appear in a URL. The device secret stays in the worker.
  const uri = `${siteOrigin()}/oauth/device`;
  return NextResponse.json({
    device_code: deviceCode,
    user_code: userCode,
    verification_uri: uri,
    verification_uri_complete: `${uri}?user_code=${userCode}`,
    expires_in: TTL_SECONDS,
    interval: 5,
  }, { headers });
}

export function OPTIONS() {
  return new NextResponse(null, { status: 204, headers: CORS_HEADERS });
}
