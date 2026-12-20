import { NextResponse, type NextRequest } from "next/server";
import { getAuthenticatedRequestUser, unauthorized } from "@/lib/api-auth";
import { hashToken } from "@/lib/mcp-oauth";
import { getSupabaseAdmin } from "@/lib/supabase";

// Only a signed-in user's explicit decision can authorize the device. The
// account API refuses read-only extension tokens on POST.
export async function POST(req: NextRequest) {
  const user = await getAuthenticatedRequestUser(req);
  if (!user) return unauthorized();
  const body = await req.json().catch(() => null);
  if (typeof body?.approve !== "boolean" || typeof body.user_code !== "string" || !/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(body.user_code)) {
    return NextResponse.json({ error: "Invalid confirmation code or decision." }, { status: 400 });
  }

  const { data, error } = await getSupabaseAdmin().from("oauth_device_codes")
    .update(body.approve ? { status: "approved", user_id: user.userId } : { status: "denied" })
    .eq("user_code_hash", hashToken(body.user_code)).eq("status", "pending")
    .gt("expires_at", new Date().toISOString()).select("status").maybeSingle();
  if (error) return NextResponse.json({ error: "Could not save your decision." }, { status: 500 });
  if (!data) return NextResponse.json({ error: "That code is invalid, expired or already used. Start again in the extension." }, { status: 409 });
  return NextResponse.json({ status: data.status }, { headers: { "cache-control": "no-store" } });
}
