import { NextResponse, type NextRequest } from "next/server";
import { getSupabaseAdmin } from "@/lib/supabase";
import { requireFirewallCaller } from "@/lib/firewall/auth";
import { firewallErrorResponse } from "@/lib/firewall/http";
import { listEvents } from "@/lib/firewall/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/v1/firewall/events?verdict=block,redact&tool=&owner=&session=&since=&limit= : the audit log, newest first. */
export async function GET(req: NextRequest) {
  try {
    const admin = getSupabaseAdmin();
    const caller = await requireFirewallCaller(req, admin, "read");
    const q = Object.fromEntries(new URL(req.url).searchParams);
    return NextResponse.json({ org_id: caller.orgId, ...(await listEvents(admin, caller.orgId, q)) });
  } catch (err) {
    return firewallErrorResponse(err, "events");
  }
}
