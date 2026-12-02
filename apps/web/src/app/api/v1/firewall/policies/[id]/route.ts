import { NextResponse, type NextRequest } from "next/server";
import { getSupabaseAdmin } from "@/lib/supabase";
import { requireFirewallCaller } from "@/lib/firewall/auth";
import { firewallErrorResponse, readJson } from "@/lib/firewall/http";
import { deletePolicy, getPolicy, updatePolicy } from "@/lib/firewall/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

/** GET | PATCH | DELETE /api/v1/firewall/policies/:id */
export async function GET(req: NextRequest, { params }: Ctx) {
  try {
    const admin = getSupabaseAdmin();
    const caller = await requireFirewallCaller(req, admin, "read");
    return NextResponse.json({ policy: await getPolicy(admin, caller.orgId, (await params).id) });
  } catch (err) {
    return firewallErrorResponse(err, "policy");
  }
}

export async function PATCH(req: NextRequest, { params }: Ctx) {
  try {
    const admin = getSupabaseAdmin();
    const body = await readJson(req);
    const caller = await requireFirewallCaller(req, admin, "write");
    return NextResponse.json({ policy: await updatePolicy(admin, caller.orgId, (await params).id, body) });
  } catch (err) {
    return firewallErrorResponse(err, "policy");
  }
}

export async function DELETE(req: NextRequest, { params }: Ctx) {
  try {
    const admin = getSupabaseAdmin();
    const caller = await requireFirewallCaller(req, admin, "write");
    return NextResponse.json(await deletePolicy(admin, caller.orgId, (await params).id));
  } catch (err) {
    return firewallErrorResponse(err, "policy");
  }
}
