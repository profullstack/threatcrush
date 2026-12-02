import { NextResponse, type NextRequest } from "next/server";
import { BUILTIN_RULES } from "@threatcrush/agent-firewall";
import { getSupabaseAdmin } from "@/lib/supabase";
import { requireFirewallCaller } from "@/lib/firewall/auth";
import { firewallErrorResponse, readJson } from "@/lib/firewall/http";
import { createPolicy, listPolicies } from "@/lib/firewall/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET  /api/v1/firewall/policies   the org's policies + the built-in rules they can override
 * POST /api/v1/firewall/policies   { kind: natural|pattern|builtin, text, name?, action?, direction?, tools?, on_error?, owner?, enabled? }
 * Read needs read on the org; writes need write.
 */
export async function GET(req: NextRequest) {
  try {
    const admin = getSupabaseAdmin();
    const caller = await requireFirewallCaller(req, admin, "read");
    return NextResponse.json({
      org_id: caller.orgId,
      policies: await listPolicies(admin, caller.orgId),
      builtin_rules: BUILTIN_RULES,
    });
  } catch (err) {
    return firewallErrorResponse(err, "policies");
  }
}

export async function POST(req: NextRequest) {
  try {
    const admin = getSupabaseAdmin();
    const body = await readJson(req);
    const caller = await requireFirewallCaller(req, admin, "write");
    const policy = await createPolicy(admin, caller.orgId, caller.p.kind === "user" ? caller.p.userId : null, body);
    return NextResponse.json({ policy }, { status: 201 });
  } catch (err) {
    return firewallErrorResponse(err, "policies");
  }
}
