import { after, NextResponse, type NextRequest } from "next/server";
import { getSupabaseAdmin } from "@/lib/supabase";
import { requireFirewallCaller } from "@/lib/firewall/auth";
import { firewallErrorResponse, readJson } from "@/lib/firewall/http";
import { runFirewallCheck } from "@/lib/firewall/service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * POST /api/v1/firewall/check: inspect one agent tool call or tool result.
 *
 *   Authorization: Bearer <tc_agent_ key | session token | OAuth token>
 *   { "direction": "call"|"result", "tool": "github.create_issue", "payload": {...},
 *     "context": { "owner": "<sub>", "session": "<id>", "source": "c0mpute", "agent": "..." } }
 *   200 { verdict, reasons, rule_ids, redacted, latency_ms, event_id }
 *   400 bad body · 401 no/invalid credential · 402 allowance used and no credit · 403 wrong org/role
 *
 * Every check is logged (GET /api/v1/firewall/events); a block raises an
 * incident (one per rule per session per 10 minutes) and fires the org's
 * firewall.blocked webhooks.
 */
export async function POST(req: NextRequest) {
  try {
    const admin = getSupabaseAdmin();
    const body = await readJson(req);
    const asked = body && typeof body === "object" && typeof (body as { org_id?: unknown }).org_id === "string" ? (body as { org_id: string }).org_id : null;
    const caller = await requireFirewallCaller(req, admin, "read", asked);
    const result = await runFirewallCheck(admin, caller, body, (task) => after(task));
    return NextResponse.json(result, { headers: { "cache-control": "no-store" } });
  } catch (err) {
    return firewallErrorResponse(err, "check");
  }
}
