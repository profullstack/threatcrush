import { NextResponse } from "next/server";
import { loadBlocklist, MIN_REPORTERS_FOR_PUBLIC } from "@/lib/community-threats";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * The free, keyless cut of the community blocklist: one address per line, the
 * same corroborated set the key-gated feed carries (independent reporters agree,
 * or high severity with repeat hits; our own servers, allowlists and
 * human-rejected addresses are never in it), and nothing else. Plain enough for
 * FireHOL/IPsum-style aggregators, ipset, nftables and fail2ban to pull.
 *
 * What a key still buys: blocklist.json with per-address reports, reporters,
 * rules and first/last seen, and 5-minute freshness instead of hourly.
 */
export async function GET() {
  try {
    const entries = await loadBlocklist();
    const lines = [
      "# ThreatCrush community blocklist (public)",
      `# generated ${new Date().toISOString()}, ${entries.length} addresses, updated hourly`,
      `# inclusion: corroborated by >= ${MIN_REPORTERS_FOR_PUBLIC} independent reporters, or high severity with repeat hits, in the last 7 days`,
      "# source: ThreatCrush daemons (https://threatcrush.com/traffic). Free to use; per-address detail via blocklist.json with a ThreatCrush API key",
      "# false positive? email hello@threatcrush.com with the address",
      ...entries.map((e) => e.ip),
    ];
    return new NextResponse(lines.join("\n") + "\n", {
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "public, max-age=3600, s-maxage=3600",
        "access-control-allow-origin": "*",
      },
    });
  } catch (err) {
    console.error("[traffic] public.txt unavailable", (err as Error).message);
    return new NextResponse("# blocklist unavailable\n", {
      status: 503,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    });
  }
}
