import "server-only";
import { NextResponse } from "next/server";
import { FirewallAuthError } from "./auth";
import { FirewallError } from "./store";

/** The JSON error for anything the firewall routes throw. */
export function firewallErrorResponse(err: unknown, where: string): NextResponse {
  if (err instanceof FirewallAuthError || err instanceof FirewallError) {
    return NextResponse.json({ error: err.message }, { status: err.status, headers: { "cache-control": "no-store" } });
  }
  console.error(`[firewall ${where}]`, (err as Error)?.message ?? err);
  return NextResponse.json({ error: "Internal server error" }, { status: 500 });
}

export async function readJson(req: Request): Promise<unknown> {
  try {
    return await req.json();
  } catch {
    throw new FirewallError(400, "Body must be JSON");
  }
}
