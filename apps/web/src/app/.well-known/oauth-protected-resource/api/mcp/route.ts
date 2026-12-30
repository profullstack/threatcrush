import { NextResponse } from "next/server";
import { CORS_HEADERS, LEGACY_MCP_PATH, protectedResourceMetadata } from "@/lib/mcp-oauth";

export const dynamic = "force-dynamic";

// The same metadata for connectors added at the old address, /api/mcp.
export function GET() {
  return NextResponse.json(protectedResourceMetadata(undefined, LEGACY_MCP_PATH), {
    headers: { ...CORS_HEADERS, "cache-control": "public, max-age=3600" },
  });
}

export function OPTIONS() {
  return new NextResponse(null, { status: 204, headers: CORS_HEADERS });
}
