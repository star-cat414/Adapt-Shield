import { NextResponse, type NextRequest } from "next/server";

import { buildApiUrl } from "@/lib/api";
import { SESSION_COOKIE_NAME } from "@/lib/auth-constants";

/**
 * Read-only centralized infrastructure-health proxy for client polling and
 * the manual Refresh Status button. Forwards the HttpOnly session cookie as
 * a Bearer token; the browser never sees credentials or the backend URL.
 * Backend authorization (system-health permission) still applies upstream.
 */
export async function GET(request: NextRequest) {
  const token = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (!token) {
    return NextResponse.json(
      { error: { message: "Authentication is required." } },
      { status: 401, headers: { "Cache-Control": "no-store" } },
    );
  }
  const refresh = request.nextUrl.searchParams.get("refresh") === "true";
  try {
    const upstream = await fetch(
      buildApiUrl(`/api/system/infrastructure${refresh ? "?refresh=true" : ""}`),
      {
        cache: "no-store",
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(45_000),
      },
    );
    const payload = await upstream.json().catch(() => null);
    if (!upstream.ok) {
      return NextResponse.json(
        { error: { message: "Infrastructure health is unavailable." } },
        {
          status: upstream.status === 401 || upstream.status === 403 ? upstream.status : 502,
          headers: { "Cache-Control": "no-store" },
        },
      );
    }
    return NextResponse.json(payload ?? {}, {
      status: 200,
      headers: { "Cache-Control": "no-store" },
    });
  } catch {
    return NextResponse.json(
      { error: { message: "The control-plane API could not be reached." } },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }
}
