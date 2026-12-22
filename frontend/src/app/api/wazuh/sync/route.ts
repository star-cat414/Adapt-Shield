import { NextResponse, type NextRequest } from "next/server";

import { buildApiUrl } from "@/lib/api";
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  SESSION_COOKIE_NAME,
} from "@/lib/auth-constants";
import { constantTimeEquals, isSameOrigin } from "@/lib/session";

interface SyncBody {
  lookback_minutes?: unknown;
}

function errorResponse(message: string, status: number): NextResponse {
  return NextResponse.json(
    { error: { message } },
    { status, headers: { "Cache-Control": "no-store" } },
  );
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin synchronization is not allowed.", 403);
  }

  const csrfCookie = request.cookies.get(CSRF_COOKIE_NAME)?.value ?? "";
  const csrfHeader = request.headers.get(CSRF_HEADER_NAME) ?? "";
  if (!csrfCookie || !csrfHeader || !constantTimeEquals(csrfCookie, csrfHeader)) {
    return errorResponse("CSRF validation failed.", 403);
  }

  const token = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (!token) {
    return errorResponse("Authentication is required.", 401);
  }

  const body = (await request.json().catch(() => ({}))) as SyncBody;
  const lookback =
    typeof body.lookback_minutes === "number" &&
    Number.isInteger(body.lookback_minutes) &&
    body.lookback_minutes >= 1 &&
    body.lookback_minutes <= 10080
      ? body.lookback_minutes
      : undefined;

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl("/api/integrations/wazuh/sync"), {
      method: "POST",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(lookback ? { lookback_minutes: lookback } : {}),
      // Backend synchronization can read several Indexer pages.
      signal: AbortSignal.timeout(60_000),
    });
  } catch {
    return errorResponse("The control-plane API could not be reached.", 503);
  }

  const payload = (await upstream.json().catch(() => null)) as
    | { error?: { message?: string } }
    | null;

  if (!upstream.ok) {
    if (upstream.status === 401) {
      return errorResponse("Your session is no longer valid.", 401);
    }
    if (upstream.status === 403) {
      return errorResponse(
        "Operator or Administrator permission is required to synchronize alerts.",
        403,
      );
    }
    if (upstream.status === 409) {
      return errorResponse("A Wazuh synchronization is already running.", 409);
    }
    if (upstream.status === 422) {
      return errorResponse("The synchronization request was not valid.", 422);
    }
    if (upstream.status === 429 || upstream.status === 503 || upstream.status === 504) {
      return errorResponse(
        "Wazuh is currently unavailable. Check connectivity and try again.",
        503,
      );
    }
    return errorResponse("Wazuh synchronization failed.", 502);
  }

  return NextResponse.json(payload ?? {}, {
    status: 200,
    headers: { "Cache-Control": "no-store" },
  });
}
