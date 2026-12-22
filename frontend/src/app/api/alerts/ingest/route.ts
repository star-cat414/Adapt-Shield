import { NextResponse, type NextRequest } from "next/server";

import { buildApiUrl } from "@/lib/api";
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  SESSION_COOKIE_NAME,
} from "@/lib/auth-constants";
import { constantTimeEquals, isSameOrigin } from "@/lib/session";

interface IngestBody {
  lookback_minutes?: unknown;
  max_alerts?: unknown;
}

function boundedInt(value: unknown, min: number, max: number): number | undefined {
  return typeof value === "number" &&
    Number.isInteger(value) &&
    value >= min &&
    value <= max
    ? value
    : undefined;
}

function errorResponse(message: string, status: number): NextResponse {
  return NextResponse.json(
    { error: { message } },
    { status, headers: { "Cache-Control": "no-store" } },
  );
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin ingestion is not allowed.", 403);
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

  const body = (await request.json().catch(() => ({}))) as IngestBody;
  const payload: Record<string, number> = {};
  const lookback = boundedInt(body.lookback_minutes, 1, 10080);
  if (lookback !== undefined) {
    payload.lookback_minutes = lookback;
  }
  const maxAlerts = boundedInt(body.max_alerts, 1, 10000);
  if (maxAlerts !== undefined) {
    payload.max_alerts = maxAlerts;
  }

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl("/api/alerts/ingest"), {
      method: "POST",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(payload),
      // Backend ingestion can read several Indexer pages.
      signal: AbortSignal.timeout(60_000),
    });
  } catch {
    return errorResponse("The control-plane API could not be reached.", 503);
  }

  const responsePayload = (await upstream.json().catch(() => null)) as
    | { error?: { message?: string } }
    | null;

  if (!upstream.ok) {
    if (upstream.status === 401) {
      return errorResponse("Your session is no longer valid.", 401);
    }
    if (upstream.status === 403) {
      return errorResponse(
        "Operator or Administrator permission is required to ingest alerts.",
        403,
      );
    }
    if (upstream.status === 409) {
      return errorResponse("An alert ingestion run is already in progress.", 409);
    }
    if (upstream.status === 422) {
      return errorResponse("The ingestion request was not valid.", 422);
    }
    if (upstream.status === 429 || upstream.status === 503 || upstream.status === 504) {
      return errorResponse(
        "Wazuh is currently unavailable. Check connectivity and try again.",
        503,
      );
    }
    return errorResponse("Alert ingestion failed.", 502);
  }

  return NextResponse.json(responsePayload ?? {}, {
    status: 200,
    headers: { "Cache-Control": "no-store" },
  });
}
