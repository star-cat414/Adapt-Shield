import "server-only";

import { NextResponse, type NextRequest } from "next/server";

import { buildApiUrl } from "@/lib/api";
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  SESSION_COOKIE_NAME,
} from "@/lib/auth-constants";
import { constantTimeEquals, isSameOrigin } from "@/lib/session";

function errorResponse(message: string, status: number): NextResponse {
  return NextResponse.json(
    { error: { message } },
    { status, headers: { "Cache-Control": "no-store" } },
  );
}

const ACTIONS = new Set(["start", "stop", "run-once"]);

/** CSRF-protected BFF for POST /api/wazuh/sync/{start|stop|run-once}. */
export async function proxyWazuhSyncControl(
  request: NextRequest,
  segments: string[],
): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin synchronization changes are not allowed.", 403);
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
  if (request.method !== "POST" || segments.length !== 1 || !ACTIONS.has(segments[0])) {
    return errorResponse("Not found.", 404);
  }

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(`/api/wazuh/sync/${segments[0]}`), {
      method: "POST",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(await request.json().catch(() => ({}))),
      signal: AbortSignal.timeout(120_000),
    });
  } catch {
    return errorResponse("The control-plane API could not be reached.", 503);
  }

  const payload = (await upstream.json().catch(() => null)) as
    | { error?: { message?: string } }
    | Record<string, unknown>
    | null;
  if (!upstream.ok) {
    const upstreamMessage =
      payload && typeof payload === "object" && "error" in payload
        ? (payload as { error?: { message?: string } }).error?.message
        : undefined;
    if (upstream.status === 401) return errorResponse("Your session is no longer valid.", 401);
    if (upstream.status === 403) {
      return errorResponse(upstreamMessage ?? "You do not have permission to control synchronization.", 403);
    }
    if (upstream.status === 409) {
      return errorResponse(upstreamMessage ?? "A synchronization run is already in progress.", 409);
    }
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The synchronization request was not valid.", 422);
    }
    return errorResponse("The synchronization operation failed.", 502);
  }
  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}
