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

const ACTIONS = ["block", "unblock"] as const;

/**
 * CSRF-protected BFF proxy for scoped mitigations. Only the two
 * whitelisted actions are forwarded with the HttpOnly session token;
 * FastAPI re-enforces permissions, protected-IP and whitelist rules.
 */
export async function proxyMitigationMutation(
  request: NextRequest,
  segments: string[],
): Promise<NextResponse> {
  if (request.method !== "POST") {
    return errorResponse("Not found.", 404);
  }
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin mitigation changes are not allowed.", 403);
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

  const action = segments[0];
  if (segments.length !== 1 || !(ACTIONS as readonly string[]).includes(action ?? "")) {
    return errorResponse("Not found.", 404);
  }

  const body = JSON.stringify(await request.json().catch(() => ({})));

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(`/api/mitigations/${action}`), {
      method: "POST",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body,
      signal: AbortSignal.timeout(60_000),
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
    if (upstream.status === 401) {
      return errorResponse("Your session is no longer valid.", 401);
    }
    if (upstream.status === 403) {
      return errorResponse(
        upstreamMessage ?? "You do not have permission to perform this action.",
        403,
      );
    }
    if (upstream.status === 404) {
      return errorResponse(upstreamMessage ?? "Not found.", 404);
    }
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The mitigation request was not valid.", 422);
    }
    if (upstream.status === 409) {
      return errorResponse(upstreamMessage ?? "The change conflicts with the current state.", 409);
    }
    if (upstream.status === 502 || upstream.status === 503 || upstream.status === 504) {
      return errorResponse(
        upstreamMessage ?? "The mitigation operation failed or the firewall integration is unavailable.",
        upstream.status,
      );
    }
    return errorResponse("The mitigation operation failed.", 502);
  }

  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}
