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

const ALLOWED_TARGETS: Record<string, string> = {
  "test-connection": "/api/firewall/test-connection",
  block: "/api/firewall/block",
  unblock: "/api/firewall/unblock",
};

/**
 * CSRF-protected BFF proxy for firewall mutations. Only the three fixed
 * routes above are forwarded with the HttpOnly session token; no SSH
 * configuration or credentials ever reach the browser.
 */
export async function proxyFirewallMutation(
  request: NextRequest,
  segments: string[],
): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin firewall changes are not allowed.", 403);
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

  if (request.method !== "POST" || segments.length !== 1) {
    return errorResponse("Not found.", 404);
  }
  const upstreamPath = ALLOWED_TARGETS[segments[0] ?? ""];
  if (!upstreamPath) {
    return errorResponse("Not found.", 404);
  }

  const hasBody = segments[0] !== "test-connection";
  const body = hasBody
    ? JSON.stringify(await request.json().catch(() => ({})))
    : undefined;

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(upstreamPath), {
      method: "POST",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...(body ? { "Content-Type": "application/json" } : {}),
        Authorization: `Bearer ${token}`,
      },
      body,
      signal: AbortSignal.timeout(30_000),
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
      return errorResponse(upstreamMessage ?? "Firewall operation target not found.", 404);
    }
    if (upstream.status === 409) {
      return errorResponse(upstreamMessage ?? "The operation conflicts with the current state.", 409);
    }
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The firewall request was not valid.", 422);
    }
    if (upstream.status === 502 || upstream.status === 503 || upstream.status === 504) {
      return errorResponse(
        upstreamMessage ?? "The Ubuntu firewall integration is unavailable or failed.",
        upstream.status,
      );
    }
    return errorResponse("The firewall operation failed.", 502);
  }

  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}
