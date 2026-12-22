import "server-only";

import { NextResponse, type NextRequest } from "next/server";

import { buildApiUrl } from "@/lib/api";
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  SESSION_COOKIE_NAME,
} from "@/lib/auth-constants";
import { constantTimeEquals, isSameOrigin } from "@/lib/session";

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function errorResponse(message: string, status: number): NextResponse {
  return NextResponse.json(
    { error: { message } },
    { status, headers: { "Cache-Control": "no-store" } },
  );
}

type RouteTarget = { method: string; path: string };

function resolveTarget(method: string, segments: string[]): RouteTarget | null {
  const [first, second, third] = segments;
  if (method === "POST" && segments.length === 0) {
    return { method, path: "/api/policies" };
  }
  if (segments.length === 1 && first === "evaluate" && method === "POST") {
    return { method, path: "/api/policies/evaluate" };
  }
  if (
    method === "PATCH" &&
    segments.length === 3 &&
    first === "decisions" &&
    second &&
    UUID_PATTERN.test(second) &&
    (third === "approve" || third === "reject")
  ) {
    return { method, path: `/api/policies/decisions/${second}/${third}` };
  }
  if (first && UUID_PATTERN.test(first)) {
    if (method === "PUT" && segments.length === 1) {
      return { method, path: `/api/policies/${first}` };
    }
    if (method === "DELETE" && segments.length === 1) {
      return { method, path: `/api/policies/${first}` };
    }
    if (method === "PATCH" && segments.length === 2 && second === "status") {
      return { method, path: `/api/policies/${first}/status` };
    }
  }
  return null;
}

/**
 * CSRF-protected BFF proxy for policy mutations and evaluations. Only the
 * whitelisted routes above are forwarded with the HttpOnly session token.
 * Decisions remain dry-run — this proxy never triggers execution.
 */
export async function proxyPolicyMutation(
  request: NextRequest,
  segments: string[],
): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin policy changes are not allowed.", 403);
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

  const target = resolveTarget(request.method, segments);
  if (!target) {
    return errorResponse("Not found.", 404);
  }

  const body =
    request.method === "DELETE"
      ? undefined
      : JSON.stringify(await request.json().catch(() => ({})));

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(target.path), {
      method: target.method,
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
      return errorResponse(upstreamMessage ?? "Policy, alert or decision not found.", 404);
    }
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The policy request was not valid.", 422);
    }
    if (upstream.status === 409) {
      return errorResponse(upstreamMessage ?? "The change conflicts with existing data.", 409);
    }
    return errorResponse("The policy change failed.", 502);
  }

  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}
