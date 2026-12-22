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
const ALERT_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,159}$/;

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
    return { method, path: "/api/incidents" };
  }
  if (!first || !UUID_PATTERN.test(first)) {
    return null;
  }
  if (method === "PUT" && segments.length === 1) {
    return { method, path: `/api/incidents/${first}` };
  }
  if (method === "PATCH" && segments.length === 2 && second === "status") {
    return { method, path: `/api/incidents/${first}/status` };
  }
  if (method === "PATCH" && segments.length === 2 && second === "assign") {
    return { method, path: `/api/incidents/${first}/assign` };
  }
  if (method === "POST" && segments.length === 2 && second === "alerts") {
    return { method, path: `/api/incidents/${first}/alerts` };
  }
  if (method === "POST" && segments.length === 2 && second === "notes") {
    return { method, path: `/api/incidents/${first}/notes` };
  }
  if (method === "PUT" && segments.length === 3 && second === "notes" && third && UUID_PATTERN.test(third)) {
    return { method, path: `/api/incidents/${first}/notes/${third}` };
  }
  if (method === "POST" && segments.length === 2 && second === "evidence") {
    return { method, path: `/api/incidents/${first}/evidence` };
  }
  if (method === "DELETE" && segments.length === 3 && second === "evidence" && third && UUID_PATTERN.test(third)) {
    return { method, path: `/api/incidents/${first}/evidence/${third}` };
  }
  if (
    method === "DELETE" &&
    segments.length === 3 &&
    second === "alerts" &&
    third &&
    ALERT_REF_PATTERN.test(third)
  ) {
    return { method, path: `/api/incidents/${first}/alerts/${encodeURIComponent(third)}` };
  }
  return null;
}

/**
 * CSRF-protected BFF proxy for incident mutations. Only the whitelisted
 * routes above are forwarded to FastAPI with the HttpOnly session token;
 * the browser never receives the token or any infrastructure credential.
 */
export async function proxyIncidentMutation(
  request: NextRequest,
  segments: string[],
): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin incident changes are not allowed.", 403);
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
      return errorResponse(upstreamMessage ?? "You do not have permission to perform this action.", 403);
    }
    if (upstream.status === 404) {
      return errorResponse(upstreamMessage ?? "Incident or alert not found.", 404);
    }
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The incident request was not valid.", 422);
    }
    if (upstream.status === 409) {
      return errorResponse(upstreamMessage ?? "The change conflicts with the current incident state.", 409);
    }
    return errorResponse("The incident change failed.", 502);
  }

  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}
