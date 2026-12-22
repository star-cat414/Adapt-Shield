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

function resolveTarget(method: string, segments: string[]): string | null {
  if (method === "POST" && segments.length === 0) {
    return "/api/threat-intel/indicators";
  }
  if (method === "POST" && segments.length === 1 && segments[0] === "sync-from-alerts") {
    return "/api/threat-intel/sync-from-alerts";
  }
  if (segments.length === 1 && segments[0] && UUID_PATTERN.test(segments[0])) {
    if (method === "PUT" || method === "DELETE") {
      return `/api/threat-intel/indicators/${segments[0]}`;
    }
  }
  return null;
}

export async function proxyThreatMutation(
  request: NextRequest,
  segments: string[],
): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin threat-intelligence changes are not allowed.", 403);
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

  const upstreamPath = resolveTarget(request.method, segments);
  if (!upstreamPath) {
    return errorResponse("Not found.", 404);
  }

  const hasBody = request.method !== "DELETE" && segments[0] !== "sync-from-alerts";
  const body = hasBody
    ? JSON.stringify(await request.json().catch(() => ({})))
    : undefined;

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(upstreamPath), {
      method: request.method,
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
      return errorResponse(upstreamMessage ?? "Threat indicator not found.", 404);
    }
    if (upstream.status === 409) {
      return errorResponse(upstreamMessage ?? "This indicator already exists.", 409);
    }
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The threat-intelligence request was not valid.", 422);
    }
    return errorResponse("The threat-intelligence operation failed.", 502);
  }

  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}
