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

/**
 * Security Testing Center proxy. Only the five fixed actions are forwarded;
 * target validation happens again on the backend (defense in depth).
 */
export async function proxySecurityTest(
  request: NextRequest,
  action: string,
): Promise<NextResponse> {
  const allowed = new Set(["ping", "nmap", "nikto", "hydra", "stop"]);
  if (!allowed.has(action)) {
    return errorResponse("Not found.", 404);
  }
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin testing requests are not allowed.", 403);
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

  const rawBody = await request.text().catch(() => "");
  let upstreamPath: string | null;
  if (action === "stop") {
    let jobId = "";
    try {
      const parsed = JSON.parse(rawBody || "{}") as { job_id?: unknown };
      jobId = typeof parsed.job_id === "string" ? parsed.job_id : "";
    } catch {
      jobId = "";
    }
    upstreamPath = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(jobId)
      ? `/api/security-tools/${jobId}/stop`
      : null;
  } else {
    upstreamPath = `/api/security-tools/${action}`;
  }
  if (!upstreamPath) {
    return errorResponse("Not found.", 404);
  }
  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(upstreamPath), {
      method: "POST",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...(rawBody ? { "Content-Type": "application/json" } : {}),
        Authorization: `Bearer ${token}`,
      },
      body: rawBody || undefined,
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
    if (upstream.status === 401) return errorResponse("Your session is no longer valid.", 401);
    if (upstream.status === 403) {
      return errorResponse(upstreamMessage ?? "You do not have permission to run security tests.", 403);
    }
    if (upstream.status === 404) return errorResponse(upstreamMessage ?? "Not found.", 404);
    if (upstream.status === 422) return errorResponse(upstreamMessage ?? "The request was not valid.", 422);
    return errorResponse(upstreamMessage ?? "The operation failed.", 502);
  }
  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}
