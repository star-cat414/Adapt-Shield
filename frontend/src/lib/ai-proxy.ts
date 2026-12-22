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

const LONG_ACTIONS = new Set(["install", "rollback", "enable", "disable", "sync-from-host", "deploy"]);
const REC_ACTIONS = ["validate", "approve", "reject", "install", "edit", "simulate"];

function errorResponse(message: string, status: number): NextResponse {
  return NextResponse.json(
    { error: { message } },
    { status, headers: { "Cache-Control": "no-store" } },
  );
}

function resolveTarget(
  base: "ai" | "rules" | "security-rules",
  segments: string[],
): string | null {
  if (base === "ai") {
    if (segments.length === 0 || (segments.length === 1 && segments[0] === "discover")) {
      return "/api/ai/discover";
    }
    // Canonical client shape: ["recommendations", uuid, action]
    if (
      segments.length === 3 &&
      segments[0] === "recommendations" &&
      segments[1] &&
      UUID_PATTERN.test(segments[1]) &&
      REC_ACTIONS.includes(segments[2] ?? "")
    ) {
      return `/api/ai/recommendations/${segments[1]}/${segments[2]}`;
    }
    // Legacy shape: [uuid, action]
    if (
      segments.length === 2 &&
      segments[0] &&
      UUID_PATTERN.test(segments[0]) &&
      REC_ACTIONS.includes(segments[1] ?? "")
    ) {
      return `/api/ai/recommendations/${segments[0]}/${segments[1]}`;
    }
    return null;
  }
  if (base === "security-rules") {
    if (
      segments.length === 2 &&
      segments[0] &&
      UUID_PATTERN.test(segments[0]) &&
      ["feedback", "disable", "enable", "deploy", "rollback"].includes(segments[1] ?? "")
    ) {
      return `/api/security-rules/${segments[0]}/${segments[1]}`;
    }
    return null;
  }
  if (segments.length === 1 && segments[0] === "sync-from-host") {
    return "/api/rules/sync-from-host";
  }
  if (
    segments.length === 2 &&
    segments[0] &&
    UUID_PATTERN.test(segments[0]) &&
    ["enable", "disable", "rollback"].includes(segments[1] ?? "")
  ) {
    return `/api/rules/${segments[0]}/${segments[1]}`;
  }
  return null;
}

export async function proxyAiMutation(
  request: NextRequest,
  segments: string[],
  base: "ai" | "rules" | "security-rules",
): Promise<NextResponse> {
  if (request.method !== "POST") {
    return errorResponse("Not found.", 404);
  }
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin AI intelligence changes are not allowed.", 403);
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

  const upstreamPath = resolveTarget(base, segments);
  if (!upstreamPath) {
    return errorResponse("Not found.", 404);
  }

  const rawBody = await request.text().catch(() => "");
  const body = rawBody.trim() ? rawBody : undefined;
  const lastSegment = segments[segments.length - 1] ?? "";
  const timeoutMs = LONG_ACTIONS.has(lastSegment) ? 180_000 : 30_000;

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
      signal: AbortSignal.timeout(timeoutMs),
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
      return errorResponse(upstreamMessage ?? "Not found.", 404);
    }
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The request was not valid.", 422);
    }
    return errorResponse(upstreamMessage ?? "The operation failed.", 502);
  }

  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}
