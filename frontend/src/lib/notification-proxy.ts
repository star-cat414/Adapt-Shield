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

type Target = { method: string; path: string };

function resolveNotificationsTarget(method: string, segments: string[]): Target | null {
  if (method === "GET" && segments.length === 0) {
    return { method, path: "/api/notifications" };
  }
  if (method === "GET" && segments.length === 1 && segments[0] === "unread-count") {
    return { method, path: "/api/notifications/unread-count" };
  }
  if (method === "POST" && segments.length === 1 && segments[0] === "read-all") {
    return { method, path: "/api/notifications/read-all" };
  }
  if (
    method === "POST" &&
    segments.length === 2 &&
    segments[0] === "telegram" &&
    segments[1] === "test"
  ) {
    return { method, path: "/api/notifications/telegram/test" };
  }
  if (segments.length === 1 && segments[0] && UUID_PATTERN.test(segments[0])) {
    if (method === "DELETE") {
      return { method, path: `/api/notifications/${segments[0]}` };
    }
  }
  if (
    method === "PATCH" &&
    segments.length === 2 &&
    segments[0] &&
    UUID_PATTERN.test(segments[0]) &&
    segments[1] === "read"
  ) {
    return { method, path: `/api/notifications/${segments[0]}/read` };
  }
  return null;
}

function resolvePreferencesTarget(method: string): Target | null {
  if (method === "GET" || method === "PUT") {
    return { method, path: "/api/notification-preferences" };
  }
  return null;
}

const LIST_QUERY_KEYS = ["category", "read_status", "severity", "page", "page_size"] as const;

async function forward(
  request: NextRequest,
  target: Target,
  body: string | undefined,
): Promise<NextResponse> {
  const token = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (!token) {
    return errorResponse("Authentication is required.", 401);
  }
  let path = target.path;
  if (target.method === "GET" && path === "/api/notifications") {
    const search = new URLSearchParams();
    for (const key of LIST_QUERY_KEYS) {
      const value = request.nextUrl.searchParams.get(key);
      if (value) search.set(key, value);
    }
    const serialized = search.toString();
    if (serialized) path = `${path}?${serialized}`;
  }
  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(path), {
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
    if (upstream.status === 401) return errorResponse("Your session is no longer valid.", 401);
    if (upstream.status === 403) {
      return errorResponse(upstreamMessage ?? "You do not have permission to perform this action.", 403);
    }
    if (upstream.status === 404) return errorResponse("Notification not found.", 404);
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The notification request was not valid.", 422);
    }
    return errorResponse("The notification operation failed.", 502);
  }
  return NextResponse.json(payload ?? {}, {
    status: upstream.status,
    headers: { "Cache-Control": "no-store" },
  });
}

function mutationAllowed(request: NextRequest): boolean {
  if (!isSameOrigin(request)) return false;
  const csrfCookie = request.cookies.get(CSRF_COOKIE_NAME)?.value ?? "";
  const csrfHeader = request.headers.get(CSRF_HEADER_NAME) ?? "";
  return Boolean(csrfCookie && csrfHeader && constantTimeEquals(csrfCookie, csrfHeader));
}

/** BFF for /api/notifications/** (GET list/unread-count + mutations). */
export async function proxyNotifications(
  request: NextRequest,
  segments: string[],
): Promise<NextResponse> {
  const target = resolveNotificationsTarget(request.method, segments);
  if (!target) return errorResponse("Not found.", 404);
  if (target.method !== "GET" && !mutationAllowed(request)) {
    return errorResponse("CSRF validation failed.", 403);
  }
  const body =
    target.method === "GET" || target.method === "DELETE"
      ? undefined
      : JSON.stringify(await request.json().catch(() => ({})));
  return forward(request, target, body);
}

/** BFF for /api/notification-preferences (GET/PUT own preferences). */
export async function proxyNotificationPreferences(
  request: NextRequest,
): Promise<NextResponse> {
  const target = resolvePreferencesTarget(request.method);
  if (!target) return errorResponse("Not found.", 404);
  if (target.method !== "GET" && !mutationAllowed(request)) {
    return errorResponse("CSRF validation failed.", 403);
  }
  const body =
    target.method === "GET"
      ? undefined
      : JSON.stringify(await request.json().catch(() => ({})));
  return forward(request, target, body);
}
