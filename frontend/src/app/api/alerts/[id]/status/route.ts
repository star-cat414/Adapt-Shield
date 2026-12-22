import { NextResponse, type NextRequest } from "next/server";

import { buildApiUrl } from "@/lib/api";
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  SESSION_COOKIE_NAME,
} from "@/lib/auth-constants";
import { constantTimeEquals, isSameOrigin } from "@/lib/session";

const ALLOWED_STATUSES = new Set([
  "new",
  "acknowledged",
  "triaged",
  "closed",
  "false_positive",
]);

function errorResponse(message: string, status: number): NextResponse {
  return NextResponse.json(
    { error: { message } },
    { status, headers: { "Cache-Control": "no-store" } },
  );
}

export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin status updates are not allowed.", 403);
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

  const { id } = await params;
  if (!id || id.length > 160) {
    return errorResponse("Alert not found.", 404);
  }

  const body = (await request.json().catch(() => null)) as { status?: unknown } | null;
  const status = typeof body?.status === "string" ? body.status : "";
  if (!ALLOWED_STATUSES.has(status)) {
    return errorResponse("The requested status is not valid.", 422);
  }

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(`/api/alerts/${encodeURIComponent(id)}/status`), {
      method: "PATCH",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ status }),
      signal: AbortSignal.timeout(15_000),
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
        "Administrator, Analyst or Operator permission is required to update alert status.",
        403,
      );
    }
    if (upstream.status === 404) {
      return errorResponse("Alert not found.", 404);
    }
    if (upstream.status === 422) {
      return errorResponse("The status update was not valid.", 422);
    }
    return errorResponse("Alert status update failed.", 502);
  }

  return NextResponse.json(responsePayload ?? {}, {
    status: 200,
    headers: { "Cache-Control": "no-store" },
  });
}
