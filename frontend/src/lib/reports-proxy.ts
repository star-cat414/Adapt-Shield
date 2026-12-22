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
 * CSRF-protected BFF proxy for report exports. Streams the backend-generated
 * CSV/PDF back to the browser without ever exposing filesystem paths.
 */
export async function proxyReportExport(
  request: NextRequest,
  segments: string[],
): Promise<Response> {
  if (!isSameOrigin(request)) {
    return errorResponse("Cross-origin report exports are not allowed.", 403);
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

  if (
    request.method !== "POST" ||
    segments.length !== 2 ||
    segments[0] !== "export" ||
    (segments[1] !== "csv" && segments[1] !== "pdf")
  ) {
    return errorResponse("Not found.", 404);
  }
  const format = segments[1];

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl(`/api/reports/export/${format}`), {
      method: "POST",
      cache: "no-store",
      headers: {
        Accept: format === "pdf" ? "application/pdf" : "text/csv",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(await request.json().catch(() => ({}))),
      signal: AbortSignal.timeout(60_000),
    });
  } catch {
    return errorResponse("The control-plane API could not be reached.", 503);
  }

  if (!upstream.ok) {
    const payload = (await upstream.json().catch(() => null)) as
      | { error?: { message?: string } }
      | null;
    const upstreamMessage = payload?.error?.message;
    if (upstream.status === 401) {
      return errorResponse("Your session is no longer valid.", 401);
    }
    if (upstream.status === 403) {
      return errorResponse(upstreamMessage ?? "You do not have permission to export this report.", 403);
    }
    if (upstream.status === 422) {
      return errorResponse(upstreamMessage ?? "The report request was not valid.", 422);
    }
    return errorResponse("Report generation failed.", 502);
  }

  const headers = new Headers();
  headers.set(
    "Content-Type",
    upstream.headers.get("content-type") ?? (format === "pdf" ? "application/pdf" : "text/csv"),
  );
  const disposition = upstream.headers.get("content-disposition");
  if (disposition) {
    headers.set("Content-Disposition", disposition);
  }
  const truncated = upstream.headers.get("x-export-truncated");
  if (truncated) {
    headers.set("X-Export-Truncated", truncated);
  }
  return new Response(upstream.body, { status: upstream.status, headers });
}
