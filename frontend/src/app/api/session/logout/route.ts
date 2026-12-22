import { NextResponse, type NextRequest } from "next/server";

import { buildApiUrl } from "@/lib/api";
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  SESSION_COOKIE_NAME,
} from "@/lib/auth-constants";
import {
  clearSessionCookies,
  constantTimeEquals,
  isSameOrigin,
} from "@/lib/session";

export async function POST(request: NextRequest): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return NextResponse.json(
      { error: { message: "Cross-origin sign-out is not allowed." } },
      { status: 403, headers: { "Cache-Control": "no-store" } },
    );
  }

  const csrfCookie = request.cookies.get(CSRF_COOKIE_NAME)?.value ?? "";
  const csrfHeader = request.headers.get(CSRF_HEADER_NAME) ?? "";
  if (!csrfCookie || !csrfHeader || !constantTimeEquals(csrfCookie, csrfHeader)) {
    return NextResponse.json(
      { error: { message: "CSRF validation failed." } },
      { status: 403, headers: { "Cache-Control": "no-store" } },
    );
  }

  const token = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (token) {
    // Best effort: the local cookie is cleared even if the API is unreachable.
    try {
      await fetch(buildApiUrl("/api/auth/logout"), {
        method: "POST",
        cache: "no-store",
        headers: { Accept: "application/json", Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(3_000),
      });
    } catch {
      // Ignore; clearing the browser session is the priority.
    }
  }

  const response = NextResponse.json(
    { message: "Signed out." },
    { status: 200, headers: { "Cache-Control": "no-store" } },
  );
  clearSessionCookies(response);
  return response;
}
