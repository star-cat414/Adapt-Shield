import { NextResponse, type NextRequest } from "next/server";

import { buildApiUrl } from "@/lib/api";
import {
  applySessionCookies,
  isSameOrigin,
} from "@/lib/session";
import type { CurrentUser } from "@/types";

interface LoginUpstream {
  access_token?: string;
  expires_in?: number;
  user?: CurrentUser;
}

interface LoginBody {
  identifier?: unknown;
  password?: unknown;
}

function badRequest(message: string): NextResponse {
  return NextResponse.json(
    { error: { message } },
    { status: 400, headers: { "Cache-Control": "no-store" } },
  );
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  if (!isSameOrigin(request)) {
    return NextResponse.json(
      { error: { message: "Cross-origin sign-in is not allowed." } },
      { status: 403, headers: { "Cache-Control": "no-store" } },
    );
  }

  let body: LoginBody;
  try {
    body = (await request.json()) as LoginBody;
  } catch {
    return badRequest("A username or email and password are required.");
  }

  const identifier = typeof body.identifier === "string" ? body.identifier.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";

  if (!identifier || !password) {
    return badRequest("A username or email and password are required.");
  }

  let upstream: Response;
  try {
    upstream = await fetch(buildApiUrl("/api/auth/login"), {
      method: "POST",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ identifier, password }),
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    return NextResponse.json(
      { error: { message: "The control-plane API could not be reached." } },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }

  const payload = (await upstream.json().catch(() => null)) as LoginUpstream | null;

  if (!upstream.ok) {
    const status = upstream.status === 401 ? 401 : 400;
    return NextResponse.json(
      {
        error: {
          message:
            status === 401
              ? "Invalid credentials."
              : "Sign-in could not be completed. Check your details.",
        },
      },
      { status, headers: { "Cache-Control": "no-store" } },
    );
  }

  if (!payload?.access_token || !payload.user || !payload.expires_in) {
    return NextResponse.json(
      { error: { message: "The control-plane API returned an unexpected response." } },
      { status: 502, headers: { "Cache-Control": "no-store" } },
    );
  }

  // Only the user summary is returned to the browser. The access token is stored
  // in an HttpOnly cookie and is never exposed to client-side JavaScript.
  const response = NextResponse.json(
    { user: payload.user },
    { status: 200, headers: { "Cache-Control": "no-store" } },
  );
  applySessionCookies(response, payload.access_token, payload.expires_in);
  return response;
}
