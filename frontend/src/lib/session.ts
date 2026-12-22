import "server-only";

import type { NextResponse } from "next/server";

import {
  CSRF_COOKIE_NAME,
  SESSION_COOKIE_NAME,
} from "@/lib/auth-constants";

const SESSION_MAX_AGE_FALLBACK = 480 * 60;

export function shouldUseSecureCookies(): boolean {
  return (
    process.env.AIR_SESSION_COOKIE_SECURE === "true" ||
    process.env.NODE_ENV === "production"
  );
}

export function generateCsrfToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function isSameOrigin(request: Request): boolean {
  const origin = request.headers.get("origin");
  if (!origin) {
    // Non-browser callers are allowed; the CSRF check still protects the
    // cookie-authenticated logout operation.
    return true;
  }
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.origin === "null") {
    return false;
  }

  // Browser Origin must exactly match one of this deployment's own hosts.
  // request.url alone is not reliable on Vercel, where the function may see
  // an internal deployment host while the browser visited the production
  // (or preview) domain - a mismatch that incorrectly rejected sign-ins.
  // Forwarded/production hosts Vercel injects are still exact matches only.
  const candidates = new Set<string>();
  try {
    candidates.add(new URL(request.url).host);
  } catch {
    // Fall through to header/env candidates below.
  }
  for (const header of ["x-forwarded-host", "host"]) {
    const value = request.headers.get(header)?.split(",")[0]?.trim();
    if (value) {
      candidates.add(value);
    }
  }
  for (const envValue of [
    process.env.VERCEL_PROJECT_PRODUCTION_URL,
    process.env.VERCEL_URL,
  ]) {
    const host = envValue?.trim().replace(/^https?:\/\//i, "").split("/")[0];
    if (host) {
      candidates.add(host);
    }
  }
  return candidates.has(parsed.host);
}

export function applySessionCookies(
  response: NextResponse,
  accessToken: string,
  expiresIn: number,
): void {
  const maxAge = Number.isFinite(expiresIn) && expiresIn > 0
    ? Math.floor(expiresIn)
    : SESSION_MAX_AGE_FALLBACK;
  const secure = shouldUseSecureCookies();
  const common = {
    path: "/",
    maxAge,
    sameSite: "lax" as const,
    secure,
  };

  response.cookies.set({
    name: SESSION_COOKIE_NAME,
    value: accessToken,
    httpOnly: true,
    ...common,
  });
  // Double-submit token: readable by the application's own JavaScript so it can
  // send the matching header. It is not an authentication credential.
  response.cookies.set({
    name: CSRF_COOKIE_NAME,
    value: generateCsrfToken(),
    httpOnly: false,
    ...common,
  });
}

export function clearSessionCookies(response: NextResponse): void {
  const secure = shouldUseSecureCookies();
  for (const name of [SESSION_COOKIE_NAME, CSRF_COOKIE_NAME]) {
    response.cookies.set({
      name,
      value: "",
      path: "/",
      maxAge: 0,
      sameSite: "lax",
      secure,
    });
  }
}

export function constantTimeEquals(left: string, right: string): boolean {
  if (left.length !== right.length) {
    return false;
  }
  let mismatch = 0;
  for (let index = 0; index < left.length; index += 1) {
    mismatch |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return mismatch === 0;
}
