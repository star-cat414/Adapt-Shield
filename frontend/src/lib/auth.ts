import "server-only";

import { cache } from "react";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";

import { ApiError, fetchFromApi } from "@/lib/api";
import { CSRF_COOKIE_NAME, SESSION_COOKIE_NAME } from "@/lib/auth-constants";
import type { CurrentUser } from "@/types";

/**
 * Resolve the authenticated user by asking FastAPI to validate the access token
 * stored in the HttpOnly session cookie. FastAPI remains the authorization
 * source of truth; this helper only forwards the token server-to-server.
 */
export const getCurrentUser = cache(async (): Promise<CurrentUser | null> => {
  const token = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  if (!token) {
    return null;
  }

  try {
    return await fetchFromApi<CurrentUser>("/api/auth/me", {
      headers: { Authorization: `Bearer ${token}` },
    });
  } catch (error) {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      return null;
    }
    throw error;
  }
});

/** Server-side guard for layouts and pages that require an authenticated user. */
export async function requireUser(): Promise<CurrentUser> {
  const user = await getCurrentUser();
  if (!user) {
    redirect("/login");
  }
  return user;
}

/** Read the CSRF token for server-side double-submit validation. */
export async function getCsrfCookie(): Promise<string | undefined> {
  return (await cookies()).get(CSRF_COOKIE_NAME)?.value;
}

/** Forward the HttpOnly session token to a FastAPI endpoint server-to-server. */
export async function fetchAsCurrentUser<T>(
  path: string,
  init?: RequestInit,
  timeoutMs?: number,
): Promise<T> {
  const token = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  if (!token) {
    throw new ApiError("Authentication is required.", 401);
  }
  return fetchFromApi<T>(
    path,
    {
      ...init,
      headers: {
        ...init?.headers,
        Authorization: `Bearer ${token}`,
      },
    },
    timeoutMs,
  );
}

/**
 * UI guard for role-restricted pages. FastAPI still enforces the same
 * permission on the underlying API call.
 */
export async function requirePermission(
  permission: string,
): Promise<CurrentUser> {
  const user = await requireUser();
  if (!user.permissions.includes(permission)) {
    redirect("/overview");
  }
  return user;
}
