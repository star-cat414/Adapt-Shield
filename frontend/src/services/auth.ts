"use client";

import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
} from "@/lib/auth-constants";
import type { CurrentUser } from "@/types";

export class AuthError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "AuthError";
  }
}

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") {
    return undefined;
  }
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

export async function login(input: {
  identifier: string;
  password: string;
}): Promise<CurrentUser> {
  const response = await fetch("/api/session/login", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });

  const payload = (await response.json().catch(() => null)) as
    | { user?: CurrentUser; error?: { message?: string } }
    | null;

  if (!response.ok || !payload?.user) {
    throw new AuthError(
      payload?.error?.message ?? "Sign-in could not be completed.",
      response.status,
    );
  }

  return payload.user;
}

export async function logout(): Promise<void> {
  const csrfToken = readCookie(CSRF_COOKIE_NAME) ?? "";
  const response = await fetch("/api/session/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { [CSRF_HEADER_NAME]: csrfToken },
  });

  if (!response.ok) {
    throw new AuthError("Sign-out could not be completed.", response.status);
  }
}
