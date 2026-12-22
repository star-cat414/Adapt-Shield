import "server-only";

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
const REQUEST_TIMEOUT_MS = 10_000;

/**
 * Single source of truth for the FastAPI base URL.
 *
 * Precedence: NEXT_PUBLIC_API_URL (preferred, e.g. Vercel env) ->
 * AIR_API_BASE_URL (legacy alias, still supported) -> local default.
 *
 * Architecture note: this module is `server-only` and every caller is a
 * Next.js server component or BFF route, so the URL is only ever used for
 * server-to-server requests — the browser never calls FastAPI directly.
 * The URL itself is not a secret (it is the public tunnel/hostname), but
 * all credentials stay in the backend environment.
 */
export function getApiBaseUrl(): string {
  const configured =
    process.env.NEXT_PUBLIC_API_URL ??
    process.env.AIR_API_BASE_URL ??
    DEFAULT_API_BASE_URL;
  return configured.trim().replace(/\/+$/, "");
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export function buildApiUrl(path: string): string {
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${getApiBaseUrl()}${normalizedPath}`;
}

/**
 * Server-side REST client. Infrastructure credentials stay in FastAPI; this
 * client only knows the control-plane base URL from getApiBaseUrl().
 */
export async function fetchFromApi<T>(
  path: string,
  init?: RequestInit,
  timeoutMs: number = REQUEST_TIMEOUT_MS,
): Promise<T> {
  let response: Response;

  try {
    response = await fetch(buildApiUrl(path), {
      ...init,
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...init?.headers,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    throw new ApiError("The control-plane API could not be reached.");
  }

  if (!response.ok) {
    throw new ApiError("The control-plane API returned an error.", response.status);
  }

  return (await response.json()) as T;
}
