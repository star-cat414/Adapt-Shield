/**
 * Browser-safe session constants. Only cookie names live here; tokens and
 * signing secrets are never imported into client components.
 */
export const SESSION_COOKIE_NAME = "air_session";
export const CSRF_COOKIE_NAME = "air_csrf";
export const CSRF_HEADER_NAME = "X-CSRF-Token";
