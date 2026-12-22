/**
 * Shared timestamp formatting for dashboard pages (UTC, en-GB).
 * Extracted from per-page copies so every page renders dates identically.
 */

export interface FormatTimestampOptions {
  /** Include seconds in the output (default false). */
  second?: boolean;
  /** Include the year (default false). */
  year?: boolean;
  /** Use dateStyle/timeStyle ("14 Dec 2026, 04:39:11") instead of fields. */
  long?: boolean;
}

export function formatTimestamp(
  value: string | null | undefined,
  options: FormatTimestampOptions = {},
): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  if (options.long) {
    return new Intl.DateTimeFormat("en-GB", {
      dateStyle: "short",
      timeStyle: "medium",
      timeZone: "UTC",
    }).format(date);
  }
  return new Intl.DateTimeFormat("en-GB", {
    day: "2-digit",
    month: "short",
    ...(options.year ? { year: "numeric" as const } : {}),
    hour: "2-digit",
    minute: "2-digit",
    ...(options.second ? { second: "2-digit" as const } : {}),
    timeZone: "UTC",
  }).format(date);
}

/** Long-form variant ("14 Dec 2026, 04:39:11 UTC") used by list pages. */
export function formatTimestampLong(
  value: string | null | undefined,
): string {
  return formatTimestamp(value, { long: true });
}
