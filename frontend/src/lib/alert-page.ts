/**
 * Shared helpers for the alert-derived dashboard pages (Network, Web
 * Security). Extracted from per-page copies so behavior stays identical.
 */

import type { StoredAlertSummary } from "@/types";

export type SearchParams = Record<string, string | string[] | undefined>;

/** Shared time-range filter options (15m / 1h / 24h / 7d). */
export const RANGE_OPTIONS = [
  { value: "15m", label: "Last 15 minutes", hours: 0.25 },
  { value: "1h", label: "Last 1 hour", hours: 1 },
  { value: "24h", label: "Last 24 hours", hours: 24 },
  { value: "7d", label: "Last 7 days", hours: 168 },
  { value: "30d", label: "Last 30 days", hours: 720 },
  { value: "all", label: "All time", hours: 8760 },
] as const;

export function singleSearchParam(
  params: SearchParams,
  key: string,
): string | undefined {
  const value = params[key];
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
}

export function topCounts(
  items: StoredAlertSummary[],
  pick: (item: StoredAlertSummary) => string | null,
  limit = 8,
): Array<{ category: string; count: number }> {
  const counts = new Map<string, number>();
  for (const item of items) {
    const key = pick(item);
    if (key) counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}
