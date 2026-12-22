/** ISO timestamp `hours` before now (server-side query windows). */
export function isoHoursAgo(hours: number): string {
  return new Date(Date.now() - hours * 3_600_000).toISOString();
}
