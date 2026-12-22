import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type { ReportHistoryListResponse, ReportsOverview } from "@/types";

const READ_TIMEOUT_MS = 30_000;

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") {
      search.set(key, String(value));
    }
  }
  const serialized = search.toString();
  return serialized ? `?${serialized}` : "";
}

export interface ReportsOverviewParams {
  range_hours?: number;
  start_time?: string;
  end_time?: string;
  severity?: string;
  category?: string;
}

export async function getReportsOverview(
  params: ReportsOverviewParams = {},
): Promise<ReportsOverview | null> {
  try {
    return await fetchAsCurrentUser<ReportsOverview>(
      `/api/reports/overview${query({
        range_hours: params.range_hours,
        start_time: params.start_time,
        end_time: params.end_time,
        severity: params.severity,
        category: params.category,
      })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function listReportHistory(params: {
  report_type?: string;
  export_format?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<ReportHistoryListResponse | null> {
  try {
    return await fetchAsCurrentUser<ReportHistoryListResponse>(
      `/api/reports/history${query({
        report_type: params.report_type,
        export_format: params.export_format,
        page: params.page,
        page_size: params.page_size,
      })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
