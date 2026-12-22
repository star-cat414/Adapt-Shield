import type { NextRequest } from "next/server";

import { proxyReportExport } from "@/lib/reports-proxy";

interface RouteContext {
  params: Promise<{ path: string[] }>;
}

export async function POST(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyReportExport(request, path);
}
