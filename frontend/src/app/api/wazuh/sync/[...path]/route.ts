import type { NextRequest } from "next/server";

import { proxyWazuhSyncControl } from "@/lib/wazuh-sync-proxy";

interface RouteContext {
  params: Promise<{ path: string[] }>;
}

export async function POST(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyWazuhSyncControl(request, path);
}
