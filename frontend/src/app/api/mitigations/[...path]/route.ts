import type { NextRequest } from "next/server";

import { proxyMitigationMutation } from "@/lib/mitigation-proxy";

interface RouteContext {
  params: Promise<{ path: string[] }>;
}

export async function POST(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyMitigationMutation(request, path);
}
