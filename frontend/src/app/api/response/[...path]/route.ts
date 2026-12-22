import type { NextRequest } from "next/server";

import { proxyResponseMutation } from "@/lib/response-proxy";

interface RouteContext {
  params: Promise<{ path: string[] }>;
}

export async function POST(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyResponseMutation(request, path);
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyResponseMutation(request, path);
}
