import type { NextRequest } from "next/server";

import { proxyWhitelistMutation } from "@/lib/whitelist-proxy";

interface RouteContext {
  params: Promise<{ path: string[] }>;
}

export async function POST(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyWhitelistMutation(request, path);
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyWhitelistMutation(request, path);
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyWhitelistMutation(request, path);
}
