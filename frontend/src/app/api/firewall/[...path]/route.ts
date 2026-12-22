import type { NextRequest } from "next/server";

import { proxyFirewallMutation } from "@/lib/firewall-proxy";

interface RouteContext {
  params: Promise<{ path: string[] }>;
}

export async function POST(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyFirewallMutation(request, path);
}
