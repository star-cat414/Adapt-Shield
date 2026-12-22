import type { NextRequest } from "next/server";

import { proxyPolicyMutation } from "@/lib/policy-proxy";

interface RouteContext {
  params: Promise<{ path: string[] }>;
}

export async function PUT(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyPolicyMutation(request, path);
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyPolicyMutation(request, path);
}

export async function POST(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyPolicyMutation(request, path);
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyPolicyMutation(request, path);
}
