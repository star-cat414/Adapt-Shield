import type { NextRequest } from "next/server";

import { proxyIncidentMutation } from "@/lib/incident-proxy";

interface RouteContext {
  params: Promise<{ path: string[] }>;
}

export async function PUT(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyIncidentMutation(request, path);
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyIncidentMutation(request, path);
}

export async function POST(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyIncidentMutation(request, path);
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  const { path } = await context.params;
  return proxyIncidentMutation(request, path);
}
