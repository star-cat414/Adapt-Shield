import type { NextRequest } from "next/server";

import { proxyIncidentMutation } from "@/lib/incident-proxy";

export async function POST(request: NextRequest) {
  return proxyIncidentMutation(request, []);
}
