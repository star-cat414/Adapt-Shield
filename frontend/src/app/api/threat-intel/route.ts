import type { NextRequest } from "next/server";

import { proxyThreatMutation } from "@/lib/threat-proxy";

export async function POST(request: NextRequest) {
  return proxyThreatMutation(request, []);
}
