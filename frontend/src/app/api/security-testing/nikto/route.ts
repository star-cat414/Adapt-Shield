import type { NextRequest } from "next/server";

import { proxySecurityTest } from "@/lib/security-test-proxy";

export async function POST(request: NextRequest) {
  return proxySecurityTest(request, "nikto");
}
