import type { NextRequest } from "next/server";

import { proxyPolicyMutation } from "@/lib/policy-proxy";

export async function POST(request: NextRequest) {
  return proxyPolicyMutation(request, []);
}
