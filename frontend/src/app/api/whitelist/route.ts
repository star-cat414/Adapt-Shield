import type { NextRequest } from "next/server";

import { proxyWhitelistMutation } from "@/lib/whitelist-proxy";

export async function POST(request: NextRequest) {
  return proxyWhitelistMutation(request, []);
}
