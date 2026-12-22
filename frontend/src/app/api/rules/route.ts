import type { NextRequest } from "next/server";

import { proxyAiMutation } from "@/lib/ai-proxy";

export async function POST(request: NextRequest) {
  return proxyAiMutation(request, [], "rules");
}
