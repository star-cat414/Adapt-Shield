import type { NextRequest } from "next/server";

import { proxyNotifications } from "@/lib/notification-proxy";

export async function GET(request: NextRequest) {
  return proxyNotifications(request, []);
}
