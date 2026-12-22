import type { NextRequest } from "next/server";

import { proxyNotificationPreferences } from "@/lib/notification-proxy";

export async function GET(request: NextRequest) {
  return proxyNotificationPreferences(request);
}

export async function PUT(request: NextRequest) {
  return proxyNotificationPreferences(request);
}
