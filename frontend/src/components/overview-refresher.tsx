"use client";

import { useRouter } from "next/navigation";
import { useCallback, useRef } from "react";

import { useRealtimeEvents } from "@/lib/realtime-client";

/** Refreshes server-rendered overview data when a security event arrives
 *  over the shared WebSocket (throttled to one refresh per 2 seconds). */
export function OverviewRefresher() {
  const router = useRouter();
  const lastRefresh = useRef(0);

  const onMessage = useCallback(() => {
    const now = Date.now();
    if (now - lastRefresh.current < 2000) return;
    lastRefresh.current = now;
    router.refresh();
  }, [router]);

  useRealtimeEvents(onMessage);
  return null;
}
