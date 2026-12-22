"use client";

import { useRouter } from "next/navigation";
import { useCallback, useRef } from "react";

import { useRealtimeEvents, type RealtimeMessage } from "@/lib/realtime-client";

const ADAPTIVE_EVENTS = new Set([
  "pattern_discovered",
  "recommendation_generated",
  "recommendation_validated",
  "recommendation_approved",
  "recommendation_rejected",
  "recommendation_edited",
  "simulation_completed",
  "rule_deployed",
  "deployment_failed",
  "rule_enabled_changed",
  "rule_rolled_back",
]);

/** Refresh server-rendered adaptive views over the single shared socket. */
export function AdaptiveLiveRefresh() {
  const router = useRouter();
  const lastRefresh = useRef(0);

  const onMessage = useCallback(
    (message: RealtimeMessage) => {
      if (message?.type !== "adaptive_rule") return;
      const eventType = String((message as { event_type?: unknown }).event_type ?? "");
      if (!ADAPTIVE_EVENTS.has(eventType)) return;
      const now = Date.now();
      if (now - lastRefresh.current < 1000) return;
      lastRefresh.current = now;
      router.refresh();
    },
    [router],
  );

  useRealtimeEvents(onMessage);
  return null;
}
