"use client";

import { useEffect, useRef, useState } from "react";

export type RealtimeConnectionState =
  | "connecting"
  | "live"
  | "reconnecting"
  | "offline"
  | "error";

export interface RealtimeAlertMessage {
  type: "security_event";
  channel: "network" | "web" | "alerts" | "health" | string;
  id: string;
  rule_id: string;
  rule_description: string;
  source_type: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  protocol: string | null;
  http_method: string | null;
  http_status_code: number | null;
  request_path: string | null;
  event_type: string | null;
  alert_category: string | null;
  decoder_name: string | null;
  agent_name: string | null;
  status: string | null;
  severity_level: number;
  timestamp: string | null;
}

export interface RealtimeLatencyMessage {
  type: "latency_measurement";
  channel: "health";
  target_key: string;
  target: string;
  probe_type: string;
  available: boolean;
  response_ms: number | null;
  avg_ms: number | null;
  packet_loss_pct: number | null;
  http_status_code: number | null;
  ttfb_ms: number | null;
  status: string;
  error: string | null;
  measured_at: string;
}

export type RealtimeMessage = RealtimeAlertMessage | RealtimeLatencyMessage | Record<string, unknown>;

/** Observable connection diagnostics for the infrastructure status cards. */
export interface RealtimeConnectionStats {
  state: RealtimeConnectionState;
  reconnectCount: number;
  lastConnectedAt: string | null;
  lastHeartbeatAt: string | null;
  lastError: string | null;
}

type Listener = (message: RealtimeMessage) => void;

const listeners = new Set<Listener>();
type StatsListener = (stats: RealtimeConnectionStats) => void;
const statsListeners = new Set<StatsListener>();
let socket: WebSocket | null = null;
let retryTimer: number | null = null;
let heartbeatTimer: number | null = null;
let backoff = 1000;
let started = false;
let everConnected = false;
let currentState: RealtimeConnectionState = "connecting";
const stats: RealtimeConnectionStats = {
  state: "connecting",
  reconnectCount: 0,
  lastConnectedAt: null,
  lastHeartbeatAt: null,
  lastError: null,
};

function notifyStatsListeners() {
  const snapshot = { ...stats };
  for (const listener of statsListeners) {
    listener(snapshot);
  }
}

function notifyStateListeners(state: RealtimeConnectionState) {
  currentState = state;
  stats.state = state;
  for (const listener of listeners) {
    listener({ type: "connection_state", state } as RealtimeMessage);
  }
  notifyStatsListeners();
}

/**
 * The browser needs a WebSocket origin that shares the session-cookie host.
 * NEXT_PUBLIC_WS_URL may point at a public reverse proxy; NEXT_PUBLIC_API_URL
 * is accepted as a fallback. A server-only loopback API URL (the local default
 * for the BFF) is ignored here: using it from a `localhost` or LAN browser
 * would drop the HttpOnly cookie and make the socket fail authentication.
 *
 * Next.js Route Handlers cannot upgrade WebSockets, so `next start` must not
 * be treated as a WebSocket server. In the local lab the FastAPI port is 8000
 * on the same host as Next.js.
 */
function socketEndpoint(): string {
  const browserHost = window.location.hostname.toLowerCase();
  const browserIsLoopback = ["localhost", "127.0.0.1", "::1"].includes(browserHost);
  const configured =
    process.env.NEXT_PUBLIC_WS_URL?.trim() || process.env.NEXT_PUBLIC_API_URL?.trim();
  if (configured) {
    try {
      const url = new URL(configured, window.location.origin);
      const targetHost = url.hostname.toLowerCase();
      const targetIsLoopback = ["localhost", "127.0.0.1", "::1"].includes(targetHost);
      if (!targetIsLoopback || (browserIsLoopback && targetHost === browserHost)) {
        url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
        url.pathname = `${url.pathname.replace(/\/+$/, "")}/ws/security-events`;
        url.search = "";
        url.hash = "";
        return url.toString();
      }
    } catch {
      // Fall through to the same-host lab/reverse-proxy case.
    }
  }

  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  // Next.js dev/start ports map to the FastAPI control plane in this lab.
  // Any loopback port (3000/3001/3100/...) therefore uses the backend's
  // WebSocket port on the same host; Next.js itself cannot accept upgrades.
  if (
    browserIsLoopback ||
    ["3000", "3001", "3100", "8080"].includes(window.location.port)
  ) {
    return `${protocol}//${browserHost}:8000/ws/security-events`;
  }
  return `${protocol}//${window.location.host}/ws/security-events`;
}

function startHeartbeat() {
  if (heartbeatTimer !== null) return;
  heartbeatTimer = window.setInterval(() => {
    try {
      if (socket?.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ ping: true }));
      }
    } catch {
      // Socket closing; onclose drives reconnection.
    }
  }, 20_000);
}

function stopHeartbeat() {
  if (heartbeatTimer !== null) {
    window.clearInterval(heartbeatTimer);
    heartbeatTimer = null;
  }
}

function connect() {
  if (typeof window === "undefined") return;
  socket = new WebSocket(socketEndpoint());
  socket.onopen = () => {
    if (everConnected) {
      stats.reconnectCount += 1;
    }
    everConnected = true;
    stats.lastConnectedAt = new Date().toISOString();
    stats.lastHeartbeatAt = stats.lastConnectedAt;
    stats.lastError = null;
    backoff = 1000;
    startHeartbeat();
    notifyStateListeners("live");
  };
  socket.onmessage = (event) => {
    try {
      const parsed = JSON.parse(String(event.data)) as RealtimeMessage;
      stats.lastHeartbeatAt = new Date().toISOString();
      notifyStatsListeners();
      for (const listener of listeners) listener(parsed);
    } catch {
      // Ignore malformed frames; the socket remains usable.
    }
  };
  socket.onerror = () => {
    stats.lastError = "WebSocket transport error";
    notifyStatsListeners();
    try {
      socket?.close();
    } catch {
      // Already closing.
    }
  };
  socket.onclose = (event) => {
    stopHeartbeat();
    socket = null;
    if (listeners.size === 0 && statsListeners.size === 0) return;
    if (event.code === 4401) {
      // Server rejected authentication: retrying with the same cookie would
      // loop forever, so surface an error state until the user signs in again.
      stats.lastError = "Authentication rejected by server (4401). Sign in again.";
      notifyStateListeners("error");
      return;
    }
    stats.lastError = `Connection closed (${event.code || "network error"})`;
    notifyStateListeners("reconnecting");
    retryTimer = window.setTimeout(() => {
      backoff = Math.min(backoff * 2, 30000);
      connect();
    }, backoff);
  };
}

function ensureStarted() {
  if (started) {
    // Replay the current state to the new subscriber: a component mounting
    // after the shared socket is already live would otherwise stay stuck at
    // "connecting" forever, because onopen fired before it subscribed.
    notifyStateListeners(currentState);
    return;
  }
  started = true;
  notifyStateListeners("connecting");
  connect();
}

function stopIfIdle() {
  if (listeners.size > 0 || statsListeners.size > 0) return;
  started = false;
  everConnected = false;
  currentState = "connecting";
  stats.state = "connecting";
  stats.reconnectCount = 0;
  stats.lastConnectedAt = null;
  stats.lastHeartbeatAt = null;
  stats.lastError = null;
  stopHeartbeat();
  if (retryTimer !== null) {
    window.clearTimeout(retryTimer);
    retryTimer = null;
  }
  try {
    socket?.close();
  } catch {
    // Already closed.
  }
  socket = null;
}

/** Subscribe to the dashboard's single security-event WebSocket. */
export function useRealtimeEvents(onMessage: (message: RealtimeMessage) => void) {
  const [state, setState] = useState<RealtimeConnectionState>("connecting");
  const handlerRef = useRef(onMessage);

  useEffect(() => {
    handlerRef.current = onMessage;
  }, [onMessage]);

  useEffect(() => {
    let cancelled = false;
    const listener: Listener = (message) => {
      if (message.type === "connection_state") {
        const next = (message as { state?: RealtimeConnectionState }).state;
        if (next && !cancelled) setState(next);
        return;
      }
      handlerRef.current(message);
    };
    listeners.add(listener);
    ensureStarted();
    return () => {
      cancelled = true;
      listeners.delete(listener);
      stopIfIdle();
    };
  }, []);

  return state;
}

/** Subscribe to connection diagnostics without receiving event payloads. */
export function useRealtimeConnectionStats(): RealtimeConnectionStats {
  const [snapshot, setSnapshot] = useState<RealtimeConnectionStats>({
    state: "connecting",
    reconnectCount: 0,
    lastConnectedAt: null,
    lastHeartbeatAt: null,
    lastError: null,
  });

  useEffect(() => {
    let cancelled = false;
    const listener: StatsListener = (next) => {
      if (!cancelled) setSnapshot(next);
    };
    statsListeners.add(listener);
    ensureStarted();
    return () => {
      cancelled = true;
      statsListeners.delete(listener);
      stopIfIdle();
    };
  }, []);

  return snapshot;
}
