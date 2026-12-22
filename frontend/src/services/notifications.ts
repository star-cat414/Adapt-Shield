import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type {
  NotificationListResponse,
  NotificationPreferences,
  TelegramStatus,
} from "@/types";

const READ_TIMEOUT_MS = 30_000;

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") {
      search.set(key, String(value));
    }
  }
  const serialized = search.toString();
  return serialized ? `?${serialized}` : "";
}

export async function listMyNotifications(params: {
  category?: string;
  read_status?: string;
  severity?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<NotificationListResponse | null> {
  try {
    return await fetchAsCurrentUser<NotificationListResponse>(
      `/api/notifications${query(params)}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getNotificationPreferences(): Promise<NotificationPreferences | null> {
  try {
    return await fetchAsCurrentUser<NotificationPreferences>(
      "/api/notification-preferences",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getTelegramStatus(): Promise<TelegramStatus | null> {
  try {
    return await fetchAsCurrentUser<TelegramStatus>(
      "/api/notifications/telegram/status",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
