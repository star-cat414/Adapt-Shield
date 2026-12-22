import type { NotificationItem } from "@/types";

/**
 * Map a notification to an authorized detail page. Navigation only — opening
 * a notification never executes a response/firewall action. Unknown/unsafe
 * related ids fall back to the notification center itself.
 */
export function notificationHref(item: NotificationItem): string {
  const id = item.related_entity_id ?? "";
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (item.related_entity_type === "alert" && uuidPattern.test(id)) {
    return `/alerts?alert=${id}`;
  }
  if (item.related_entity_type === "incident" && uuidPattern.test(id)) {
    return `/incidents/${id}`;
  }
  if (item.related_entity_type === "response_action") {
    return "/response-history";
  }
  if (item.related_entity_type === "blocked_ip") {
    return "/firewall";
  }
  if (item.related_entity_type === "system_component") {
    return "/system-health";
  }
  return "/notifications";
}
