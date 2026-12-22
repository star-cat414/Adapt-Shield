import {
  BellRing,
  Crosshair,
  FileCode2,
  LayoutDashboard,
  ScrollText,
  Settings,
  ShieldCheck,
  type LucideIcon,
} from "lucide-react";

import type { NavigationItem } from "@/types";

export interface NavItem extends NavigationItem {
  icon: LucideIcon;
  /** UI hint only. FastAPI still enforces every permission. */
  requiredPermissions?: string[];
  /** Legacy specialist routes consolidated under this section (still reachable
   *  by URL; they highlight the owning section and title the header). */
  aliases?: string[];
}

export interface NavSection {
  label: string;
  items: NavItem[];
}

/**
 * Adapt Shield navigation, grouped as:
 * MONITORING (Overview · Alerts · Entities) ·
 * RESPONSE (Rule Approvals) ·
 * OPERATIONS (Wazuh · Audit Logs · System, pinned at the bottom).
 * Telegram is deliberately NOT a sidebar destination: it stays linked
 * from Advanced configuration on /system (listed here only as an alias
 * so the header titles that page). Specialist pages keep their URLs and
 * highlight the section they were consolidated into.
 */
export const navigationSections: NavSection[] = [
  {
    label: "Monitoring",
    items: [
      {
        label: "Overview",
        href: "/overview",
        description: "Overview",
        icon: LayoutDashboard,
        requiredPermissions: ["alerts:read"],
      },
      {
        label: "Alerts",
        href: "/alerts",
        description: "Alerts",
        icon: BellRing,
        requiredPermissions: ["alerts:read"],
        aliases: ["/incidents", "/network", "/web-security", "/security-testing"],
      },
      {
        label: "Entities",
        href: "/entities",
        description: "Entities",
        icon: Crosshair,
        requiredPermissions: ["incidents:read"],
        aliases: [
          "/ip-investigation",
          "/threat-intel",
          "/firewall",
          "/whitelist",
          "/response",
          "/response-history",
        ],
      },
    ],
  },
  {
    label: "Response",
    items: [
      {
        label: "Rule Approvals",
        href: "/rule-approvals",
        description: "Rule Approvals",
        icon: FileCode2,
        requiredPermissions: ["alerts:read"],
        aliases: ["/ai-recommendations", "/rules", "/adaptive-detection"],
      },
    ],
  },
  {
    label: "Operations",
    items: [
      {
        label: "Wazuh",
        href: "/wazuh",
        description: "Wazuh",
        icon: ShieldCheck,
        requiredPermissions: ["wazuh:read"],
      },
      {
        label: "Audit Logs",
        href: "/audit-logs",
        description: "Audit Logs",
        icon: ScrollText,
        requiredPermissions: ["audit:read"],
      },
      {
        label: "System",
        href: "/system",
        description: "System",
        icon: Settings,
        requiredPermissions: ["system:health"],
        aliases: [
          "/system-health",
          "/settings",
          "/tools",
          "/telegram",
          "/reports",
          "/notifications",
        ],
      },
    ],
  },
];

export const navigationItems: NavItem[] = navigationSections.flatMap(
  (section) => section.items,
);

export function findNavigationItem(pathname: string): NavItem | undefined {
  return navigationItems.find(
    (item) =>
      pathname === item.href ||
      pathname.startsWith(`${item.href}/`) ||
      item.aliases?.some((alias) => pathname === alias || pathname.startsWith(`${alias}/`)),
  );
}

export function canSeeNavigationItem(
  item: NavItem,
  permissions: readonly string[],
): boolean {
  if (!item.requiredPermissions?.length) {
    return true;
  }
  return item.requiredPermissions.every((permission) =>
    permissions.includes(permission),
  );
}
