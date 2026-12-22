"use client";

import { useSyncExternalStore, type ReactNode } from "react";

import { Header, type HeaderNotifications } from "@/components/header";
import { Sidebar } from "@/components/sidebar";
import { useDisclosure } from "@/hooks/use-disclosure";
import type { CurrentUser } from "@/types";

interface DashboardShellProps {
  user: CurrentUser;
  notifications?: HeaderNotifications;
  /** AI rules awaiting approval, shown as the Rule Approvals sidebar badge. */
  pendingRules?: number;
  children: ReactNode;
}

const COLLAPSED_KEY = "air-sidebar-collapsed";

function subscribeCollapsed(callback: () => void): () => void {
  window.addEventListener("storage", callback);
  return () => window.removeEventListener("storage", callback);
}

function getCollapsedSnapshot(): boolean {
  try {
    return window.localStorage.getItem(COLLAPSED_KEY) === "true";
  } catch {
    return false;
  }
}

function getServerCollapsedSnapshot(): boolean {
  return false;
}

export function DashboardShell({ user, notifications, pendingRules, children }: DashboardShellProps) {
  const navigation = useDisclosure();
  const collapsed = useSyncExternalStore(
    subscribeCollapsed,
    getCollapsedSnapshot,
    getServerCollapsedSnapshot,
  );

  function toggleCollapsed() {
    try {
      window.localStorage.setItem(COLLAPSED_KEY, String(!collapsed));
    } catch {
      // Persisting is best-effort only.
    }
    window.dispatchEvent(new StorageEvent("storage", { key: COLLAPSED_KEY }));
  }

  return (
    <div className={`min-h-screen transition-[padding] duration-200 ${collapsed ? "lg:pl-[68px]" : "lg:pl-[248px]"}`}>
      <Sidebar
        user={user}
        open={navigation.isOpen}
        onClose={navigation.close}
        collapsed={collapsed}
        onToggleCollapse={toggleCollapsed}
        pendingRules={pendingRules}
      />

      <div className="flex min-h-screen flex-col">
        <Header user={user} onOpenNavigation={navigation.open} notifications={notifications} />
        <main className="min-w-0 flex-1 px-4 py-5 sm:px-6 lg:px-6">
          <div className="mx-auto w-full max-w-[1480px]">{children}</div>
        </main>
        <footer className="border-t border-soc-line px-4 py-4 sm:px-6">
          <div className="mx-auto flex w-full max-w-[1480px] flex-col gap-1 text-[11px] text-soc-faint sm:flex-row sm:items-center sm:justify-between">
            <span>Adapt Shield · Security Operations Center</span>
            <span>Authenticated control plane</span>
          </div>
        </footer>
      </div>
    </div>
  );
}
