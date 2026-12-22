import { Suspense, type ReactNode } from "react";

import { DashboardShell } from "@/components/dashboard-shell";
import type { HeaderNotifications } from "@/components/header";
import { requireUser } from "@/lib/auth";
import { getAiOverview } from "@/services/ai";
import { getResponseStatus, listResponseActions } from "@/services/dashboard";
import { listMyNotifications } from "@/services/notifications";

async function buildNotifications(): Promise<HeaderNotifications> {
  const [status, recent, mine] = await Promise.all([
    getResponseStatus(),
    listResponseActions({ page: 1, page_size: 5 }),
    listMyNotifications({ page: 1, page_size: 5 }),
  ]);
  return {
    pendingApprovals: status?.pending_approvals ?? 0,
    expiringSoon: status?.expiring_soon ?? 0,
    recent: (recent?.items ?? []).map((action) => ({
      id: action.id,
      label: `${action.decision_type ?? action.action_type} · ${action.target_ip ?? "no target"} · ${action.execution_status}`,
      meta: String(action.created_at).replace("T", " ").slice(0, 16),
      href: "/response-history",
    })),
    myUnread: mine?.unread_count ?? 0,
    myRecent: mine?.items ?? [],
  };
}

async function AuthenticatedShell({ children }: Readonly<{ children: ReactNode }>) {
  const user = await requireUser();
  const [notifications, aiOverview] = await Promise.all([
    buildNotifications().catch(() => undefined),
    getAiOverview().catch(() => null),
  ]);
  return (
    <DashboardShell
      user={user}
      notifications={notifications}
      pendingRules={aiOverview?.pending_review}
    >
      {children}
    </DashboardShell>
  );
}

function SessionFallback() {
  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="rounded-xl border border-soc-line bg-soc-panel/80 px-5 py-4 text-center">
        <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-soc-accent">
          Verifying session
        </p>
        <p className="mt-2 text-sm text-soc-muted">
          Contacting the control plane…
        </p>
      </div>
    </div>
  );
}

export default function DashboardLayout({
  children,
}: Readonly<{ children: ReactNode }>) {
  return (
    <Suspense fallback={<SessionFallback />}>
      <AuthenticatedShell>{children}</AuthenticatedShell>
    </Suspense>
  );
}
