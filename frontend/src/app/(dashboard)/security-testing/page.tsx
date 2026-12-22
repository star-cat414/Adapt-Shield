import type { Metadata } from "next";
import { Suspense } from "react";

import { PageHeader } from "@/components/page-header";
import { SecurityTestingClient } from "@/components/security-testing-client";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import { requirePermission } from "@/lib/auth";
import { listScanJobs } from "@/services/security-testing";

export const metadata: Metadata = {
  title: "Security Testing",
};

async function TestingDashboard({ schoolHost }: { schoolHost: string }) {
  const jobs = await listScanJobs({ page: 1, page_size: 50 });
  if (!jobs) {
    return (
      <ErrorState
        title="Test history is unavailable"
        message="The control-plane API could not be reached. Scan execution happens on the Kali lab VM over key-verified SSH and is recorded in PostgreSQL."
      />
    );
  }
  return (
    <SecurityTestingClient
      initialJobs={jobs.items}
      canRun
      schoolUrl={`http://${schoolHost}/`}
    />
  );
}

export default async function SecurityTestingPage() {
  const user = await requirePermission("alerts:read");
  const canRun = user.permissions.includes("system:settings");
  const schoolHost = process.env.NEXT_PUBLIC_SCHOOL_HOST ?? "192.168.1.8";

  return (
    <>
      <PageHeader
        eyebrow="Authorized testing"
        title="Security Testing Center"
        description="Controlled Ping, Nmap, Nikto and Hydra tests against approved lab targets from Kali."
        badge={canRun ? "Admin execution" : "Read-only"}
      />
      <Suspense fallback={<TableSkeleton rows={8} />}>
        <TestingDashboard schoolHost={schoolHost} />
      </Suspense>
      <p className="mt-4 text-[11px] leading-5 text-soc-faint">
        Targets are allow-list validated on the backend and the runner. Scans execute on Kali through a
        forced-command SSH runner (no shell), each run is audit-logged with the analyst and configuration,
        and results persist in PostgreSQL.
      </p>
    </>
  );
}
