import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { BellRing } from "lucide-react";

import { SeverityBadge } from "@/components/badges";
import {
  DeleteNotificationButton,
  MarkAllReadButton,
  MarkReadButton,
} from "@/components/notification-panels";
import { notificationHref } from "@/lib/notification-links";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/state-panels";
import { requireUser } from "@/lib/auth";
import { listMyNotifications } from "@/services/notifications";

export const metadata: Metadata = {
  title: "Notifications",
};

type SearchParams = Record<string, string | string[] | undefined>;

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";



async function NotificationsList({ params }: { params: SearchParams }) {
  const category = singleSearchParam(params, "category");
  const readStatus = singleSearchParam(params, "read_status") ?? "all";
  const severity = singleSearchParam(params, "severity");
  const page = Math.max(1, Number.parseInt(singleSearchParam(params, "page") ?? "1", 10) || 1);
  const pageSize = 20;

  const data = await listMyNotifications({
    category,
    read_status: readStatus,
    severity,
    page,
    page_size: pageSize,
  });

  if (!data) {
    return (
      <ErrorState
        title="Notifications are unavailable"
        message="Your notifications could not be loaded from the control plane. Alert ingestion and response processing are unaffected."
      />
    );
  }

  const filterQuery = (targetPage: number) => {
    const search = new URLSearchParams();
    if (category) search.set("category", category);
    if (readStatus !== "all") search.set("read_status", readStatus);
    if (severity) search.set("severity", severity);
    search.set("page", String(targetPage));
    return `/notifications?${search.toString()}`;
  };

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <p className="font-mono text-[10px] uppercase tracking-[0.12em] text-soc-faint">
          {data.unread_count} unread · {data.total} total
        </p>
        <span className="ml-auto">
          <MarkAllReadButton />
        </span>
      </div>

      <section className="soc-panel overflow-hidden" aria-labelledby="notifications-list-title">
        <h3 id="notifications-list-title" className="sr-only">Your notifications</h3>
        {data.items.length === 0 ? (
          <EmptyState
            title="No notifications match these filters"
            message="Critical and high alerts, incident changes, response outcomes and verified integration failures will appear here."
          />
        ) : (
          <ul className="divide-y divide-soc-line/70">
            {data.items.map((item) => (
              <li key={item.id} className={`flex flex-wrap items-start gap-3 px-4 py-3 ${item.is_read ? "" : "bg-soc-accent/[0.04]"}`}>
                <span className={`mt-1.5 size-2 shrink-0 rounded-full ${item.is_read ? "bg-soc-line" : "bg-soc-accent"}`} aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link href={notificationHref(item)} className="text-sm font-medium text-soc-text hover:text-soc-accent">
                      {item.title}
                    </Link>
                    <SeverityBadge severity={item.severity} />
                    <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-soc-faint">
                      {item.category} · {item.event_type}
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-5 text-soc-muted">{item.description}</p>
                  <p className="mt-1 font-mono text-[10px] text-soc-faint">
                    {formatTimestamp(item.created_at)} UTC
                    {item.read_at ? ` · read ${formatTimestamp(item.read_at)}` : " · unread"}
                  </p>
                </div>
                <span className="flex gap-2">
                  {!item.is_read ? <MarkReadButton id={item.id} /> : null}
                  <DeleteNotificationButton id={item.id} />
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {data.pages > 1 ? (
        <nav className="mt-4 flex items-center gap-2" aria-label="Notification pages">
          {page > 1 ? (
            <Link href={filterQuery(page - 1)} className="rounded-lg border border-soc-line px-3 py-1.5 text-xs text-soc-muted hover:text-soc-text">← Previous</Link>
          ) : null}
          <span className="text-xs text-soc-faint">Page {page} of {data.pages}</span>
          {page < data.pages ? (
            <Link href={filterQuery(page + 1)} className="rounded-lg border border-soc-line px-3 py-1.5 text-xs text-soc-muted hover:text-soc-text">Next →</Link>
          ) : null}
        </nav>
      ) : null}
    </>
  );
}

export default async function NotificationsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requireUser();
  const params = await searchParams;
  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Notification Center"
        description="Your security notifications. Clicking one only opens the related page."
        badge="Per-user inbox"
      />
      <section className="soc-panel mb-5 p-4" aria-labelledby="notification-filters-title">
        <div className="flex items-center gap-2">
          <BellRing className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="notification-filters-title" className="text-sm font-semibold text-soc-text">Filters</h3>
        </div>
        <form method="get" action="/notifications" className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <label htmlFor="category" className={labelClass}>Category</label>
            <select id="category" name="category" defaultValue={singleSearchParam(params, "category") ?? ""} className={inputClass}>
              <option value="">All categories</option>
              <option value="alert">Alerts</option>
              <option value="incident">Incidents</option>
              <option value="response">Automated response</option>
              <option value="system">System health</option>
            </select>
          </div>
          <div>
            <label htmlFor="read_status" className={labelClass}>Read status</label>
            <select id="read_status" name="read_status" defaultValue={singleSearchParam(params, "read_status") ?? "all"} className={inputClass}>
              <option value="all">All</option>
              <option value="unread">Unread</option>
              <option value="read">Read</option>
            </select>
          </div>
          <div>
            <label htmlFor="severity" className={labelClass}>Severity</label>
            <select id="severity" name="severity" defaultValue={singleSearchParam(params, "severity") ?? ""} className={inputClass}>
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
          </div>
          <div className="flex items-end">
            <button type="submit" className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/15">Apply filters</button>
          </div>
        </form>
      </section>
      <Suspense fallback={<TableSkeleton rows={6} />}>
        <NotificationsList params={params} />
      </Suspense>
    </>
  );
}
