"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Bell, ChevronDown, LogOut, Menu, Settings, X } from "lucide-react";

import { findNavigationItem } from "@/components/navigation";
import { ThemeToggle } from "@/components/theme-toggle";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import { notificationHref } from "@/lib/notification-links";
import { useRealtimeEvents } from "@/lib/realtime-client";
import { logout } from "@/services/auth";
import type { CurrentUser, NotificationItem } from "@/types";

export interface HeaderNotification {
  id: string;
  label: string;
  meta: string;
  href: string;
}

export interface HeaderNotifications {
  pendingApprovals: number;
  expiringSoon: number;
  recent: HeaderNotification[];
  /** The signed-in user's own persisted notifications. */
  myUnread?: number;
  myRecent?: NotificationItem[];
}

interface HeaderProps {
  user: CurrentUser;
  onOpenNavigation: () => void;
  notifications?: HeaderNotifications;
}

const ROLE_LABELS: Record<string, string> = {
  administrator: "Admin",
  analyst: "Analyst",
  operator: "Operator",
  viewer: "Viewer",
};

function initials(user: CurrentUser): string {
  const parts = user.username.split(/[._\-\s]+/).filter(Boolean);
  const value = parts.length > 1 ? `${parts[0][0]}${parts[1][0]}` : user.username.slice(0, 2);
  return value.toUpperCase();
}

/**
 * Single header status pill. Backend reachability (tracked from the
 * notifications poll, which rides the same BFF->FastAPI path as every
 * page) outranks the realtime stream state, so the badge never shows
 * "Connecting" and "Degraded" at once: API unreachable is its own clear
 * state; "Connecting" only means the stream is not up yet while the API
 * itself is reachable.
 */
function LiveHealth({ apiReachable }: { apiReachable: boolean | null }) {
  const state = useRealtimeEvents(() => undefined);
  const label =
    apiReachable === false
      ? "API unreachable"
      : state === "live"
        ? "Live"
        : state === "connecting"
          ? "Connecting"
          : state === "reconnecting"
            ? "Reconnecting"
            : state === "error"
              ? "Error"
              : "Offline";
  const tone =
    apiReachable === false
      ? "bg-soc-red"
      : state === "live"
        ? "status-pulse bg-soc-green"
        : state === "connecting" || state === "reconnecting"
          ? "bg-soc-amber"
          : "bg-soc-red";
  return (
    <Link
      href="/system"
      className="hidden items-center gap-1.5 rounded-md border border-soc-line bg-soc-panel px-2.5 py-1.5 text-xs text-soc-muted transition hover:border-soc-line-strong hover:text-soc-text md:inline-flex"
      title={`Control-plane API: ${apiReachable === false ? "unreachable" : apiReachable === null ? "checking" : "reachable"} · Realtime stream: ${state}`}
    >
      <span className={`size-1.5 rounded-full ${tone}`} aria-hidden="true" />
      {label}
    </Link>
  );
}

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

async function csrfFetch(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(path, {
    credentials: "same-origin",
    ...init,
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
      ...(init.headers ?? {}),
    },
  });
}

export function Header({ user, onOpenNavigation, notifications }: HeaderProps) {
  const pathname = usePathname();
  const router = useRouter();
  const currentItem = findNavigationItem(pathname);
  const [signingOut, setSigningOut] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [bellOpen, setBellOpen] = useState(false);
  const roleLabel = ROLE_LABELS[user.roles[0]?.name ?? ""] ?? user.roles[0]?.name ?? "Member";
  const legacyCount = (notifications?.pendingApprovals ?? 0) + (notifications?.expiringSoon ?? 0);
  const [myUnread, setMyUnread] = useState<number | null>(notifications?.myUnread ?? null);
  const [myRecent, setMyRecent] = useState<NotificationItem[]>(notifications?.myRecent ?? []);
  const [toast, setToast] = useState<NotificationItem | null>(null);
  const seenIds = useRef<Set<string>>(new Set((notifications?.myRecent ?? []).map((item) => item.id)));
  const lastUnread = useRef<number>(notifications?.myUnread ?? 0);
  const badgeCount = myUnread ?? legacyCount;
  const [apiReachable, setApiReachable] = useState<boolean | null>(null);
  const [markingAll, setMarkingAll] = useState(false);

  // Controlled polling (20s, paused while the tab is hidden): refreshes the
  // unread badge without reloading the dashboard and toasts only genuinely
  // new critical/high notifications (seen-id guarded).
  useEffect(() => {
    let cancelled = false;
    async function poll() {
      if (document.visibilityState === "hidden") return;
      try {
        const countResponse = await fetch("/api/notifications/unread-count", {
          credentials: "same-origin",
          cache: "no-store",
        });
        if (cancelled) return;
        if (!countResponse.ok) {
          setApiReachable(false);
          return;
        }
        setApiReachable(true);
        const payload = (await countResponse.json()) as { unread_count?: number };
        const count = payload.unread_count ?? 0;
        setMyUnread(count);
        if (count > lastUnread.current) {
          const listResponse = await fetch("/api/notifications?page_size=5", {
            credentials: "same-origin",
            cache: "no-store",
          });
          if (listResponse.ok && !cancelled) {
            const list = (await listResponse.json()) as { items?: NotificationItem[] };
            const items = list.items ?? [];
            setMyRecent(items);
            const fresh = items.find(
              (item) =>
                !seenIds.current.has(item.id) &&
                (item.severity === "critical" || item.severity === "high"),
            );
            for (const item of items) seenIds.current.add(item.id);
            if (fresh) setToast(fresh);
          }
        } else {
          lastUnread.current = count;
        }
        if (!cancelled && count > lastUnread.current) lastUnread.current = count;
      } catch {
        // Backend temporarily unreachable: surface it in the header pill
        // (instead of a stale stream state) and retry on the next poll.
        if (!cancelled) setApiReachable(false);
      }
    }
    void poll();
    const timer = window.setInterval(() => void poll(), 20_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 10_000);
    return () => window.clearTimeout(timer);
  }, [toast]);

  async function handleSignOut() {
    setSigningOut(true);
    try {
      await logout();
    } catch {
      // Clear the local route even if the API cannot be reached.
    } finally {
      router.replace("/login");
      router.refresh();
      setSigningOut(false);
    }
  }

  async function handleMarkAllRead() {
    if (markingAll) return;
    setMarkingAll(true);
    try {
      const response = await csrfFetch("/api/notifications/read-all", {
        method: "POST",
        body: "{}",
      });
      if (!response.ok) return;
      setMyUnread(0);
      lastUnread.current = 0;
      setMyRecent((prev) => prev.map((item) => ({ ...item, is_read: true })));
      const listResponse = await fetch("/api/notifications?page_size=5", {
        credentials: "same-origin",
        cache: "no-store",
      });
      if (listResponse.ok) {
        const list = (await listResponse.json()) as { items?: NotificationItem[] };
        const items = list.items ?? [];
        setMyRecent(items);
        for (const item of items) seenIds.current.add(item.id);
      }
    } catch {
      // The badge reconciles on the next poll; nothing else to surface.
    } finally {
      setMarkingAll(false);
    }
  }

  return (
    <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-soc-line bg-soc-panel/90 px-4 backdrop-blur sm:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenNavigation}
          className="rounded-md border border-soc-line bg-soc-panel p-2 text-soc-muted transition hover:text-soc-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-soc-accent lg:hidden"
          aria-label="Open navigation"
        >
          <Menu className="size-5" aria-hidden="true" />
        </button>
        <h1 className="truncate text-sm font-semibold text-soc-text">
          {currentItem?.label ?? "Security Operations"}
        </h1>
      </div>

      <div className="flex shrink-0 items-center gap-3">
        <LiveHealth apiReachable={apiReachable} />
        <ThemeToggle />

        <div
          className="relative"
          onBlur={(event) => {
            if (!event.currentTarget.contains(event.relatedTarget as Node)) {
              setBellOpen(false);
            }
          }}
        >
          <button
            type="button"
            onClick={() => setBellOpen((open) => !open)}
            aria-label={`Notifications${badgeCount ? ` (${badgeCount} unread)` : ""}`}
            aria-expanded={bellOpen}
            className="relative flex size-9 items-center justify-center rounded-md border border-soc-line bg-soc-panel text-soc-muted transition hover:text-soc-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-soc-accent"
          >
            <Bell className="size-4" aria-hidden="true" />
            {badgeCount > 0 ? (
              <span className="absolute -right-1 -top-1 flex min-w-4 items-center justify-center rounded-full bg-soc-red px-1 font-mono text-[8px] font-bold text-white">
                {badgeCount}
              </span>
            ) : null}
          </button>
          {bellOpen ? (
            <div className="soc-panel absolute right-0 top-full z-50 mt-2 w-80 max-w-[calc(100vw-2rem)] p-2 shadow-xl">
              <div className="flex items-center justify-between px-2 py-1.5">
                <p className="text-[11px] font-medium uppercase tracking-wide text-soc-faint">
                  Notifications
                </p>
                {(myUnread ?? 0) > 0 ? (
                  <button
                    type="button"
                    onClick={() => void handleMarkAllRead()}
                    disabled={markingAll}
                    className="text-[11px] font-medium text-soc-accent transition hover:text-soc-text disabled:opacity-50"
                  >
                    {markingAll ? "Marking…" : "Mark all as read"}
                  </button>
                ) : null}
              </div>
              {notifications && (notifications.pendingApprovals > 0 || notifications.expiringSoon > 0) ? (
                <>
                  {notifications.pendingApprovals > 0 ? (
                    <Link href="/response" onClick={() => setBellOpen(false)} className="block rounded-md px-2 py-2 text-xs text-soc-text hover:bg-soc-raised">
                      {notifications.pendingApprovals} response approval(s) pending
                      <span className="block text-[10px] text-soc-faint">Open Response Center →</span>
                    </Link>
                  ) : null}
                  {notifications.expiringSoon > 0 ? (
                    <Link href="/entities" onClick={() => setBellOpen(false)} className="block rounded-md px-2 py-2 text-xs text-soc-text hover:bg-soc-raised">
                      {notifications.expiringSoon} block(s) expire within 1 hour
                      <span className="block text-[10px] text-soc-faint">Open Entities →</span>
                    </Link>
                  ) : null}
                </>
              ) : null}
              {myRecent.length ? (
                <ul className="mt-1 divide-y divide-soc-line/60" aria-label="Your latest notifications">
                  {myRecent.slice(0, 5).map((item) => (
                    <li key={item.id}>
                      <Link href={notificationHref(item)} onClick={() => setBellOpen(false)} className="block rounded-md px-2 py-2 text-xs text-soc-muted hover:bg-soc-raised hover:text-soc-text">
                        <span className="flex items-center gap-2">
                          <span className={`size-1.5 shrink-0 rounded-full ${item.severity === "critical" ? "bg-soc-red" : item.severity === "high" ? "bg-orange-400" : "bg-soc-accent"}`} aria-hidden="true" />
                          <span className="truncate font-medium text-soc-text">{item.title}</span>
                        </span>
                        <span className="mt-0.5 block truncate text-[10px] text-soc-faint">{item.description}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              ) : null}
              <Link href="/notifications" onClick={() => setBellOpen(false)} className="block px-2 py-1.5 text-[11px] font-medium text-soc-accent hover:text-soc-text">
                Open notification center →
              </Link>
              {notifications?.recent.length ? (
                <ul className="mt-1 divide-y divide-soc-line/60">
                  {notifications.recent.slice(0, 5).map((item) => (
                    <li key={item.id}>
                      <Link href={item.href} onClick={() => setBellOpen(false)} className="block rounded-md px-2 py-2 text-xs text-soc-muted hover:bg-soc-raised hover:text-soc-text">
                        {item.label}
                        <span className="block font-mono text-[9px] text-soc-faint">{item.meta}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="px-2 py-3 text-[11px] text-soc-faint">
                  {notifications ? "No pending approvals or recent responses." : "Notifications unavailable."}
                </p>
              )}
            </div>
          ) : null}
        </div>

        <div
          className="relative"
          onBlur={(event) => {
            if (!event.currentTarget.contains(event.relatedTarget as Node)) {
              setMenuOpen(false);
            }
          }}
        >
          <button
            type="button"
            onClick={() => setMenuOpen((open) => !open)}
            aria-expanded={menuOpen}
            aria-haspopup="menu"
            className="flex items-center gap-1.5 rounded-md border border-soc-line bg-soc-panel py-1 pl-1 pr-2 text-xs font-semibold text-soc-text transition hover:border-soc-line-strong focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-soc-accent"
            aria-label={`Account menu for ${user.username}`}
          >
            <span className="flex size-7 items-center justify-center rounded bg-soc-accent text-[10px] text-white">
              {initials(user)}
            </span>
            <ChevronDown className="size-3.5 text-soc-faint" aria-hidden="true" />
          </button>
          {menuOpen ? (
            <div className="soc-panel absolute right-0 top-full z-50 mt-2 w-64 p-2 shadow-xl" role="menu">
              <div className="border-b border-soc-line px-2 py-2">
                <p className="truncate text-xs font-semibold text-soc-text">{user.username}</p>
                <p className="truncate text-[10px] text-soc-faint">{user.email}</p>
                <p className="mt-0.5 text-[10px] uppercase tracking-wide text-soc-faint">{roleLabel}</p>
              </div>
              <Link
                href="/settings"
                role="menuitem"
                onClick={() => setMenuOpen(false)}
                className="flex items-center gap-2 rounded-md px-2 py-2 text-xs text-soc-muted hover:bg-soc-raised hover:text-soc-text"
              >
                <Settings className="size-3.5" aria-hidden="true" /> Profile &amp; settings
              </Link>
              <button
                type="button"
                role="menuitem"
                onClick={handleSignOut}
                disabled={signingOut}
                className="flex w-full items-center gap-2 rounded-md px-2 py-2 text-xs text-soc-muted transition hover:bg-soc-raised hover:text-soc-red disabled:opacity-60"
              >
                <LogOut className="size-3.5" aria-hidden="true" />
                {signingOut ? "Signing out…" : "Sign out"}
              </button>
            </div>
          ) : null}
        </div>
      </div>
      {toast ? (
        <div
          role="status"
          className="soc-panel fixed bottom-4 right-4 z-50 w-80 max-w-[calc(100vw-2rem)] p-3 shadow-xl"
        >
          <div className="flex items-start gap-2">
            <Bell className={`mt-0.5 size-4 shrink-0 ${toast.severity === "critical" ? "text-soc-red" : "text-orange-500"}`} aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-semibold text-soc-text">{toast.title}</p>
              <p className="mt-0.5 line-clamp-2 text-[11px] leading-4 text-soc-muted">{toast.description}</p>
              <Link href={notificationHref(toast)} onClick={() => setToast(null)} className="mt-1 inline-block text-[11px] font-medium text-soc-accent hover:text-soc-text">
                View details →
              </Link>
            </div>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => setToast(null)}
              className="shrink-0 rounded-md p-1 text-soc-muted transition hover:text-soc-text"
            >
              <X className="size-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      ) : null}
    </header>
  );
}
