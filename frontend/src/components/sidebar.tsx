"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ChevronLeft, ChevronRight, X } from "lucide-react";

import { BrandMark } from "@/components/brand-mark";
import {
  canSeeNavigationItem,
  findNavigationItem,
  navigationSections,
} from "@/components/navigation";
import type { CurrentUser, NavigationItem } from "@/types";
import type { NavItem } from "@/components/navigation";

interface SidebarProps {
  user: CurrentUser;
  open: boolean;
  onClose: () => void;
  collapsed?: boolean;
  onToggleCollapse?: () => void;
  /** Live count of AI rules awaiting approval (shown on Rule Approvals). */
  pendingRules?: number;
}

function NavLink({
  item,
  active,
  collapsed,
  onNavigate,
  pendingRules,
}: {
  item: NavItem & NavigationItem;
  active: boolean;
  collapsed: boolean;
  onNavigate: () => void;
  pendingRules?: number;
}) {
  const Icon = item.icon;
  return (
    <li>
      <Link
        href={item.href}
        onClick={onNavigate}
        aria-current={active ? "page" : undefined}
        title={collapsed ? item.label : undefined}
        className={`group relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors ${
          active
            ? "bg-blue-50 font-medium text-blue-700 dark:bg-soc-accent-soft dark:text-soc-text"
            : "text-soc-muted hover:bg-slate-200/70 hover:text-soc-text dark:hover:bg-soc-line/50"
        }`}
      >
        <span
          className={`absolute inset-y-2 left-0 w-0.5 rounded-full transition-colors ${
            active ? "bg-soc-accent" : "bg-transparent"
          }`}
          aria-hidden="true"
        />
        <Icon
          className={`size-[17px] shrink-0 ${
            active ? "text-soc-accent" : "text-soc-faint group-hover:text-soc-muted"
          }`}
          strokeWidth={1.8}
          aria-hidden="true"
        />
        <span className={`min-w-0 flex-1 truncate ${collapsed ? "lg:hidden" : ""}`}>
          {item.label}
        </span>
        {item.href === "/rule-approvals" && pendingRules != null && pendingRules > 0 ? (
          <span
            className={`flex min-w-5 shrink-0 items-center justify-center rounded-full bg-soc-red px-1.5 py-0.5 font-mono text-[9px] font-bold text-white ${collapsed ? "lg:hidden" : ""}`}
            aria-label={`${pendingRules} pending approval${pendingRules === 1 ? "" : "s"}`}
          >
            {pendingRules}
          </span>
        ) : null}
      </Link>
    </li>
  );
}

export function Sidebar({ user, open, onClose, collapsed = false, onToggleCollapse, pendingRules }: SidebarProps) {
  const pathname = usePathname();
  const current = findNavigationItem(pathname);
  const visibleSections = navigationSections
    .map((section) => ({
      ...section,
      items: section.items.filter((item) =>
        canSeeNavigationItem(item, user.permissions),
      ),
    }))
    .filter((section) => section.items.length > 0);

  return (
    <>
      <div
        className={`fixed inset-0 z-40 bg-black/60 transition-opacity lg:hidden ${
          open ? "opacity-100" : "pointer-events-none opacity-0"
        }`}
        onClick={onClose}
        aria-hidden="true"
      />

      <aside
        className={`soc-rail fixed inset-y-0 left-0 z-50 flex w-[248px] flex-col border-r border-soc-line bg-soc-panel transition-[transform,width] duration-200 ease-out lg:translate-x-0 ${collapsed ? "lg:w-[68px]" : "lg:w-[248px]"} ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
        aria-label="Primary navigation"
      >
        {onToggleCollapse ? (
          <button
            type="button"
            onClick={onToggleCollapse}
            className="absolute -right-3 top-6 z-20 hidden size-6 items-center justify-center rounded-full border border-soc-line bg-soc-panel text-soc-muted shadow-md transition hover:text-soc-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-soc-accent lg:flex"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-expanded={!collapsed}
          >
            {collapsed ? <ChevronRight className="size-3.5" aria-hidden="true" /> : <ChevronLeft className="size-3.5" aria-hidden="true" />}
          </button>
        ) : null}
        <div className="flex h-14 shrink-0 items-center justify-between border-b border-soc-line px-4">
          <BrandMark compact={collapsed} />
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-soc-line p-1.5 text-soc-muted transition hover:text-soc-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-soc-accent lg:hidden"
            aria-label="Close navigation"
          >
            <X className="size-4" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex min-h-0 flex-1 flex-col overflow-y-auto px-3 py-4" aria-label="Sections">
          {visibleSections.map((section, index) => {
            return (
              <div
                key={section.label}
                className={index > 0 ? "mt-5 border-t border-soc-line/60 pt-4" : undefined}
              >
                <p
                  className={`mb-1.5 px-3 font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-soc-faint ${collapsed ? "lg:hidden" : ""}`}
                >
                  {section.label}
                </p>
                <ul className="space-y-1">
                  {section.items.map((item) => (
                    <NavLink
                      key={item.href}
                      item={item}
                      active={current?.href === item.href}
                      collapsed={collapsed}
                      onNavigate={onClose}
                      pendingRules={pendingRules}
                    />
                  ))}
                </ul>
              </div>
            );
          })}
        </nav>
      </aside>
    </>
  );
}
