import type { ReactNode } from "react";

interface PageHeaderProps {
  eyebrow: string;
  title: string;
  description: string;
  badge?: string;
  action?: ReactNode;
}

export function PageHeader({
  eyebrow,
  title,
  description,
  badge,
  action,
}: PageHeaderProps) {
  return (
    <div className="mb-6 flex flex-col gap-4 sm:mb-7 sm:flex-row sm:items-end sm:justify-between">
      <div className="max-w-3xl">
        <p className="soc-kicker">{eyebrow}</p>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <h2 className="text-2xl font-semibold tracking-[-0.02em] text-soc-text sm:text-[28px]">
            {title}
          </h2>
          {badge ? (
            <span className="rounded-full border border-soc-line-strong bg-soc-panel px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-muted">
              {badge}
            </span>
          ) : null}
        </div>
        <p className="mt-2 text-sm leading-6 text-soc-muted">{description}</p>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}
