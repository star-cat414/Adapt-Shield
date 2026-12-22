import type { ReactNode } from "react";

interface ChartCardProps {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}

export function ChartCard({ title, subtitle, action, children, className = "" }: ChartCardProps) {
  return (
    <section className={`soc-panel soc-card-hover p-4 sm:p-5 ${className}`} aria-label={title}>
      <div className="mb-4 flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-soc-text">{title}</h3>
          {subtitle ? <p className="mt-0.5 text-[11px] text-soc-faint">{subtitle}</p> : null}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}
