import type { LucideIcon } from "lucide-react";

type MetricTone = "cyan" | "green" | "amber" | "red";

interface MetricCardProps {
  label: string;
  value: string;
  note: string;
  icon: LucideIcon;
  tone?: MetricTone;
}

/** Solid filled background class per tone (see globals.css .card-fill-*). */
const FILL_STYLES: Record<MetricTone, string> = {
  cyan: "card-fill-cyan",
  green: "card-fill-green",
  amber: "card-fill-amber",
  red: "card-fill-red",
};

export function MetricCard({
  label,
  value,
  note,
  icon: Icon,
  tone = "cyan",
}: MetricCardProps) {
  return (
    <article
      className={`soc-panel soc-card-hover group relative overflow-hidden p-4 text-white sm:p-5 ${FILL_STYLES[tone]}`}
    >
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="text-xs font-medium text-white/85">{label}</p>
          <p className="mt-3 text-3xl font-semibold tracking-[-0.03em] text-white">
            {value}
          </p>
        </div>
        <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-white/25 bg-white/20 text-white">
          <Icon className="size-[17px]" strokeWidth={1.8} aria-hidden="true" />
        </span>
      </div>
      <p className="mt-3 text-[11px] leading-5 text-white/80">{note}</p>
    </article>
  );
}
