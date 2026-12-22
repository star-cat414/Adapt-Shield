import type { LucideIcon } from "lucide-react";
import Link from "next/link";

export interface SecurityStatCardTrend {
  value: string;
  direction: "up" | "down" | "flat";
  label: string;
}

export type SecurityStatTone =
  | "blue"
  | "red"
  | "orange"
  | "amber"
  | "cyan"
  | "violet"
  | "green";

const TONE_STYLES: Record<SecurityStatTone, { tile: string; rule: string; trend: string }> = {
  blue: { tile: "border-blue-500/20 bg-blue-500/10 text-blue-600", rule: "bg-blue-500", trend: "text-blue-600" },
  red: { tile: "border-red-500/20 bg-red-500/10 text-red-600", rule: "bg-red-500", trend: "text-red-600" },
  orange: { tile: "border-orange-500/20 bg-orange-500/10 text-orange-600", rule: "bg-orange-500", trend: "text-orange-600" },
  amber: { tile: "border-amber-500/20 bg-amber-500/10 text-amber-600", rule: "bg-amber-500", trend: "text-amber-600" },
  cyan: { tile: "border-cyan-500/20 bg-cyan-500/10 text-cyan-600", rule: "bg-cyan-500", trend: "text-cyan-600" },
  violet: { tile: "border-violet-500/20 bg-violet-500/10 text-violet-600", rule: "bg-violet-500", trend: "text-violet-600" },
  green: { tile: "border-green-500/20 bg-green-500/10 text-green-600", rule: "bg-green-500", trend: "text-green-600" },
};

interface SecurityStatCardProps {
  label: string;
  value: string;
  note?: string;
  icon: LucideIcon;
  tone?: SecurityStatTone;
  href?: string;
  trend?: SecurityStatCardTrend | null;
}

export function SecurityStatCard({
  label,
  value,
  note,
  icon: Icon,
  tone = "blue",
  href,
  trend,
}: SecurityStatCardProps) {
  const styles = TONE_STYLES[tone];
  const content = (
    <>
      <span aria-hidden="true" className={`absolute inset-x-0 top-0 h-0.5 ${styles.rule}`} />
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="truncate text-xs font-medium text-soc-muted">{label}</p>
          <p className="mt-1.5 text-[28px] font-semibold leading-none tracking-[-0.03em] text-soc-text">
            {value}
          </p>
          {note ? <p className="mt-2 text-[11px] leading-5 text-soc-faint">{note}</p> : null}
          {trend ? (
            <p className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className={`font-mono font-semibold ${styles.trend}`}>
                {trend.direction === "up" ? "▲" : trend.direction === "down" ? "▼" : "■"} {trend.value}
              </span>
              <span className="text-soc-faint">{trend.label}</span>
            </p>
          ) : null}
        </div>
        <span className={`flex size-9 shrink-0 items-center justify-center rounded-lg border ${styles.tile}`}>
          <Icon className="size-[18px]" strokeWidth={1.9} aria-hidden="true" />
        </span>
      </div>
    </>
  );

  const className =
    "soc-panel soc-card-hover group relative block overflow-hidden p-4 text-left sm:p-[18px]";

  if (href) {
    return (
      <Link href={href} className={className} title={`Open ${label}`}>
        {content}
      </Link>
    );
  }
  return <article className={className}>{content}</article>;
}
