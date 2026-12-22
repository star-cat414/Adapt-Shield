import type { LucideIcon } from "lucide-react";

export interface StatCardTrend {
  value: string;
  direction: "up" | "down" | "flat";
  label: string;
}

export type StatCardTone =
  | "blue"
  | "red"
  | "orange"
  | "amber"
  | "cyan"
  | "violet"
  | "green";

/** Solid filled background class per tone (see globals.css .card-fill-*). */
const TONE_FILL: Record<StatCardTone, string> = {
  blue: "card-fill-blue",
  red: "card-fill-red",
  orange: "card-fill-orange",
  amber: "card-fill-amber",
  cyan: "card-fill-cyan",
  violet: "card-fill-violet",
  green: "card-fill-green",
};

/** Legacy call sites pass gradient classes; infer the closest filled tone. */
function toneFromGradient(gradient: string | undefined): StatCardTone {
  const value = (gradient ?? "").toLowerCase();
  if (value.includes("red") || value.includes("rose")) return "red";
  if (value.includes("orange")) return "orange";
  if (value.includes("amber") || value.includes("yellow")) return "amber";
  if (value.includes("violet") || value.includes("fuchsia") || value.includes("purple")) return "violet";
  if (value.includes("cyan") || value.includes("teal")) return "cyan";
  if (value.includes("emerald") || value.includes("green")) return "green";
  return "blue";
}

interface StatCardProps {
  label: string;
  value: string;
  note?: string;
  icon: LucideIcon;
  /** Filled background tone for this card. */
  tone?: StatCardTone;
  /** @deprecated Legacy gradient classes; mapped to the closest filled tone. */
  gradient?: string;
  trend?: StatCardTrend | null;
}

export function StatCard({ label, value, note, icon: Icon, tone, gradient, trend }: StatCardProps) {
  const fill = TONE_FILL[tone ?? toneFromGradient(gradient)];
  return (
    <article className={`soc-panel soc-card-hover group relative overflow-hidden p-4 text-white sm:p-5 ${fill}`}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium text-white/85">{label}</p>
          <p className="mt-2 text-3xl font-semibold tracking-[-0.03em] text-white">{value}</p>
          {note ? <p className="mt-1.5 text-[11px] leading-5 text-white/80">{note}</p> : null}
          {trend ? (
            <p className="mt-2 flex items-center gap-1.5 text-[11px]">
              <span className="inline-flex items-center gap-1 rounded-full bg-white/20 px-2 py-0.5 font-mono font-semibold text-white">
                {trend.direction === "up" ? "▲" : trend.direction === "down" ? "▼" : "■"} {trend.value}
              </span>
              <span className="text-white/75">{trend.label}</span>
            </p>
          ) : null}
        </div>
        <span className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-white/25 bg-white/20 text-white">
          <Icon className="size-5" strokeWidth={1.9} aria-hidden="true" />
        </span>
      </div>
    </article>
  );
}
