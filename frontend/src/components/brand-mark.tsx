import Link from "next/link";
import { ShieldCheck } from "lucide-react";

export function BrandMark({ compact = false }: { compact?: boolean }) {
  return (
    <Link
      href="/overview"
      className="group flex min-w-0 items-center gap-3 rounded-lg focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-soc-accent"
      aria-label="Adapt Shield overview"
    >
      <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-soc-line-strong bg-soc-raised text-soc-accent">
        <ShieldCheck className="size-5" strokeWidth={1.8} aria-hidden="true" />
      </span>
      {!compact ? (
        <span className="min-w-0">
          <span className="block truncate text-sm font-semibold tracking-wide text-soc-text">
            Adapt Shield
          </span>
          <span className="block truncate text-[10px] font-medium uppercase tracking-[0.14em] text-soc-faint">
            Security Operations
          </span>
        </span>
      ) : null}
    </Link>
  );
}
