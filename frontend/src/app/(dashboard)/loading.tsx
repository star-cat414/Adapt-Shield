import { TableSkeleton } from "@/components/state-panels";

/**
 * Instant loading state for every dashboard route. Pages stream in behind
 * this skeleton, so navigation never appears frozen while the control
 * plane responds.
 */
export default function Loading() {
  return (
    <div className="space-y-5" aria-busy="true" aria-label="Loading page">
      <div className="animate-pulse space-y-3" aria-hidden="true">
        <div className="h-3 w-40 rounded bg-soc-line/70" />
        <div className="h-8 w-72 max-w-full rounded-lg bg-soc-line/70" />
        <div className="h-4 w-[28rem] max-w-full rounded bg-soc-line/50" />
      </div>
      <div
        className="grid animate-pulse gap-3 sm:grid-cols-2 xl:grid-cols-4"
        aria-hidden="true"
      >
        {Array.from({ length: 4 }).map((_, index) => (
          <div
            key={index}
            className="h-28 rounded-2xl border border-soc-line bg-soc-panel/60"
          />
        ))}
      </div>
      <section className="soc-panel" aria-hidden="true">
        <TableSkeleton rows={6} />
      </section>
    </div>
  );
}
