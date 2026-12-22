import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  CheckCircle2,
  History,
  Loader,
  Radar,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import { AdaptiveLiveRefresh } from "@/components/adaptive-live-refresh";
import { PageHeader } from "@/components/page-header";
import { StatCard } from "@/components/stat-card";
import { ErrorState } from "@/components/state-panels";
import { formatTimestamp } from "@/lib/format";
import { requirePermission } from "@/lib/auth";
import {
  getAiOverview,
  listDeployments,
  listDetectionRules,
  listPatterns,
  listRecommendations,
} from "@/services/ai";

export const metadata: Metadata = {
  title: "Adaptive Detection",
};

const COVERAGE_LABELS: Record<string, string> = {
  known_attack: "Known attack",
  known_intensity: "Known intensity",
  potentially_unrecognized: "Potentially Unrecognized Attack Pattern",
  benign_unusual: "Benign unusual",
  insufficient_evidence: "Insufficient evidence",
};

/**
 * Adaptive Detection hub (Phase 23): discovery overview, candidates,
 * approval queue, active rules, and deployment/version history. Detail
 * editing lives on /ai-recommendations, rule ops on /rules — linked, not
 * duplicated.
 */
async function AdaptiveDashboard() {
  const [overview, patterns, pending, activeRules, deployments] = await Promise.all([
    getAiOverview(),
    listPatterns({ page: 1, page_size: 10 }),
    listRecommendations({ status: "pending_review", page: 1, page_size: 10 }),
    listDetectionRules({ source: "ai_generated", page: 1, page_size: 25 }),
    listDeployments(),
  ]);

  if (!overview || !patterns || !pending || !activeRules) {
    return (
      <ErrorState
        title="Adaptive Detection is unavailable"
        message="The control-plane API could not be reached, or the adaptive-detection tables are missing (run alembic upgrade head). Detection continues normally — this only affects the discovery hub."
      />
    );
  }

  const enabledRules = activeRules.items.filter((rule) => rule.enabled);

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Potentially unrecognized patterns"
          value={String(overview.potentially_unrecognized)}
          note="No existing rule adequately covers these behaviors"
          icon={Radar}
          tone="violet"
        />
        <StatCard
          label="Pending approval"
          value={String(overview.pending_review)}
          note="Awaiting admin review, test and approval"
          icon={Loader}
          tone="orange"
        />
        <StatCard
          label="Active adaptive rules"
          value={String(overview.active_ai_rules)}
          note={`${overview.disabled_rules} disabled · ${enabledRules.length} enabled on this page`}
          icon={ShieldCheck}
          tone="green"
        />
        <StatCard
          label="Failed deployments"
          value={String(overview.failed_deployments)}
          note={`${overview.rolled_back_rules} rolled-back versions · ${overview.install_failed} install failures`}
          icon={AlertTriangle}
          tone="blue"
        />
      </div>

      <section className="mt-5 grid gap-5 xl:grid-cols-2">
        <div className="soc-panel overflow-hidden">
          <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
            <Radar className="size-4 text-soc-accent" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-soc-text">Attack pattern candidates</h3>
            <Link href="/ai-recommendations" className="btn btn-secondary ml-auto">
              Open discovery
            </Link>
          </div>
          {patterns.items.length === 0 ? (
            <p className="px-4 py-8 text-center text-sm text-soc-muted">
              No Data Available — run discovery on the AI Attack Intelligence page.
            </p>
          ) : (
            <ul className="divide-y divide-soc-line/70">
              {patterns.items.map((pattern) => (
                <li key={pattern.id} className="px-4 py-3">
                  <p className="text-xs font-medium text-soc-text">{pattern.name}</p>
                  <p className="mt-0.5 text-[11px] text-soc-faint">
                    {COVERAGE_LABELS[pattern.coverage] ?? pattern.coverage} · {pattern.event_count} events ·
                    last seen {formatTimestamp(pattern.last_seen)}
                    {pattern.anomaly_score != null ? ` · anomaly ${pattern.anomaly_score.toFixed(2)}` : ""}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="soc-panel overflow-hidden">
          <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
            <Sparkles className="size-4 text-soc-accent" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-soc-text">Approval queue</h3>
            <Link href="/ai-recommendations" className="btn btn-secondary ml-auto">
              Review queue
            </Link>
          </div>
          {pending.items.length === 0 ? (
            <p className="px-4 py-8 text-center text-sm text-soc-muted">
              No recommendations awaiting approval.
            </p>
          ) : (
            <ul className="divide-y divide-soc-line/70">
              {pending.items.map((rec) => (
                <li key={rec.id} className="px-4 py-3">
                  <Link
                    href={`/ai-recommendations?rec=${rec.id}`}
                    className="text-xs font-medium text-soc-text hover:text-soc-accent"
                  >
                    {rec.rule_name}
                  </Link>
                  <p className="mt-0.5 text-[11px] text-soc-faint">
                    {rec.target_engine} · id {rec.proposed_rule_id} · {rec.severity} · draft v{rec.draft_version} ·
                    validation {rec.validation_passed ? "passed" : "not passed"}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      <section className="soc-panel mt-5 overflow-hidden">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <CheckCircle2 className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-soc-text">Active adaptive rules</h3>
          <Link href="/rules?source=ai_generated" className="btn btn-secondary ml-auto">
            All rules
          </Link>
        </div>
        {activeRules.items.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">
            No adaptive rules deployed yet. Approved recommendations appear here after deployment.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Rule</th>
                  <th scope="col" className="px-4 py-3 font-medium">Engine</th>
                  <th scope="col" className="px-4 py-3 font-medium">Version</th>
                  <th scope="col" className="px-4 py-3 font-medium">Triggers</th>
                  <th scope="col" className="px-4 py-3 font-medium">Last triggered</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {activeRules.items.map((rule) => (
                  <tr key={rule.id} className="align-top">
                    <td className="px-4 py-3">
                      <Link href={`/rules?rule=${rule.id}`} className="text-xs font-medium text-soc-text hover:text-soc-accent">
                        {rule.name || `Rule ${rule.rule_id}`}
                      </Link>
                    </td>
                    <td className="px-4 py-3 text-xs capitalize text-soc-muted">{rule.engine}</td>
                    <td className="px-4 py-3 text-xs text-soc-muted">v{rule.version}</td>
                    <td className="px-4 py-3 text-xs text-soc-text">{rule.trigger_count}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                      {formatTimestamp(rule.last_triggered_at)}
                    </td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{rule.enabled ? "Enabled" : "Disabled"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="soc-panel mt-5 overflow-hidden">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <History className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-soc-text">Recent deployments &amp; rollbacks</h3>
        </div>
        {!deployments || deployments.items.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">No deployment history recorded.</p>
        ) : (
          <ul className="divide-y divide-soc-line/70">
            {deployments.items.map((row) => (
              <li key={row.id} className="px-4 py-3 text-[11px] leading-4 text-soc-muted">
                <span className="font-medium capitalize text-soc-text">{row.action}</span> — {row.result} ·{" "}
                {formatTimestamp(row.created_at)}
                {row.details ? ` · ${row.details}` : ""}
              </li>
            ))}
          </ul>
        )}
      </section>

      <p className="mt-4 text-[11px] leading-5 text-soc-faint">
        The AI recommends; the administrator decides. Nothing deploys without passed validation, explicit
        approval of the exact content hash, and re-validation at deployment time. All recommendations are
        alert-only.
      </p>
    </>
  );
}

function AdaptiveSkeleton() {
  return (
    <div className="animate-pulse space-y-5" aria-hidden="true">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, index) => (
          <div key={index} className="h-28 rounded-xl border border-soc-line bg-soc-panel/60" />
        ))}
      </div>
      <div className="h-64 rounded-xl border border-soc-line bg-soc-panel/60" />
    </div>
  );
}

export default async function AdaptiveDetectionPage() {
  await requirePermission("alerts:read");
  return (
    <>
      <AdaptiveLiveRefresh />
      <PageHeader
        eyebrow="Adaptive Detection"
        title="Adaptive Detection"
        description="Pattern discovery, approval center, active rules and version history."
        badge="Admin approval required"
      />
      <Suspense fallback={<AdaptiveSkeleton />}>
        <AdaptiveDashboard />
      </Suspense>
    </>
  );
}
