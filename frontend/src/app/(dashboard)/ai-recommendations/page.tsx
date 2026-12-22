import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  Download,
  FlaskConical,
  Loader,
  Radar,
  Sparkles,
  XCircle,
} from "lucide-react";

import { AiDiscoverButton } from "@/components/ai-discover-button";
import { AiRecommendationActions } from "@/components/ai-recommendation-actions";
import { RecommendationEditor } from "@/components/recommendation-editor";
import { AdaptiveLiveRefresh } from "@/components/adaptive-live-refresh";
import { PageHeader } from "@/components/page-header";
import { StatCard } from "@/components/stat-card";
import { ErrorState } from "@/components/state-panels";
import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import { requirePermission } from "@/lib/auth";
import {
  getAiOverview,
  getRecommendation,
  listPatterns,
  listRecommendations,
  listSimulations,
  type AiRecommendation,
  type AttackPattern,
  type RecommendationDetail,
} from "@/services/ai";

export const metadata: Metadata = {
  title: "AI Attack Intelligence",
};

type SearchParams = Record<string, string | string[] | undefined>;

const REC_STATUS_STYLES: Record<string, { label: string; className: string }> = {
  pending_review: { label: "Pending Review", className: "border-orange-400/30 bg-orange-500/10 text-orange-600" },
  approved: { label: "Approved", className: "border-blue-400/30 bg-blue-500/10 text-blue-600" },
  installed: { label: "Installed", className: "border-green-400/30 bg-green-500/10 text-green-600" },
  rejected: { label: "Rejected", className: "border-slate-400/30 bg-slate-500/10 text-slate-500" },
  validation_failed: { label: "Validation Failed", className: "border-red-400/30 bg-red-500/10 text-red-600" },
  install_failed: { label: "Installation Failed", className: "border-red-400/30 bg-red-500/10 text-red-600" },
};

const RISK_STYLES: Record<string, string> = {
  high: "border-red-400/30 bg-red-500/10 text-red-600",
  medium: "border-amber-400/30 bg-amber-500/10 text-amber-600",
  low: "border-blue-400/30 bg-blue-500/10 text-blue-600",
};

const SEVERITY_STYLES: Record<string, string> = {
  critical: "border-red-400/30 bg-red-500/10 text-red-600",
  high: "border-orange-400/30 bg-orange-500/10 text-orange-600",
  medium: "border-yellow-400/30 bg-yellow-400/10 text-amber-600",
  low: "border-blue-400/30 bg-blue-500/10 text-blue-600",
  informational: "border-slate-400/30 bg-slate-500/10 text-slate-500",
};

function Badge({ text, className }: { text: string; className: string }) {
  return (
    <span
      className={`inline-flex whitespace-nowrap rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${className}`}
    >
      {text}
    </span>
  );
}

function EvidenceList({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div>
      <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{title}</p>
      <ul className="mt-1 space-y-0.5">
        {items.map((item, index) => (
          <li key={index} className="break-all font-mono text-[11px] leading-4 text-soc-muted">
            {item}
          </li>
        ))}
      </ul>
    </div>
  );
}

const COVERAGE_LABELS: Record<string, string> = {
  known_attack: "Known attack (existing rule)",
  known_intensity: "Known behavior, unusual intensity",
  potentially_unrecognized: "Potentially Unrecognized Attack Pattern",
  benign_unusual: "Benign unusual behavior",
  insufficient_evidence: "Insufficient evidence",
};

function RecommendationPanel({
  detail,
  closeHref,
  simulations,
}: {
  detail: RecommendationDetail;
  closeHref: string;
  simulations: Awaited<ReturnType<typeof listSimulations>>;
}) {
  const pattern = detail.pattern;
  const topIps = Array.isArray(pattern.evidence?.top_source_ips)
    ? (pattern.evidence.top_source_ips as Array<Record<string, unknown>>)
        .map((row) => `${String(row.ip)} — ${String(row.count)} events`)
    : [];
  const samplePaths = Array.isArray(pattern.evidence?.sample_paths)
    ? (pattern.evidence.sample_paths as unknown[]).map(String)
    : [];
  const fields: Array<[string, string]> = [
    ["Engine", detail.target_engine],
    ["Rule ID", detail.proposed_rule_id],
    ["Severity", detail.severity],
    ["Category", detail.attack_category],
    ["Confidence", detail.confidence != null ? `${Math.round(detail.confidence * 100)}%` : "—"],
    ["Coverage", COVERAGE_LABELS[detail.coverage] ?? detail.coverage],
    ["Anomaly score", detail.anomaly_score != null ? detail.anomaly_score.toFixed(2) : "—"],
    ["Draft version", `v${detail.draft_version}`],
    ["Response action", detail.response_action],
    ["AI model", detail.ai_model],
    ["Provider", detail.ai_provider],
    ["Status", REC_STATUS_STYLES[detail.status]?.label ?? detail.status],
    ["Created", formatTimestamp(detail.created_at)],
  ];

  return (
    <>
      <Link href={closeHref} aria-label="Close recommendation detail" className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm" />
      <aside
        className="fixed inset-y-0 right-0 z-50 flex w-full max-w-2xl flex-col overflow-y-auto border-l border-soc-line-strong bg-soc-panel shadow-2xl"
        aria-labelledby="ai-rec-title"
      >
        <div className="sticky top-0 flex items-center gap-2 border-b border-soc-line bg-soc-panel/95 px-4 py-3 backdrop-blur">
          <Sparkles className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="ai-rec-title" className="text-sm font-semibold text-soc-text">
            Rule recommendation review
          </h3>
          <Link href={closeHref} className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint hover:text-soc-text">
            Close ✕
          </Link>
        </div>
        <div className="space-y-5 px-4 py-4">
          <div>
            <h4 className="text-base font-semibold text-soc-text">{detail.rule_name}</h4>
            <p className="mt-1 text-xs leading-5 text-soc-muted">{detail.description}</p>
          </div>

          <div className="rounded-lg border border-soc-line bg-soc-raised/60 p-3">
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Why the AI suggested this</p>
            <p className="mt-1 text-xs leading-5 text-soc-muted">{detail.reason}</p>
            <p className="mt-2 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Expected detection behavior</p>
            <p className="mt-1 text-xs leading-5 text-soc-muted">{detail.expected_behavior}</p>
            <p className="mt-2 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Possible false positives</p>
            <p className="mt-1 text-xs leading-5 text-soc-muted">{detail.false_positive_risks}</p>
          </div>

          <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
            {fields.map(([label, value]) => (
              <div key={label}>
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</dt>
                <dd className="mt-1 break-words text-xs text-soc-text">{value}</dd>
              </div>
            ))}
          </dl>

          <div className="space-y-3">
            <h4 className="text-sm font-semibold text-soc-text">Evidence — {pattern.name}</h4>
            <EvidenceList title="Top attacker IPs" items={topIps} />
            <EvidenceList title="Sample request paths" items={samplePaths} />
            <p className="text-[11px] text-soc-faint">
              Based on {pattern.event_count.toLocaleString()} matching events between{" "}
              {formatTimestamp(pattern.first_seen)} and {formatTimestamp(pattern.last_seen)} UTC.
            </p>
          </div>

          <div>
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Generated rule content</p>
            <pre className="mt-2 max-h-72 overflow-auto rounded-lg border border-soc-line bg-slate-900 p-3 text-[11px] leading-5 text-slate-100">
              {detail.rule_content}
            </pre>
          </div>

          {detail.test_cases.length > 0 ? (
            <div>
              <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Included test cases</p>
              <ul className="mt-1 space-y-1">
                {detail.test_cases.map((tc, index) => (
                  <li key={index} className="text-[11px] leading-4 text-soc-muted">
                    <span className="font-medium text-soc-text">{String(tc.name)}</span> —{" "}
                    {String(tc.input)} → expect {tc.expect_match === true ? "MATCH" : "no match"}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <div>
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Validation results</p>
            {detail.validations.length === 0 ? (
              <p className="mt-1 text-xs text-soc-faint">Not tested yet. Use Test Rule before approving.</p>
            ) : (
              <ul className="mt-1 space-y-1.5">
                {detail.validations.map((v) => (
                  <li key={v.id} className="flex items-start gap-2 text-[11px] leading-4">
                    {v.passed ? (
                      <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-soc-green" aria-hidden="true" />
                    ) : (
                      <XCircle className="mt-0.5 size-3.5 shrink-0 text-soc-red" aria-hidden="true" />
                    )}
                    <span>
                      <span className="font-medium capitalize text-soc-text">{v.validator}</span> —{" "}
                      <span className="text-soc-muted">{v.details}</span>
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <RecommendationEditor rec={detail} />

          <div>
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              Historical simulation (stored alerts)
            </p>
            {!simulations || simulations.items.length === 0 ? (
              <p className="mt-1 text-xs text-soc-faint">
                No simulation yet. Use “Simulate History” — results estimate coverage of the observed
                evidence set; they are not measured precision/recall.
              </p>
            ) : (
              <ul className="mt-1 space-y-1.5">
                {simulations.items.map((sim) => (
                  <li key={sim.id} className="text-[11px] leading-4 text-soc-muted">
                    {sim.sufficient_data
                      ? `${sim.matched_count} matched / ${sim.support_count} supporting · ${sim.total_tested} tested · ${sim.false_positive_candidates} possible FP candidates${sim.coverage_pct != null ? ` · coverage ${sim.coverage_pct}%` : ""} · ${formatTimestamp(sim.created_at)}`
                      : `Insufficient Data for Reliable Simulation · ${formatTimestamp(sim.created_at)}`}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <AiRecommendationActions
            recId={detail.id}
            status={detail.status}
            validationPassed={detail.validation_passed}
            engine={detail.target_engine}
          />
        </div>
      </aside>
    </>
  );
}

function PatternRow({ pattern }: { pattern: AttackPattern }) {
  return (
    <tr className="align-top">
      <td className="px-4 py-3">
        <p className="text-xs font-medium text-soc-text">{pattern.name}</p>
        <p className="mt-0.5 font-mono text-[9px] uppercase tracking-[0.1em] text-soc-faint">{pattern.pattern_key}</p>
      </td>
      <td className="px-4 py-3 text-xs capitalize text-soc-muted">{pattern.category.replaceAll("_", " ")}</td>
      <td className="px-4 py-3 text-xs capitalize text-soc-muted">{pattern.detection_source}</td>
      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(pattern.first_seen)}</td>
      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(pattern.last_seen)}</td>
      <td className="px-4 py-3 text-xs font-medium text-soc-text">{pattern.event_count.toLocaleString()}</td>
      <td className="px-4 py-3">
        <Badge text={pattern.risk_level} className={RISK_STYLES[pattern.risk_level] ?? RISK_STYLES.low} />
        <p className="mt-1 max-w-44 text-[10px] leading-4 text-soc-faint">
          {COVERAGE_LABELS[pattern.coverage] ?? pattern.coverage}
          {pattern.anomaly_score != null ? ` · score ${pattern.anomaly_score.toFixed(2)}` : ""}
        </p>
      </td>
      <td className="px-4 py-3">
        <Badge
          text={pattern.status.replaceAll("_", " ")}
          className={
            pattern.status === "installed"
              ? REC_STATUS_STYLES.installed.className
              : pattern.status === "rules_recommended"
                ? "border-violet-400/30 bg-violet-500/10 text-violet-600"
                : "border-orange-400/30 bg-orange-500/10 text-orange-600"
          }
        />
      </td>
    </tr>
  );
}

function RecommendationRow({ rec, href }: { rec: AiRecommendation; href: string }) {
  const style = REC_STATUS_STYLES[rec.status] ?? REC_STATUS_STYLES.pending_review;
  return (
    <tr className="align-top">
      <td className="px-4 py-3">
        <Link href={href} className="text-xs font-medium text-soc-text hover:text-soc-accent">
          {rec.rule_name}
        </Link>
        <p className="mt-0.5 font-mono text-[9px] uppercase tracking-[0.1em] text-soc-faint">
          {rec.target_engine} · id {rec.proposed_rule_id}
        </p>
      </td>
      <td className="px-4 py-3 text-xs capitalize text-soc-muted">{rec.attack_category.replaceAll("_", " ")}</td>
      <td className="px-4 py-3">
        <Badge text={rec.severity} className={SEVERITY_STYLES[rec.severity] ?? SEVERITY_STYLES.medium} />
      </td>
      <td className="px-4 py-3">
        <Badge text={style.label} className={style.className} />
      </td>
      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(rec.created_at)}</td>
      <td className="px-4 py-3">
        <Link href={href} className="btn btn-secure">
          Review
        </Link>
      </td>
    </tr>
  );
}

async function AiDashboard({ params }: { params: SearchParams }) {
  const recId = singleSearchParam(params, "rec");
  const [overview, patterns, recommendations, detail] = await Promise.all([
    getAiOverview(),
    listPatterns({ page: 1, page_size: 25 }),
    listRecommendations({ page: 1, page_size: 25 }),
    recId ? getRecommendation(recId) : Promise.resolve(null),
  ]);
  const simulations = recId ? await listSimulations(recId) : null;

  if (!overview || !patterns || !recommendations) {
    return (
      <ErrorState
        title="AI intelligence is unavailable"
        message="The control-plane API could not be reached, or AI intelligence tables are missing. Detection continues normally — this only affects the new pattern-discovery feature."
      />
    );
  }

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Events analyzed" value={overview.patterns_analyzed.toLocaleString()} note={overview.last_discovery_at ? `Last discovery ${formatTimestamp(overview.last_discovery_at)}` : "Run discovery to analyze stored alerts"} icon={Radar} tone="blue" />
        <StatCard label="New patterns found" value={String(overview.patterns_new)} note={`${overview.patterns_total} patterns tracked in total`} icon={Sparkles} tone="violet" />
        <StatCard label="Rules recommended" value={String(overview.recommendations_total)} note="Generated awaiting admin review" icon={FlaskConical} tone="cyan" />
        <StatCard label="Pending approval" value={String(overview.pending_review)} note="Needs your review and rule test" icon={Loader} tone="orange" />
        <StatCard label="Approved" value={String(overview.approved)} note="Validated and approved, not yet installed" icon={CheckCircle2} tone="blue" />
        <StatCard label="Installed" value={String(overview.installed)} note={`${overview.rejected} rejected · ${overview.validation_failed} validation failed · ${overview.install_failed} install failed`} icon={Download} tone="green" />
      </div>

      {recId && !detail ? (
        <section className="soc-panel mt-5 border-soc-amber/20 p-4" role="alert">
          <p className="text-xs text-soc-amber">The requested recommendation could not be loaded.</p>
        </section>
      ) : null}
      {detail ? (
        <RecommendationPanel detail={detail} closeHref="/ai-recommendations" simulations={simulations} />
      ) : null}

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="ai-patterns-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <Radar className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="ai-patterns-title" className="text-sm font-semibold text-soc-text">New attack patterns</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{patterns.total} total</span>
        </div>
        {patterns.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            No patterns discovered yet. Run discovery to analyze stored alerts from the last 30 days.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Pattern name</th>
                  <th scope="col" className="px-4 py-3 font-medium">Attack category</th>
                  <th scope="col" className="px-4 py-3 font-medium">Detection source</th>
                  <th scope="col" className="px-4 py-3 font-medium">First observed</th>
                  <th scope="col" className="px-4 py-3 font-medium">Last observed</th>
                  <th scope="col" className="px-4 py-3 font-medium">Event count</th>
                  <th scope="col" className="px-4 py-3 font-medium">Risk level</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {patterns.items.map((pattern) => (
                  <PatternRow key={pattern.id} pattern={pattern} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="ai-recs-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <Sparkles className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="ai-recs-title" className="text-sm font-semibold text-soc-text">Recommended rules</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{recommendations.total} total</span>
        </div>
        {recommendations.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            No recommendations yet. Run discovery — new patterns appear here for your review. Nothing installs automatically.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Rule</th>
                  <th scope="col" className="px-4 py-3 font-medium">Category</th>
                  <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Created</th>
                  <th scope="col" className="px-4 py-3 font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {recommendations.items.map((rec) => (
                  <RecommendationRow key={rec.id} rec={rec} href={`/ai-recommendations?rec=${rec.id}`} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function AiSkeleton() {
  return (
    <div className="animate-pulse space-y-5" aria-hidden="true">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 6 }).map((_, index) => (
          <div key={index} className="h-28 rounded-xl border border-soc-line bg-soc-panel/60" />
        ))}
      </div>
      <div className="h-64 rounded-xl border border-soc-line bg-soc-panel/60" />
      <div className="h-64 rounded-xl border border-soc-line bg-soc-panel/60" />
    </div>
  );
}

export default async function AiRecommendationsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("alerts:read");
  const params = await searchParams;

  return (
    <>
      <AdaptiveLiveRefresh />
      <PageHeader
        eyebrow="AI Intelligence"
        title="AI Attack Intelligence"
        description="Discover attack patterns and review recommended security rules."
        badge="Admin approval required"
        action={<AiDiscoverButton />}
      />
      <Suspense fallback={<AiSkeleton />}>
        <AiDashboard params={params} />
      </Suspense>
      <p className="mt-4 text-[11px] leading-5 text-soc-faint">
        The AI only discovers and recommends. A rule reaches the engine only after validation passes and an
        administrator explicitly approves and installs it — with a backup kept for rollback.
      </p>
    </>
  );
}
