import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { CheckCircle2, FileCode2, History, Sparkles, X, XCircle } from "lucide-react";

import { AdaptiveLiveRefresh } from "@/components/adaptive-live-refresh";
import { AiDiscoverButton } from "@/components/ai-discover-button";
import { AiRecommendationActions } from "@/components/ai-recommendation-actions";
import { SeverityBadge, StatusBadge } from "@/components/badges";
import { CopyButton } from "@/components/copy-button";
import { RecommendationEditor } from "@/components/recommendation-editor";
import { RuleActions, RuleVersionRollback, SyncRulesButton } from "@/components/rule-actions";
import { RuleFeedbackForm } from "@/components/rule-feedback-form";
import { ErrorState } from "@/components/state-panels";
import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import { requirePermission } from "@/lib/auth";
import {
  getAiOverview,
  getDetectionRule,
  getRecommendation,
  listDeployments,
  listDetectionRules,
  listRecommendations,
  listRuleVersions,
  listSimulations,
  type AiRecommendation,
  type DetectionRule,
  type RecommendationDetail,
} from "@/services/ai";

export const metadata: Metadata = {
  title: "Rule Approvals",
};

type SearchParams = Record<string, string | string[] | undefined>;
type Tab = "pending" | "active" | "history";

const TABS: Array<{ value: Tab; label: string }> = [
  { value: "pending", label: "Pending" },
  { value: "active", label: "Active" },
  { value: "history", label: "History" },
];

function tabHref(tab: Tab): string {
  return tab === "pending" ? "/rule-approvals" : `/rule-approvals?tab=${tab}`;
}

function CodeBlock({ code, label }: { code: string; label: string }) {
  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between">
        <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</p>
        <CopyButton text={code} />
      </div>
      <pre className="soc-code max-h-64 overflow-auto rounded-lg p-3 font-mono text-[11px] leading-5">
        {code || "(no rule content stored)"}
      </pre>
    </div>
  );
}

function PendingCard({ rec }: { rec: AiRecommendation }) {
  return (
    <article className="soc-panel border-l-4 border-l-violet-400/60 p-4" aria-label={`Pending rule ${rec.rule_name}`}>
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold text-soc-text">{rec.rule_name}</h3>
        <span className="rounded-full border border-soc-accent/30 bg-soc-accent/10 px-2 py-0.5 font-mono text-[9px] uppercase tracking-wide text-soc-accent">
          {rec.target_engine}
        </span>
        <SeverityBadge severity={rec.severity} />
        <StatusBadge status={rec.status} label={rec.status.replaceAll("_", " ")} />
        <span className="ml-auto font-mono text-[10px] text-soc-faint">
          {formatTimestamp(rec.created_at, { second: true })}
        </span>
      </div>
      <p className="mt-1 font-mono text-[10px] text-soc-faint">
        proposed id {rec.proposed_rule_id} · draft v{rec.draft_version}
        {rec.confidence != null ? ` · confidence ${Math.round(rec.confidence * 100)}%` : ""}
        {" · "}
        {rec.validation_passed ? "validation passed" : "not validated yet"}
      </p>

      <div className="mt-3">
        <CodeBlock code={rec.rule_content} label="Generated rule" />
      </div>

      <div className="mt-3 grid gap-3 text-xs leading-5 text-soc-muted md:grid-cols-3">
        <div className="rounded-lg bg-soc-accent-soft/70 p-3">
          <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Why generated</p>
          <p className="mt-1">{rec.reason || rec.description}</p>
        </div>
        <div>
          <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Detects</p>
          <p className="mt-1">{rec.expected_behavior}</p>
        </div>
        <div>
          <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">False-positive risk</p>
          <p className="mt-1">{rec.false_positive_risks}</p>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-start gap-3 border-t border-soc-line pt-3">
        <AiRecommendationActions
          recId={rec.id}
          status={rec.status}
          validationPassed={rec.validation_passed}
          engine={rec.target_engine}
        />
        <Link
          href={`/rule-approvals?tab=pending&rec=${rec.id}`}
          className="btn btn-secondary"
        >
          Details
        </Link>
      </div>
      <div className="mt-3">
        <RecommendationEditor rec={rec} />
      </div>
    </article>
  );
}

function RecommendationDrawer({
  detail,
  simulations,
}: {
  detail: RecommendationDetail;
  simulations: Awaited<ReturnType<typeof listSimulations>>;
}) {
  const pattern = detail.pattern;
  const fields: Array<[string, string]> = [
    ["Engine", detail.target_engine],
    ["Rule ID", detail.proposed_rule_id],
    ["Severity", detail.severity],
    ["Category", detail.attack_category.replaceAll("_", " ")],
    ["Confidence", detail.confidence != null ? `${Math.round(detail.confidence * 100)}%` : "—"],
    ["Draft version", `v${detail.draft_version}`],
    ["Response action", detail.response_action],
    ["AI model", `${detail.ai_provider} · ${detail.ai_model}`],
    ["Status", detail.status.replaceAll("_", " ")],
    ["Created", formatTimestamp(detail.created_at)],
  ];
  return (
    <>
      <Link href={tabHref("pending")} aria-label="Close recommendation detail" className="fixed inset-0 z-40 bg-black/60" />
      <aside
        className="fixed inset-y-0 right-0 z-50 flex w-full max-w-2xl flex-col overflow-y-auto border-l border-soc-line bg-soc-panel shadow-2xl"
        aria-labelledby="rec-detail-title"
      >
        <div className="sticky top-0 flex items-center gap-2 border-b border-soc-line bg-soc-panel px-4 py-3">
          <Sparkles className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="rec-detail-title" className="truncate text-sm font-semibold text-soc-text">
            {detail.rule_name}
          </h3>
          <Link
            href={tabHref("pending")}
            aria-label="Close recommendation detail"
            className="ml-auto rounded-md border border-soc-line p-1.5 text-soc-muted transition hover:text-soc-text"
          >
            <X className="size-4" aria-hidden="true" />
          </Link>
        </div>
        <div className="space-y-5 px-4 py-4">
          <p className="text-xs leading-5 text-soc-muted">{detail.description}</p>
          <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
            {fields.map(([label, value]) => (
              <div key={label}>
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</dt>
                <dd className="mt-1 break-words text-xs text-soc-text">{value}</dd>
              </div>
            ))}
          </dl>
          <CodeBlock code={detail.rule_content} label="Generated rule" />
          <div className="grid gap-3 text-xs leading-5 text-soc-muted">
            <p><span className="font-medium text-soc-text">Why generated: </span>{detail.reason}</p>
            <p><span className="font-medium text-soc-text">Detects: </span>{detail.expected_behavior}</p>
            <p><span className="font-medium text-soc-text">False-positive risk: </span>{detail.false_positive_risks}</p>
            <p className="text-[11px] text-soc-faint">
              Evidence: {pattern.name} — {pattern.event_count.toLocaleString()} events,{" "}
              {formatTimestamp(pattern.first_seen)} to {formatTimestamp(pattern.last_seen)} UTC.
            </p>
          </div>
          <div>
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Validation</p>
            {detail.validations.length === 0 ? (
              <p className="mt-1 text-xs text-soc-faint">Not tested yet. Approval requires passed validation.</p>
            ) : (
              <ul className="mt-1.5 space-y-1.5">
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
          {simulations && simulations.items.length > 0 ? (
            <div>
              <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                Historical simulation
              </p>
              <ul className="mt-1.5 space-y-1">
                {simulations.items.map((sim) => (
                  <li key={sim.id} className="text-[11px] leading-4 text-soc-muted">
                    {sim.sufficient_data
                      ? `${sim.matched_count} matched / ${sim.support_count} supporting · ${sim.total_tested} tested · ${sim.false_positive_candidates} possible FP candidates · ${formatTimestamp(sim.created_at)}`
                      : `Insufficient data for reliable simulation · ${formatTimestamp(sim.created_at)}`}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          <RecommendationEditor rec={detail} />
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

async function PendingTab({ recId }: { recId?: string }) {
  const [pending, failed, detail] = await Promise.all([
    listRecommendations({ status: "pending_review", page: 1, page_size: 50 }),
    listRecommendations({ status: "validation_failed", page: 1, page_size: 50 }),
    recId ? getRecommendation(recId) : Promise.resolve(null),
  ]);
  const simulations = recId ? await listSimulations(recId) : null;

  if (!pending || !failed) {
    return (
      <ErrorState
        title="Pending rules are unavailable"
        message="The AI recommendations API could not be reached. Detection continues normally — this only affects rule review."
      />
    );
  }
  const items = [...pending.items, ...failed.items].sort(
    (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
  );

  return (
    <>
      {recId && !detail ? (
        <section className="soc-panel mb-4 border-soc-amber/30 p-4" role="alert">
          <p className="text-xs text-soc-amber">The requested recommendation could not be loaded.</p>
        </section>
      ) : null}
      {detail ? <RecommendationDrawer detail={detail} simulations={simulations} /> : null}
      {items.length === 0 ? (
        <section className="soc-panel p-10 text-center">
          <p className="text-sm font-medium text-soc-text">No rules are waiting for approval</p>
          <p className="mx-auto mt-1 max-w-md text-xs leading-5 text-soc-muted">
            Run pattern discovery to generate draft rules from stored alerts. Drafts
            appear here and are never deployed without your approval.
          </p>
        </section>
      ) : (
        <div className="space-y-3">
          {items.map((rec) => (
            <PendingCard key={rec.id} rec={rec} />
          ))}
        </div>
      )}
    </>
  );
}

function ActiveRow({ rule }: { rule: DetectionRule }) {
  return (
    <tr className="align-top transition-colors hover:bg-soc-raised/40">
      <td className="px-4 py-3">
        <Link
          href={`/rule-approvals?tab=active&rule=${rule.id}`}
          className="text-xs font-medium text-soc-text hover:text-soc-accent"
        >
          {rule.name || `Rule ${rule.rule_id}`}
        </Link>
        <p className="mt-0.5 font-mono text-[10px] text-soc-faint">{rule.rule_id} · {rule.file_path}</p>
      </td>
      <td className="px-4 py-3 text-xs capitalize text-soc-muted">{rule.engine}</td>
      <td className="px-4 py-3 font-mono text-xs text-soc-muted">v{rule.version}</td>
      <td className="px-4 py-3"><SeverityBadge severity={rule.severity} /></td>
      <td className="px-4 py-3">
        <StatusBadge status={rule.enabled ? "succeeded" : "skipped"} label={rule.enabled ? "Enabled" : "Disabled"} />
      </td>
      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-faint">
        {formatTimestamp(rule.updated_at)}
      </td>
      <td className="px-4 py-3 text-right">
        <Link href={`/rule-approvals?tab=active&rule=${rule.id}`} className="btn btn-secondary">
          View rule
        </Link>
      </td>
    </tr>
  );
}

async function ActiveTab({ ruleId }: { ruleId?: string }) {
  const [rules, detail, versions] = await Promise.all([
    listDetectionRules({ source: "ai_generated", page: 1, page_size: 50 }),
    ruleId ? getDetectionRule(ruleId) : Promise.resolve(null),
    ruleId ? listRuleVersions(ruleId) : Promise.resolve(null),
  ]);

  if (!rules) {
    return (
      <ErrorState
        title="Active rules are unavailable"
        message="The detection rules API could not be reached."
      />
    );
  }

  return (
    <>
      {detail ? (
        <>
          <Link href={tabHref("active")} aria-label="Close rule detail" className="fixed inset-0 z-40 bg-black/60" />
          <aside
            className="fixed inset-y-0 right-0 z-50 flex w-full max-w-2xl flex-col overflow-y-auto border-l border-soc-line bg-soc-panel shadow-2xl"
            aria-labelledby="rule-detail-title"
          >
            <div className="sticky top-0 flex items-center gap-2 border-b border-soc-line bg-soc-panel px-4 py-3">
              <FileCode2 className="size-4 text-soc-accent" aria-hidden="true" />
              <h3 id="rule-detail-title" className="truncate text-sm font-semibold text-soc-text">
                {detail.name || `Rule ${detail.rule_id}`}
              </h3>
              <Link
                href={tabHref("active")}
                aria-label="Close rule detail"
                className="ml-auto rounded-md border border-soc-line p-1.5 text-soc-muted transition hover:text-soc-text"
              >
                <X className="size-4" aria-hidden="true" />
              </Link>
            </div>
            <div className="space-y-5 px-4 py-4">
              <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
                {([
                  ["Engine", detail.engine],
                  ["Rule ID", detail.rule_id],
                  ["Version", `v${detail.version}`],
                  ["Status", detail.enabled ? "Enabled" : "Disabled"],
                  ["Created", formatTimestamp(detail.created_at)],
                  ["Updated", formatTimestamp(detail.updated_at)],
                  ["Triggers", String(detail.trigger_count)],
                  ["File", detail.file_path],
                ] as Array<[string, string]>).map(([label, value]) => (
                  <div key={label}>
                    <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</dt>
                    <dd className="mt-1 break-words text-xs text-soc-text">{value}</dd>
                  </div>
                ))}
              </dl>
              <CodeBlock code={detail.content} label="Rule content" />
              {detail.previous_content ? (
                <CodeBlock code={detail.previous_content} label="Previous version (rollback target)" />
              ) : null}
              <RuleActions
                ruleDbId={detail.id}
                source={detail.source}
                enabled={detail.enabled}
                engine={detail.engine}
                externalId={detail.rule_id}
              />
              <RuleVersionRollback
                ruleDbId={detail.id}
                versions={(versions?.items ?? []).map((v) => ({
                  version_number: v.version_number,
                  deployment_status: v.deployment_status,
                }))}
              />
              <RuleFeedbackForm ruleDbId={detail.id} />
              <div>
                <p className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  <History className="size-3.5" aria-hidden="true" /> Installation history
                </p>
                {detail.history.length === 0 ? (
                  <p className="mt-1 text-xs text-soc-faint">No recorded changes.</p>
                ) : (
                  <ul className="mt-1.5 space-y-1.5">
                    {detail.history.map((h) => (
                      <li key={h.id} className="text-[11px] leading-4 text-soc-muted">
                        <span className="font-medium capitalize text-soc-text">{h.action}</span> — {h.result} ·{" "}
                        {formatTimestamp(h.created_at)}
                        {h.details ? ` · ${h.details}` : ""}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </aside>
        </>
      ) : null}

      <section className="soc-panel overflow-hidden" aria-label="Active AI rules">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <h2 className="text-sm font-semibold text-soc-text">Deployed AI rules</h2>
          <span className="ml-auto font-mono text-[10px] text-soc-faint">{rules.total} total</span>
          <SyncRulesButton />
        </div>
        {rules.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            No AI-generated rules have been deployed yet. Approved rules from Pending appear here.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-sm">
              <thead className="bg-soc-raised/60 font-mono text-[10px] uppercase tracking-wide text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">Rule</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Engine</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Version</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Status</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Last updated</th>
                  <th scope="col" className="px-4 py-2.5 font-medium"><span className="sr-only">Action</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {rules.items.map((rule) => (
                  <ActiveRow key={rule.id} rule={rule} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

async function HistoryTab() {
  const [deployments, rejected, failedInstalls] = await Promise.all([
    listDeployments(),
    listRecommendations({ status: "rejected", page: 1, page_size: 25 }),
    listRecommendations({ status: "install_failed", page: 1, page_size: 25 }),
  ]);

  if (!deployments) {
    return (
      <ErrorState
        title="Rule history is unavailable"
        message="The deployment history API could not be reached."
      />
    );
  }

  const decisions = [
    ...(rejected?.items ?? []).map((rec) => ({ ...rec, outcome: "Rejected" as const })),
    ...(failedInstalls?.items ?? []).map((rec) => ({ ...rec, outcome: "Install failed" as const })),
  ].sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());

  return (
    <>
      <section className="soc-panel overflow-hidden" aria-label="Deployment history">
        <div className="border-b border-soc-line px-4 py-3">
          <h2 className="text-sm font-semibold text-soc-text">Deployment history</h2>
        </div>
        {deployments.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            No deployments, rollbacks, or failures recorded yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="bg-soc-raised/60 font-mono text-[10px] uppercase tracking-wide text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">Action</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Result</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Details</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {deployments.items.map((entry) => (
                  <tr key={entry.id}>
                    <td className="px-4 py-3 text-xs font-medium capitalize text-soc-text">
                      {entry.action.replaceAll("_", " ")}
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={entry.result} />
                    </td>
                    <td className="max-w-md px-4 py-3 text-xs text-soc-muted">{entry.details || "—"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-faint">
                      {formatTimestamp(entry.created_at, { second: true })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="soc-panel mt-4 overflow-hidden" aria-label="Administrator decisions">
        <div className="flex items-center border-b border-soc-line px-4 py-3">
          <h2 className="text-sm font-semibold text-soc-text">Administrator decisions</h2>
          <Link href="/audit-logs" className="ml-auto text-xs font-medium text-soc-accent hover:text-soc-text">
            Full audit log →
          </Link>
        </div>
        {decisions.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">
            No rejected or failed recommendations recorded.
          </p>
        ) : (
          <ul className="divide-y divide-soc-line/70">
            {decisions.map((rec) => (
              <li key={rec.id} className="flex flex-wrap items-center gap-2 px-4 py-3">
                <span className="text-xs font-medium text-soc-text">{rec.rule_name}</span>
                <span className="font-mono text-[10px] text-soc-faint">{rec.target_engine}</span>
                <StatusBadge
                  status={rec.outcome === "Rejected" ? "rejected" : "failed"}
                  label={rec.outcome}
                />
                <span className="ml-auto font-mono text-[10px] text-soc-faint">
                  {formatTimestamp(rec.created_at)}
                  {rec.rejection_reason ? ` · ${rec.rejection_reason}` : ""}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

export default async function RuleApprovalsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("alerts:read");
  const params = await searchParams;
  const tabParam = singleSearchParam(params, "tab");
  const tab: Tab = tabParam === "active" || tabParam === "history" ? tabParam : "pending";
  const overview = await getAiOverview().catch(() => null);

  return (
    <>
      <AdaptiveLiveRefresh />
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <nav className="flex gap-1" aria-label="Rule sections">
          {TABS.map((option) => (
            <Link
              key={option.value}
              href={tabHref(option.value)}
              aria-current={tab === option.value ? "page" : undefined}
              className={`rounded-md border px-3.5 py-2 text-xs font-medium transition ${
                tab === option.value
                  ? "border-soc-accent/40 bg-soc-accent/10 text-soc-text"
                  : "border-soc-line bg-soc-panel text-soc-muted hover:text-soc-text"
              }`}
            >
              {option.label}
              {option.value === "pending" && overview
                ? ` (${overview.pending_review})`
                : option.value === "active" && overview
                  ? ` (${overview.active_ai_rules})`
                  : ""}
            </Link>
          ))}
        </nav>
        <div className="ml-auto">
          <AiDiscoverButton />
        </div>
      </div>

      <Suspense
        fallback={
          <div className="animate-pulse space-y-3" aria-hidden="true">
            <div className="h-40 rounded-lg border border-soc-line bg-soc-panel/60" />
            <div className="h-40 rounded-lg border border-soc-line bg-soc-panel/60" />
          </div>
        }
      >
        {tab === "pending" ? (
          <PendingTab recId={singleSearchParam(params, "rec")} />
        ) : tab === "active" ? (
          <ActiveTab ruleId={singleSearchParam(params, "rule")} />
        ) : (
          <HistoryTab />
        )}
      </Suspense>

      <p className="mt-4 text-[11px] leading-5 text-soc-faint">
        Workflow: detection → AI draft → validation → administrator approval → deployment,
        with backup and rollback. AI-generated rules are never deployed automatically.
      </p>
    </>
  );
}
