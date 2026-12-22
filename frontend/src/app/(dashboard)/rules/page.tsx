import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { FileCode2, History } from "lucide-react";

import { AdaptiveLiveRefresh } from "@/components/adaptive-live-refresh";
import { PageHeader } from "@/components/page-header";
import { RuleActions, RuleVersionRollback, SyncRulesButton } from "@/components/rule-actions";
import { RuleFeedbackForm } from "@/components/rule-feedback-form";
import { ErrorState } from "@/components/state-panels";
import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import { requirePermission } from "@/lib/auth";
import {
  getDetectionRule,
  listDetectionRules,
  listRuleVersions,
  type DetectionRule,
  type DetectionRuleDetail,
} from "@/services/ai";

export const metadata: Metadata = {
  title: "Detection Rules",
};

type SearchParams = Record<string, string | string[] | undefined>;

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

function FilterLink({ href, active, children }: { href: string; active: boolean; children: string }) {
  return (
    <Link
      href={href}
      aria-current={active ? "true" : undefined}
      className={`rounded-full border px-3.5 py-1.5 text-xs font-medium transition ${
        active
          ? "border-soc-accent/40 bg-gradient-to-r from-blue-500/20 to-violet-500/20 text-soc-text"
          : "border-soc-line bg-soc-panel text-soc-muted hover:border-soc-line-strong hover:text-soc-text"
      }`}
    >
      {children}
    </Link>
  );
}

function RulePanel({
  detail,
  closeHref,
  versions,
  compareFrom,
  compareTo,
}: {
  detail: DetectionRuleDetail;
  closeHref: string;
  versions: Awaited<ReturnType<typeof listRuleVersions>>;
  compareFrom?: string;
  compareTo?: string;
}) {
  const fields: Array<[string, string]> = [
    ["Engine", detail.engine],
    ["Rule ID", detail.rule_id],
    ["Category", detail.category],
    ["Severity", detail.severity],
    ["Source", detail.source === "ai_generated" ? "AI generated" : "Existing"],
    ["Status", detail.enabled ? "Enabled" : "Disabled"],
    ["Version", `v${detail.version}`],
    ["Triggers (stored alerts)", String(detail.trigger_count)],
    ["First triggered", formatTimestamp(detail.first_triggered_at)],
    ["Last triggered", formatTimestamp(detail.last_triggered_at)],
    ["True / false positives (feedback)", `${detail.true_positive_count} / ${detail.false_positive_count}`],
    ["File", detail.file_path],
    ["Created", formatTimestamp(detail.created_at)],
    ["Updated", formatTimestamp(detail.updated_at)],
  ];
  const versionRows = versions?.items ?? [];
  const fromVersion = versionRows.find((v) => String(v.version_number) === compareFrom);
  const toVersion = versionRows.find((v) => String(v.version_number) === compareTo);
  return (
    <>
      <Link href={closeHref} aria-label="Close rule detail" className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm" />
      <aside
        className="fixed inset-y-0 right-0 z-50 flex w-full max-w-2xl flex-col overflow-y-auto border-l border-soc-line-strong bg-soc-panel shadow-2xl"
        aria-labelledby="rule-detail-title"
      >
        <div className="sticky top-0 flex items-center gap-2 border-b border-soc-line bg-soc-panel/95 px-4 py-3 backdrop-blur">
          <FileCode2 className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="rule-detail-title" className="text-sm font-semibold text-soc-text">
            {detail.name || `Rule ${detail.rule_id}`}
          </h3>
          <Link href={closeHref} className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint hover:text-soc-text">
            Close ✕
          </Link>
        </div>
        <div className="space-y-5 px-4 py-4">
          <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
            {fields.map(([label, value]) => (
              <div key={label}>
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</dt>
                <dd className="mt-1 break-words text-xs text-soc-text">{value}</dd>
              </div>
            ))}
          </dl>
          <div>
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Rule content</p>
            <pre className="mt-2 max-h-80 overflow-auto rounded-lg border border-soc-line bg-slate-900 p-3 text-[11px] leading-5 text-slate-100">
              {detail.content || "(no content stored)"}
            </pre>
          </div>
          {detail.previous_content ? (
            <div>
              <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Previous version (rollback target)</p>
              <pre className="mt-2 max-h-48 overflow-auto rounded-lg border border-soc-line bg-slate-900 p-3 text-[11px] leading-5 text-slate-100">
                {detail.previous_content}
              </pre>
            </div>
          ) : null}
          <div>
            <p className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              <History className="size-3.5" aria-hidden="true" /> Installation history
            </p>
            {detail.history.length === 0 ? (
              <p className="mt-1 text-xs text-soc-faint">No recorded changes (synced existing rule).</p>
            ) : (
              <ul className="mt-1 space-y-1.5">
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
          <div>
            <p className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              <History className="size-3.5" aria-hidden="true" /> Version history
            </p>
            {versionRows.length === 0 ? (
              <p className="mt-1 text-xs text-soc-faint">No snapshots yet (synced existing rule).</p>
            ) : (
              <ul className="mt-1 space-y-1.5">
                {versionRows.map((version) => (
                  <li key={version.id} className="text-[11px] leading-4 text-soc-muted">
                    <span className="font-medium text-soc-text">v{version.version_number}</span> —{" "}
                    {version.approval_status} · {version.deployment_status} · {formatTimestamp(version.created_at)}
                    {version.change_description ? ` · ${version.change_description}` : ""}
                  </li>
                ))}
              </ul>
            )}
            {versionRows.length >= 2 ? (
              <p className="mt-2 text-[11px] text-soc-faint">
                Compare:{" "}
                {versionRows.map((version) => (
                  <Link
                    key={version.id}
                    href={`/rules?rule=${detail.id}&v1=${versionRows[0].version_number}&v2=${version.version_number}`}
                    className="font-medium text-soc-accent hover:underline"
                  >
                    v{versionRows[0].version_number}→v{version.version_number}{" "}
                  </Link>
                ))}
              </p>
            ) : null}
            {fromVersion && toVersion ? (
              <div className="mt-2 space-y-2 rounded-lg border border-soc-line bg-soc-raised/60 p-3">
                <p className="text-[11px] font-medium text-soc-text">
                  Comparing v{fromVersion.version_number} → v{toVersion.version_number}:{" "}
                  {fromVersion.content === toVersion.content ? "content identical" : "content differs"}
                </p>
                <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  v{fromVersion.version_number}
                </p>
                <pre className="max-h-36 overflow-auto whitespace-pre-wrap break-all text-[11px] leading-5 text-soc-muted">
                  {fromVersion.content || "(empty)"}
                </pre>
                <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  v{toVersion.version_number}
                </p>
                <pre className="max-h-36 overflow-auto whitespace-pre-wrap break-all text-[11px] leading-5 text-soc-muted">
                  {toVersion.content || "(empty)"}
                </pre>
              </div>
            ) : null}
          </div>
          {detail.source === "ai_generated" ? (
            <>
              <RuleVersionRollback ruleDbId={detail.id} versions={versionRows} />
              <RuleFeedbackForm ruleDbId={detail.id} />
            </>
          ) : null}
          <RuleActions
            ruleDbId={detail.id}
            source={detail.source}
            enabled={detail.enabled}
            engine={detail.engine}
            externalId={detail.rule_id}
          />
        </div>
      </aside>
    </>
  );
}

async function RulesDashboard({ params }: { params: SearchParams }) {
  const engine = singleSearchParam(params, "engine");
  const source = singleSearchParam(params, "source");
  const ruleId = singleSearchParam(params, "rule");
  const [rules, detail] = await Promise.all([
    listDetectionRules({ engine, source, page: 1, page_size: 100 }),
    ruleId ? getDetectionRule(ruleId) : Promise.resolve(null),
  ]);
  const versions = ruleId ? await listRuleVersions(ruleId) : null;
  const compareFrom = singleSearchParam(params, "v1");
  const compareTo = singleSearchParam(params, "v2");

  if (!rules) {
    return (
      <ErrorState
        title="Detection rules are unavailable"
        message="The control-plane API could not be reached. Use Sync from Ubuntu once the API is healthy to refresh the registry from the engine rule files."
      />
    );
  }

  const engineHref = (value?: string) =>
    `/rules${value || source ? `?${new URLSearchParams({ ...(value ? { engine: value } : {}), ...(source ? { source } : {}) })}` : ""}`;
  const sourceHref = (value?: string) =>
    `/rules${value || engine ? `?${new URLSearchParams({ ...(engine ? { engine } : {}), ...(value ? { source: value } : {}) })}` : ""}`;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2" aria-label="Engine filter">
        <FilterLink href={engineHref()} active={!engine}>All engines</FilterLink>
        <FilterLink href={engineHref("suricata")} active={engine === "suricata"}>Suricata</FilterLink>
        <FilterLink href={engineHref("wazuh")} active={engine === "wazuh"}>Wazuh</FilterLink>
        <span className="mx-1 hidden h-5 w-px bg-soc-line sm:block" aria-hidden="true" />
        <FilterLink href={sourceHref()} active={!source}>All sources</FilterLink>
        <FilterLink href={sourceHref("existing")} active={source === "existing"}>Existing</FilterLink>
        <FilterLink href={sourceHref("ai_generated")} active={source === "ai_generated"}>AI Generated</FilterLink>
        <span className="ml-auto font-mono text-[10px] uppercase tracking-[0.12em] text-soc-faint">
          {rules.total} rules registered
        </span>
      </div>

      {ruleId && !detail ? (
        <section className="soc-panel mb-5 border-soc-amber/20 p-4" role="alert">
          <p className="text-xs text-soc-amber">The requested rule could not be loaded.</p>
        </section>
      ) : null}
      {detail ? (
        <RulePanel
          detail={detail}
          versions={versions}
          compareFrom={compareFrom}
          compareTo={compareTo}
          closeHref={`/rules${engine || source ? `?${new URLSearchParams({ ...(engine ? { engine } : {}), ...(source ? { source } : {}) })}` : ""}`}
        />
      ) : null}

      <section className="soc-panel overflow-hidden" aria-labelledby="rules-table-title">
        <div className="border-b border-soc-line px-4 py-3">
          <h3 id="rules-table-title" className="text-sm font-semibold text-soc-text">Detection rules</h3>
          <p className="mt-0.5 text-[11px] text-soc-faint">
            Built-in engine rules are read-only here. Only AI-generated rules can be enabled, disabled, or rolled back.
          </p>
        </div>
        {rules.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            No rules registered yet. Use “Sync from Ubuntu” to import the current Suricata and Wazuh custom rules.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Rule ID</th>
                  <th scope="col" className="px-4 py-3 font-medium">Rule name</th>
                  <th scope="col" className="px-4 py-3 font-medium">Engine</th>
                  <th scope="col" className="px-4 py-3 font-medium">Category</th>
                  <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Created</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Source</th>
                  <th scope="col" className="px-4 py-3 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {rules.items.map((rule: DetectionRule) => (
                  <tr key={rule.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] font-semibold text-soc-text">{rule.rule_id}</td>
                    <td className="px-4 py-3">
                      <Link href={`/rules?rule=${rule.id}`} className="text-xs font-medium text-soc-text hover:text-soc-accent">
                        {rule.name || "(unnamed rule)"}
                      </Link>
                      <p className="mt-0.5 font-mono text-[9px] tracking-[0.08em] text-soc-faint">{rule.engine} · v{rule.version}</p>
                    </td>
                    <td className="px-4 py-3 text-xs capitalize text-soc-muted">{rule.engine}</td>
                    <td className="px-4 py-3 text-xs capitalize text-soc-muted">{rule.category.replaceAll("_", " ")}</td>
                    <td className="px-4 py-3">
                      <Badge text={rule.severity} className={SEVERITY_STYLES[rule.severity] ?? SEVERITY_STYLES.medium} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(rule.created_at)}</td>
                    <td className="px-4 py-3">
                      <Badge
                        text={rule.enabled ? "Enabled" : "Disabled"}
                        className={rule.enabled ? "border-green-400/30 bg-green-500/10 text-green-600" : "border-slate-400/30 bg-slate-500/10 text-slate-500"}
                      />
                    </td>
                    <td className="px-4 py-3">
                      <Badge
                        text={rule.source === "ai_generated" ? "AI Generated" : "Existing"}
                        className={
                          rule.source === "ai_generated"
                            ? "border-violet-400/30 bg-violet-500/10 text-violet-600"
                            : "border-blue-400/30 bg-blue-500/10 text-blue-600"
                        }
                      />
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-col items-start gap-1.5">
                        <Link href={`/rules?rule=${rule.id}`} className="btn btn-secondary">
                          View Rule
                        </Link>
                        <RuleActions
                          ruleDbId={rule.id}
                          source={rule.source}
                          enabled={rule.enabled}
                          engine={rule.engine}
                          externalId={rule.rule_id}
                        />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function RulesSkeleton() {
  return (
    <div className="animate-pulse space-y-5" aria-hidden="true">
      <div className="h-10 rounded-xl border border-soc-line bg-soc-panel/60" />
      <div className="h-80 rounded-xl border border-soc-line bg-soc-panel/60" />
    </div>
  );
}

export default async function RulesPage({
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
        eyebrow="Detection Engine"
        title="Detection Rules"
        description="Every Suricata and Wazuh rule this dashboard knows about."
        badge="Sync reads Ubuntu files"
        action={<SyncRulesButton />}
      />
      <Suspense fallback={<RulesSkeleton />}>
        <RulesDashboard params={params} />
      </Suspense>
    </>
  );
}
