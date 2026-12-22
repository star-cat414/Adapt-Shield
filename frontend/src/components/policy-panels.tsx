"use client";

import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { PolicyDecision, PolicySummary } from "@/types";

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";
const submitClass =
  "rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10 disabled:cursor-wait disabled:opacity-60";

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") {
    return undefined;
  }
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

type MutationResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; message: string };

async function mutate(
  url: string,
  method: string,
  body?: Record<string, unknown>,
): Promise<MutationResult> {
  try {
    const response = await fetch(url, {
      method,
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const payload = (await response.json().catch(() => null)) as
      | Record<string, unknown>
      | null;
    if (!response.ok) {
      const message =
        payload && typeof payload === "object" && "error" in payload
          ? ((payload as { error?: { message?: string } }).error?.message ??
            "The change could not be completed.")
          : "The change could not be completed.";
      return { ok: false, message };
    }
    return { ok: true, data: (payload ?? {}) as Record<string, unknown> };
  } catch {
    return { ok: false, message: "The control-plane API could not be reached." };
  }
}

function FormMessage({
  message,
  tone,
}: {
  message: string | null;
  tone: "ok" | "error" | null;
}) {
  if (!message) {
    return null;
  }
  return (
    <p
      role="status"
      className={`text-[11px] leading-5 ${tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}
    >
      {message}
    </p>
  );
}

function splitList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((value) => value.trim())
    .filter(Boolean);
}

function conditionValue(policy: PolicySummary | undefined, ...path: string[]): string {
  let current: unknown = policy?.conditions ?? null;
  for (const key of path) {
    if (current && typeof current === "object" && key in (current as Record<string, unknown>)) {
      current = (current as Record<string, unknown>)[key];
    } else {
      return "";
    }
  }
  return current === null || current === undefined ? "" : String(current);
}

function conditionList(policy: PolicySummary | undefined, ...path: string[]): string {
  const value = conditionValue(policy, ...path);
  return value;
}

interface PolicyFormProps {
  initial?: PolicySummary;
}

export function PolicyForm({ initial }: PolicyFormProps) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);
  const isEdit = Boolean(initial);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const get = (key: string) => String(data.get(key) ?? "").trim();
    const getInt = (key: string): number | null => {
      const text = get(key);
      if (!text) return null;
      const parsed = Number.parseInt(text, 10);
      return Number.isFinite(parsed) ? parsed : null;
    };

    const severityThreshold = getInt("severity_threshold");
    const maxAlertCount = getInt("max_alert_count");
    const windowSeconds = getInt("time_window_seconds");
    if (severityThreshold === null || maxAlertCount === null || windowSeconds === null) {
      setTone("error");
      setMessage("Severity threshold, alert count and time window are required numbers.");
      return;
    }

    const conditions: Record<string, unknown> = {};
    const rule: Record<string, unknown> = {};
    if (get("min_level")) rule.min_level = Number(get("min_level"));
    if (get("max_level")) rule.max_level = Number(get("max_level"));
    const ruleIds = splitList(get("rule_ids"));
    if (ruleIds.length) rule.ids = ruleIds;
    if (Object.keys(rule).length) conditions.rule = rule;

    const source: Record<string, unknown> = {};
    if (get("source_ip")) source.ip = get("source_ip");
    const sourceCidrs = splitList(get("source_cidrs"));
    if (sourceCidrs.length) source.cidrs = sourceCidrs;
    if (Object.keys(source).length) conditions.source = source;

    const destination: Record<string, unknown> = {};
    if (get("destination_ip")) destination.ip = get("destination_ip");
    const destinationCidrs = splitList(get("destination_cidrs"));
    if (destinationCidrs.length) destination.cidrs = destinationCidrs;
    if (Object.keys(destination).length) conditions.destination = destination;

    if (get("protocol")) conditions.protocol = get("protocol");
    if (get("source_type")) conditions.source_type = get("source_type");
    if (get("category")) conditions.category = get("category");

    const threshold: Record<string, unknown> = {};
    if (get("threshold_count")) threshold.count = Number(get("threshold_count"));
    if (get("threshold_window")) threshold.window_seconds = Number(get("threshold_window"));
    if (Object.keys(threshold).length) conditions.threshold = threshold;

    if (get("incident_min_severity")) {
      conditions.incident = { min_severity: get("incident_min_severity") };
    }

    const payload: Record<string, unknown> = {
      name: get("name"),
      description: get("description") || null,
      severity_threshold: severityThreshold,
      max_alert_count: maxAlertCount,
      time_window_seconds: windowSeconds,
      action_type: get("action_type"),
      is_enabled: data.get("is_enabled") === "on",
      requires_approval: data.get("requires_approval") === "on",
      priority: getInt("priority") ?? 100,
      policy_category: get("policy_category") || null,
      excluded_source_ips: splitList(get("excluded_sources")),
      excluded_destination_ips: splitList(get("excluded_destinations")),
    };
    if (get("cooldown_seconds")) {
      payload.cooldown_seconds = Number(get("cooldown_seconds"));
    } else if (isEdit) {
      payload.cooldown_seconds = null;
    }
    if (Object.keys(conditions).length > 0) {
      payload.conditions = conditions;
    } else if (isEdit) {
      payload.conditions = null;
    }

    setPending(true);
    setMessage(null);
    setTone(null);
    const result = initial
      ? await mutate(`/api/policies/${initial.id}`, "PUT", payload)
      : await mutate("/api/policies", "POST", payload);
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage(initial ? "Policy updated (version incremented)." : "Policy created.");
    if (!initial) {
      form.reset();
    }
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <div className="sm:col-span-2">
        <label htmlFor="policy-name" className={labelClass}>Name *</label>
        <input id="policy-name" name="name" required maxLength={128} defaultValue={initial?.name ?? ""} placeholder="Block repeated SSH brute force" className={inputClass} />
      </div>
      <div>
        <label htmlFor="policy-action" className={labelClass}>Action (decision only)</label>
        <select id="policy-action" name="action_type" className={inputClass} defaultValue={initial?.action_type ?? "block_ip"}>
          <option value="block_ip">Recommend block IP</option>
          <option value="unblock_ip">Recommend unblock IP</option>
          <option value="log_only">Log only</option>
          <option value="ignore">Ignore</option>
          <option value="create_incident">Recommend create incident</option>
        </select>
      </div>
      <div>
        <label htmlFor="policy-category" className={labelClass}>Category</label>
        <input id="policy-category" name="policy_category" maxLength={64} defaultValue={initial?.policy_category ?? ""} placeholder="authentication" className={inputClass} />
      </div>
      <div>
        <label htmlFor="policy-severity" className={labelClass}>Severity threshold (rule level) *</label>
        <input id="policy-severity" name="severity_threshold" type="number" min={0} max={15} required defaultValue={initial?.severity_threshold ?? 10} className={inputClass} />
      </div>
      <div>
        <label htmlFor="policy-max-count" className={labelClass}>Alert count threshold *</label>
        <input id="policy-max-count" name="max_alert_count" type="number" min={1} max={10000} required defaultValue={initial?.max_alert_count ?? 5} className={inputClass} />
      </div>
      <div>
        <label htmlFor="policy-window" className={labelClass}>Time window (seconds) *</label>
        <input id="policy-window" name="time_window_seconds" type="number" min={1} max={86400} required defaultValue={initial?.time_window_seconds ?? 300} className={inputClass} />
      </div>
      <div>
        <label htmlFor="policy-priority" className={labelClass}>Priority (higher first)</label>
        <input id="policy-priority" name="priority" type="number" min={0} max={1000} defaultValue={initial?.priority ?? 100} className={inputClass} />
      </div>
      <div>
        <label htmlFor="policy-cooldown" className={labelClass}>Cooldown (seconds, optional)</label>
        <input id="policy-cooldown" name="cooldown_seconds" type="number" min={0} max={86400} defaultValue={initial?.cooldown_seconds ?? ""} className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-min-level" className={labelClass}>Condition: min rule level</label>
        <input id="cond-min-level" name="min_level" type="number" min={0} max={15} defaultValue={conditionValue(initial, "rule", "min_level")} className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-max-level" className={labelClass}>Condition: max rule level</label>
        <input id="cond-max-level" name="max_level" type="number" min={0} max={15} defaultValue={conditionValue(initial, "rule", "max_level")} className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-rule-ids" className={labelClass}>Rule IDs (comma separated)</label>
        <input id="cond-rule-ids" name="rule_ids" defaultValue={conditionList(initial, "rule", "ids")} placeholder="5710, 100200" className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-source-ip" className={labelClass}>Source IP</label>
        <input id="cond-source-ip" name="source_ip" defaultValue={conditionValue(initial, "source", "ip")} placeholder="203.0.113.50" className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-source-cidrs" className={labelClass}>Source CIDRs</label>
        <input id="cond-source-cidrs" name="source_cidrs" defaultValue={conditionList(initial, "source", "cidrs")} placeholder="203.0.113.0/24" className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-dest-ip" className={labelClass}>Destination IP</label>
        <input id="cond-dest-ip" name="destination_ip" defaultValue={conditionValue(initial, "destination", "ip")} className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-dest-cidrs" className={labelClass}>Destination CIDRs</label>
        <input id="cond-dest-cidrs" name="destination_cidrs" defaultValue={conditionList(initial, "destination", "cidrs")} className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-protocol" className={labelClass}>Protocol</label>
        <input id="cond-protocol" name="protocol" defaultValue={conditionValue(initial, "protocol")} placeholder="tcp" className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-source-type" className={labelClass}>Source type</label>
        <select id="cond-source-type" name="source_type" className={inputClass} defaultValue={conditionValue(initial, "source_type")}>
          <option value="">Any</option>
          <option value="suricata">Suricata</option>
          <option value="nginx">Nginx</option>
          <option value="wazuh">Wazuh</option>
          <option value="unknown">Unknown</option>
        </select>
      </div>
      <div>
        <label htmlFor="cond-category" className={labelClass}>Category / rule group</label>
        <input id="cond-category" name="category" defaultValue={conditionValue(initial, "category")} placeholder="authentication_failures" className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-incident-severity" className={labelClass}>Incident min severity</label>
        <select id="cond-incident-severity" name="incident_min_severity" className={inputClass} defaultValue={conditionValue(initial, "incident", "min_severity")}>
          <option value="">Any / no incident condition</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>
      <div>
        <label htmlFor="cond-threshold-count" className={labelClass}>Threshold count override</label>
        <input id="cond-threshold-count" name="threshold_count" type="number" min={1} defaultValue={conditionValue(initial, "threshold", "count")} className={inputClass} />
      </div>
      <div>
        <label htmlFor="cond-threshold-window" className={labelClass}>Threshold window override (s)</label>
        <input id="cond-threshold-window" name="threshold_window" type="number" min={1} defaultValue={conditionValue(initial, "threshold", "window_seconds")} className={inputClass} />
      </div>
      <div>
        <label htmlFor="excluded-sources" className={labelClass}>Excluded source IPs/CIDRs</label>
        <input id="excluded-sources" name="excluded_sources" defaultValue={(initial?.excluded_source_ips ?? []).join(", ")} className={inputClass} />
      </div>
      <div>
        <label htmlFor="excluded-destinations" className={labelClass}>Excluded destination IPs/CIDRs</label>
        <input id="excluded-destinations" name="excluded_destinations" defaultValue={(initial?.excluded_destination_ips ?? []).join(", ")} className={inputClass} />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="policy-description" className={labelClass}>Description</label>
        <textarea id="policy-description" name="description" rows={2} maxLength={5000} defaultValue={initial?.description ?? ""} className={inputClass} />
      </div>
      <div className="flex flex-wrap items-center gap-5">
        <label className="flex items-center gap-2 text-xs text-soc-muted">
          <input type="checkbox" name="is_enabled" defaultChecked={initial?.is_enabled ?? false} className="accent-soc-accent" />
          Enabled
        </label>
        <label className="flex items-center gap-2 text-xs text-soc-muted">
          <input type="checkbox" name="requires_approval" defaultChecked={initial?.requires_approval ?? true} className="accent-soc-accent" />
          Requires approval
        </label>
      </div>
      <div className="flex items-end gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Saving…" : isEdit ? "Save policy" : "Create policy"}
        </button>
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}

export function PolicyStatusButtons({ policy }: { policy: PolicySummary }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);

  async function toggle() {
    if (policy.is_enabled && !window.confirm(`Disable policy “${policy.name}”?`)) {
      return;
    }
    setPending(true);
    const result = await mutate(`/api/policies/${policy.id}/status`, "PATCH", {
      is_enabled: !policy.is_enabled,
    });
    setPending(false);
    if (result.ok) {
      router.refresh();
    }
  }

  async function softDelete() {
    if (!window.confirm(`Soft-delete policy “${policy.name}”? It will be disabled and its history preserved.`)) {
      return;
    }
    setPending(true);
    const result = await mutate(`/api/policies/${policy.id}`, "DELETE");
    setPending(false);
    if (result.ok) {
      router.refresh();
    }
  }

  return (
    <span className="flex gap-2">
      <button type="button" onClick={toggle} disabled={pending} className="text-[11px] font-medium text-soc-accent hover:text-soc-text disabled:opacity-60">
        {policy.is_enabled ? "Disable" : "Enable"}
      </button>
      <button type="button" onClick={softDelete} disabled={pending} className="text-[11px] font-medium text-soc-amber hover:text-soc-red disabled:opacity-60">
        Delete
      </button>
    </span>
  );
}

interface EvaluationExplanationEntry {
  policy_name?: string;
  matched?: boolean;
  reason?: string;
  checks?: Array<{ condition?: string; passed?: boolean; detail?: string }>;
}

export function EvaluateAlertForm() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [decision, setDecision] = useState<PolicyDecision | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const alertId = String(data.get("alert_id") ?? "").trim();
    const incidentId = String(data.get("incident_id") ?? "").trim();
    if (!alertId) {
      setTone("error");
      setMessage("Enter an alert UUID or Wazuh alert ID.");
      return;
    }
    setPending(true);
    setMessage(null);
    setDecision(null);
    setTone(null);
    const result = await mutate("/api/policies/evaluate", "POST", {
      alert_id: alertId,
      ...(incidentId ? { incident_id: incidentId } : {}),
    });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setDecision(result.data as unknown as PolicyDecision);
    setTone("ok");
    setMessage("Evaluation recorded (dry-run; nothing was executed).");
    router.refresh();
  }

  const evaluations = decision
    ? ((decision.explanation?.evaluations as EvaluationExplanationEntry[] | undefined) ?? [])
    : [];

  return (
    <div className="grid gap-3">
      <form onSubmit={handleSubmit} className="flex flex-wrap items-end gap-3">
        <div className="min-w-56 flex-1">
          <label htmlFor="eval-alert" className={labelClass}>Alert UUID or Wazuh ID *</label>
          <input id="eval-alert" name="alert_id" required placeholder="1796797625.122301" className={inputClass} />
        </div>
        <div className="min-w-48 flex-1">
          <label htmlFor="eval-incident" className={labelClass}>Incident UUID (optional)</label>
          <input id="eval-incident" name="incident_id" placeholder="Optional incident context" className={inputClass} />
        </div>
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Evaluating…" : "Evaluate alert"}
        </button>
      </form>
      <FormMessage message={message} tone={tone} />
      {decision ? (
        <div className="rounded-lg border border-soc-line bg-soc-raised p-3">
          <p className="text-xs text-soc-text">
            <span className="font-mono uppercase tracking-[0.08em] text-soc-accent">{decision.decision_type}</span>
            {" · "}
            {decision.matched_policy_name ?? "no policy"}
            {" · "}
            {decision.execution_status}
          </p>
          <p className="mt-1 text-xs leading-5 text-soc-muted">{decision.reason}</p>
          {evaluations.length ? (
            <ul className="mt-2 space-y-1.5">
              {evaluations.map((entry, index) => (
                <li key={index} className="font-mono text-[10px] leading-4 text-soc-faint">
                  {entry.policy_name ?? "policy"}: {entry.matched ? "matched" : (entry.reason ?? "no match")}
                  {entry.checks?.length
                    ? ` — ${entry.checks.map((check) => `${check.condition}: ${check.passed ? "pass" : "fail"} (${check.detail ?? ""})`).join("; ")}`
                    : ""}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function DecisionActions({ decisionId }: { decisionId: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);

  async function act(verb: "approve" | "reject") {
    if (!window.confirm(`Confirm ${verb} for this policy decision? Approval records the decision only and never executes the action directly.`)) {
      return;
    }
    setPending(true);
    const result = await mutate(`/api/policies/decisions/${decisionId}/${verb}`, "PATCH");
    setPending(false);
    if (result.ok) {
      router.refresh();
    }
  }

  return (
    <span className="flex gap-2">
      <button type="button" disabled={pending} onClick={() => act("approve")} className="text-[11px] font-medium text-soc-green hover:text-soc-text disabled:opacity-60">
        Approve
      </button>
      <button type="button" disabled={pending} onClick={() => act("reject")} className="text-[11px] font-medium text-soc-amber hover:text-soc-red disabled:opacity-60">
        Reject
      </button>
    </span>
  );
}
