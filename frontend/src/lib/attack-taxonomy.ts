/**
 * Human-readable attack classification derived from detection rules.
 *
 * The security engines (Wazuh / Suricata / Nginx decoders) emit numeric rule
 * IDs. This module translates the rules this project actually generates into
 * plain-language attack types with honest confidence categories:
 *
 * - "attack"     — the rule itself is strong evidence (correlation/burst
 *                  rules, scanner fingerprints, integrity changes).
 * - "suspicious" — a single matching event; could be benign, review needed.
 * - "info"       — normal operational records (successful logins, sessions).
 *
 * Classification never upgrades a guess into a confirmed attack: the raw
 * evidence (rule description + original Wazuh JSON) is always shown next to
 * the label in the UI.
 */

export type AttackCategory = "attack" | "suspicious" | "info";

export interface AttackClassification {
  /** Stable machine key used by the attack-type filter. */
  key: string;
  /** Plain-language label shown to analysts and non-experts alike. */
  label: string;
  category: AttackCategory;
  explanation: string;
}

export interface ClassifiableAlert {
  rule_id: string;
  rule_description?: string | null;
  decoder_name?: string | null;
  source_type?: string | null;
  rule_level?: number | null;
}

interface RuleMapping extends AttackClassification {
  ruleIds: string[];
}

const RULE_MAPPINGS: RuleMapping[] = [
  {
    key: "ssh-brute-force",
    label: "SSH Brute Force Attack",
    category: "attack",
    explanation:
      "Someone repeatedly tried many different passwords to access the SSH server. Wazuh correlated the repeated authentication failures from the same source address.",
    ruleIds: ["5763", "5758"],
  },
  {
    key: "ssh-unauthorized",
    label: "SSH Unauthorized Login Attempt",
    category: "suspicious",
    explanation:
      "A login attempt to the SSH server failed. One failure can be a typo or a forgotten password; repeated failures from the same source suggest password guessing.",
    ruleIds: ["5760", "5503", "2502", "2501", "5404"],
  },
  {
    key: "ssh-success",
    label: "SSH Login / Session Activity",
    category: "info",
    explanation:
      "A user successfully signed in over SSH, or an SSH session was opened/closed. Informational — investigate only if you do not recognize the source.",
    ruleIds: ["5715", "5712", "5501", "5502"],
  },
  {
    key: "sudo-success",
    label: "Privileged Command Executed (sudo)",
    category: "info",
    explanation:
      "An administrator account ran a privileged command with sudo to ROOT. Informational if expected; review the host logs for anything unexpected.",
    ruleIds: ["5402"],
  },
  {
    key: "xss",
    label: "XSS (Cross-Site Scripting) Attack",
    category: "attack",
    explanation:
      "A suspicious web request attempted to inject JavaScript into a website, which could run in a victim's browser if the site reflected it unsanitized.",
    ruleIds: ["31105"],
  },
  {
    key: "sqli",
    label: "SQL Injection Attack",
    category: "attack",
    explanation:
      "A request contained suspicious database commands that may attempt to access or manipulate stored data behind the website.",
    ruleIds: ["31103"],
  },
  {
    key: "web-attack-burst",
    label: "Multiple Web Attacks (same source)",
    category: "attack",
    explanation:
      "Many web attack patterns were seen from the same source address in a short window — consistent with automated attack tooling.",
    ruleIds: ["31153"],
  },
  {
    key: "web-scanning",
    label: "Web Vulnerability Scanning",
    category: "attack",
    explanation:
      "The request came from a known security-scanner tool (matching user-agent), typically probing for vulnerable pages and misconfigurations.",
    ruleIds: ["100110"],
  },
  {
    key: "port-scanning",
    label: "Port / Directory Scanning Burst",
    category: "attack",
    explanation:
      "A device checked many paths or ports in rapid succession to discover available services — early reconnaissance before an attack.",
    ruleIds: ["100104"],
  },
  {
    key: "traversal",
    label: "Directory Traversal / Suspicious URL",
    category: "suspicious",
    explanation:
      "A web request tried to escape the intended directory (for example ../) or accessed a suspicious URL, possibly hunting for system files.",
    ruleIds: ["31516", "31110"],
  },
  {
    key: "file-integrity",
    label: "File Integrity Change (possible unauthorized upload)",
    category: "attack",
    explanation:
      "A file inside the monitored web root was added or changed. Level-10 integrity alert — review what changed and whether the upload was expected.",
    ruleIds: ["100301"],
  },
  {
    key: "suspicious-http",
    label: "Suspicious HTTP Request",
    category: "suspicious",
    explanation:
      "A web request matched suspicious patterns (attack-like payloads, repeated errors, or not-found probing). A single match can be benign; context matters.",
    ruleIds: ["31104", "31106", "31101", "31151", "31301", "100103"],
  },
  {
    key: "network-alert",
    label: "Suspicious Network Traffic (Suricata)",
    category: "suspicious",
    explanation:
      "Suricata, the network intrusion detection system, flagged this traffic as suspicious. See the original event for the exact signature.",
    ruleIds: ["100201"],
  },
];

const BY_RULE_ID = new Map<string, RuleMapping>();
for (const mapping of RULE_MAPPINGS) {
  for (const ruleId of mapping.ruleIds) {
    BY_RULE_ID.set(ruleId, mapping);
  }
}

/** Filter options for the alerts page attack-type dropdown. */
export const ATTACK_TYPE_OPTIONS = RULE_MAPPINGS.filter(
  (mapping) => mapping.key !== "ssh-success" && mapping.key !== "sudo-success",
).map((mapping) => ({
  value: mapping.key,
  label: mapping.label,
  ruleIds: mapping.ruleIds,
}));

export function ruleIdsForAttackType(key: string | undefined): string | undefined {
  if (!key) return undefined;
  const found = RULE_MAPPINGS.find((mapping) => mapping.key === key);
  return found ? found.ruleIds.join(",") : undefined;
}

function generic(key: string, label: string, category: AttackCategory, explanation: string): AttackClassification {
  return { key, label, category, explanation };
}

export function classifyAlert(alert: ClassifiableAlert): AttackClassification {
  const byRule = BY_RULE_ID.get(alert.rule_id);
  if (byRule) {
    return {
      key: byRule.key,
      label: byRule.label,
      category: byRule.category,
      explanation: byRule.explanation,
    };
  }

  const description = (alert.rule_description ?? "").toLowerCase();
  const decoder = (alert.decoder_name ?? "").toLowerCase();

  if (description.includes("brute force")) {
    return decoder.includes("sshd")
      ? generic("ssh-brute-force", "SSH Brute Force Attack", "attack", "Someone repeatedly tried many different passwords to access the SSH server.")
      : generic("web-brute-force", "Brute Force Attack", "suspicious", "Repeated authentication attempts were detected from the same source.");
  }
  if (description.includes("xss") || description.includes("cross site scripting")) {
    return generic("xss", "XSS (Cross-Site Scripting) Attack", "attack", "A suspicious web request attempted to inject JavaScript into a website.");
  }
  if (description.includes("sql injection")) {
    return generic("sqli", "SQL Injection Attack", "attack", "A request contained suspicious database commands that may attempt to access or manipulate stored data.");
  }
  if (description.includes("port scan") || description.includes("scanning")) {
    return generic("port-scanning", "Port / Directory Scanning", "suspicious", "A device checked multiple network ports or paths to discover available services.");
  }
  if (decoder.includes("sshd")) {
    return generic("ssh-unauthorized", "SSH Authentication Activity", "suspicious", "SSH authentication activity was recorded. Review the source and outcome in the evidence below.");
  }
  if (decoder.startsWith("syscheck")) {
    return generic("file-integrity", "File Integrity Change", "attack", "A monitored file was added, modified, or deleted. Review what changed.");
  }
  if (alert.source_type === "suricata") {
    return generic("network-alert", "Suspicious Network Traffic (Suricata)", "suspicious", "Suricata flagged this network traffic as suspicious.");
  }
  if (alert.source_type === "nginx" || decoder.includes("web") || decoder.includes("nginx")) {
    return generic("suspicious-http", "Suspicious HTTP Request", "suspicious", "A web request matched suspicious patterns. Review the request details below.");
  }
  return generic(
    "other",
    "Other Detected Threat",
    "suspicious",
    `Detection rule ${alert.rule_id}: ${alert.rule_description ?? "no description provided"}. Review the evidence below.`,
  );
}

export const ATTACK_CATEGORY_STYLES: Record<AttackCategory, { label: string; className: string }> = {
  attack: {
    label: "Detected attack",
    className: "border-red-400/30 bg-red-500/10 text-red-600",
  },
  suspicious: {
    label: "Suspicious activity",
    className: "border-amber-400/30 bg-amber-500/10 text-amber-600",
  },
  info: {
    label: "Informational",
    className: "border-blue-400/30 bg-blue-500/10 text-blue-600",
  },
};
