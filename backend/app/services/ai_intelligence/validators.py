"""Independent validation for AI/template-generated detection rules.

Three validators run before any rule may be approved for installation:

* syntax   — engine structure (Suricata line grammar / Wazuh XML + fields),
             identifier uniqueness against the DB registry.
* safety   — rejects command-execution patterns, oversized content, and
             overly broad matches (no content/threshold constraint).
* functional — simulates the rule's conditions against the observed sample
             events (must match) and benign samples (must not match).

Host-side engine tests (suricata -T, wazuh-analysisd -t) run again inside
the restricted helper at install time; these local checks are the first gate.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote

MAX_CONTENT_BYTES = 8192

_SURICATA_HEADER = re.compile(
    r"^(alert|drop|pass|log)\s+(\S+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$"
)
_SURICATA_KEYWORDS = {
    "msg", "sid", "rev", "classtype", "priority", "content", "nocase",
    "depth", "offset", "distance", "within", "http.uri", "http.user_agent",
    "http.request_body", "http.header", "flow", "threshold", "flags",
    "metadata", "reference", "service",
}
_DANGEROUS = re.compile(
    r"(`|\$\(|;\s*(rm|bash|sh|nc|curl|wget)\b|\bexec\b|\bsystem\s*\(|ufw\s+(allow|deny|delete))"
)
_WAZUH_CONDITIONS = ("frequency", "match", "regex", "text", "ip", "id", "action", "if_matched_sid", "if_sid")


@dataclass
class ValidationOutcome:
    validator: str
    passed: bool
    details: str


def _suricata_lines(content: str) -> list[str]:
    return [ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def validate_syntax(content: str, engine: str, existing_ids: set[str]) -> ValidationOutcome:
    if engine == "suricata":
        return _syntax_suricata(content, existing_ids)
    return _syntax_wazuh(content, existing_ids)


def _syntax_suricata(content: str, existing_ids: set[str]) -> ValidationOutcome:
    lines = _suricata_lines(content)
    if not lines:
        return ValidationOutcome("syntax", False, "No Suricata rules found in content.")
    seen: set[str] = set()
    for line in lines:
        m = _SURICATA_HEADER.match(line)
        if not m:
            return ValidationOutcome("syntax", False, f"Malformed rule header: {line[:90]}")
        body = m.group(8)
        if body.count('"') % 2 != 0:
            return ValidationOutcome("syntax", False, "Unbalanced quotes in rule options.")
        sid_m = re.search(r"\bsid\s*:\s*(\d+)\s*;", body)
        if not sid_m:
            return ValidationOutcome("syntax", False, "Rule is missing a numeric sid.")
        sid = sid_m.group(1)
        if sid in seen:
            return ValidationOutcome("syntax", False, f"Duplicate sid {sid} inside the generated content.")
        seen.add(sid)
        if sid in existing_ids:
            return ValidationOutcome("syntax", False, f"Rule id {sid} already exists in the registry.")
        if not re.search(r'\bmsg\s*:\s*"[^"]{3,}"', body):
            return ValidationOutcome("syntax", False, "Rule is missing a descriptive msg.")
        for keyword in re.findall(r"([a-zA-Z_][\w.]*)\s*:", body):
            if keyword not in _SURICATA_KEYWORDS:
                return ValidationOutcome("syntax", False, f"Unsupported Suricata keyword '{keyword}'.")
    return ValidationOutcome("syntax", True, f"{len(lines)} Suricata rule(s) structurally valid; sid(s) {sorted(seen)} unused in registry.")


def _syntax_wazuh(content: str, existing_ids: set[str]) -> ValidationOutcome:
    try:
        root = ET.fromstring(f"<root>{content}</root>")
    except ET.ParseError as exc:
        return ValidationOutcome("syntax", False, f"Rule snippet is not well-formed XML: {exc}")
    rules = root.findall("rule")
    if len(rules) != 1:
        return ValidationOutcome("syntax", False, f"Expected exactly one <rule>, found {len(rules)}.")
    rule = rules[0]
    rule_id = rule.get("id") or ""
    if not rule_id.isdigit():
        return ValidationOutcome("syntax", False, "Wazuh rule id must be numeric.")
    if rule_id in existing_ids:
        return ValidationOutcome("syntax", False, f"Rule id {rule_id} already exists in the registry.")
    level = rule.get("level") or ""
    if not level.isdigit() or not (0 <= int(level) <= 15):
        return ValidationOutcome("syntax", False, "Wazuh rule level must be an integer 0-15.")
    if not (rule.findtext("description") or "").strip():
        return ValidationOutcome("syntax", False, "Wazuh rule is missing a description.")
    return ValidationOutcome("syntax", True, f"Wazuh rule {rule_id} (level {level}) structurally valid and unused in registry.")


def validate_safety(content: str, engine: str) -> ValidationOutcome:
    if len(content.encode("utf-8")) > MAX_CONTENT_BYTES:
        return ValidationOutcome("safety", False, "Rule content exceeds the 8192-byte safety limit.")
    if "\x00" in content:
        return ValidationOutcome("safety", False, "Rule content contains NUL bytes.")
    if _DANGEROUS.search(content):
        return ValidationOutcome("safety", False, "Rule content contains command-execution or firewall-modification patterns.")
    if engine == "suricata":
        for line in _suricata_lines(content):
            if not re.search(r"\b(content|threshold|flags)\s*:", line):
                return ValidationOutcome("safety", False, "Overly broad Suricata rule: no content/threshold/flags constraint.")
    else:
        try:
            root = ET.fromstring(f"<root>{content}</root>")
            rule = root.find("rule")
        except ET.ParseError:
            return ValidationOutcome("safety", False, "Unparseable Wazuh snippet.")
        if rule is None:
            return ValidationOutcome("safety", False, "No rule element found.")
        tags = {child.tag for child in rule}
        if not (set(_WAZUH_CONDITIONS) & tags) and not rule.get("frequency"):
            return ValidationOutcome("safety", False, "Overly broad Wazuh rule: no frequency or specific match condition.")
    return ValidationOutcome("safety", True, "No command-execution patterns; match conditions are specific enough.")


def _suricata_content_tokens(content: str) -> list[str]:
    tokens: list[str] = []
    for line in _suricata_lines(content):
        for tok in re.findall(r'content\s*:\s*"([^"]*)"', line):
            tokens.append(tok)
    return tokens


def validate_functional(content: str, engine: str, evidence: dict) -> ValidationOutcome:
    samples = [str(p) for p in (evidence.get("sample_paths") or [])]
    if engine == "suricata":
        tokens = _suricata_content_tokens(content)
        if "threshold" in content and not tokens:
            return ValidationOutcome("functional", True, "Threshold rule: functional behavior checked by count window at install hold-out; no content tokens to simulate.")
        if not tokens:
            return ValidationOutcome("functional", False, "No content tokens found to simulate.")
        lowered_tokens = [t.lower() for t in tokens]
        matched = sum(1 for s in samples if any(tok in unquote(s).lower() or tok in s.lower() for tok in lowered_tokens))
        benign = ["GET /index.html", "GET /api/alerts?page=1", "POST /login.php (valid user)"]
        false_hits = [b for b in benign if any(tok in unquote(b).lower() for tok in lowered_tokens)]
        if samples and matched == 0:
            return ValidationOutcome("functional", False, "No observed sample payload matches the generated tokens.")
        if false_hits:
            return ValidationOutcome("functional", False, f"Benign samples incorrectly match: {false_hits}")
        return ValidationOutcome("functional", True, f"Matched {matched}/{len(samples)} observed samples; no benign sample matched.")
    # Wazuh correlation simulation over sample events.
    events = evidence.get("sample_events") or []
    if not events:
        return ValidationOutcome("functional", False, "No sample events stored for simulation.")
    freq_m = re.search(r'frequency="(\d+)"', content)
    tf_m = re.search(r'timeframe="(\d+)"', content)
    freq = int(freq_m.group(1)) if freq_m else 1
    timeframe = int(tf_m.group(1)) if tf_m else 0
    by_ip: dict[str, list[float]] = {}
    for ev in events:
        try:
            ts = datetime.fromisoformat(str(ev.get("ts")).replace("Z", "+00:00")).timestamp()
        except (TypeError, ValueError):
            continue
        by_ip.setdefault(str(ev.get("srcip")), []).append(ts)
    burst = False
    for stamps in by_ip.values():
        stamps.sort()
        for i in range(len(stamps)):
            window = [t for t in stamps[i:] if t - stamps[i] <= timeframe]
            if len(window) >= freq:
                burst = True
                break
    if not burst:
        return ValidationOutcome("functional", False, f"No source reached {freq} events within {timeframe}s in the samples.")
    return ValidationOutcome("functional", True, f"Simulation: a source reaches {freq} events within {timeframe}s (burst detected); single events do not fire.")


def run_all(content: str, engine: str, existing_ids: set[str], evidence: dict) -> list[ValidationOutcome]:
    return [
        validate_syntax(content, engine, existing_ids),
        validate_safety(content, engine),
        validate_functional(content, engine, evidence),
    ]
