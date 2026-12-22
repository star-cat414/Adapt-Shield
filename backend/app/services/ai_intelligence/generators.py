"""Deterministic detection-rule generation from discovered patterns.

Templates per pattern type produce engine-native rule content (Suricata
alert lines, Wazuh XML rule snippets). Observed payload tokens are
sanitized (quotes/semicolons/newlines stripped) before interpolation, and
rule IDs are allocated by the caller from host+DB maxima. An optional LLM
may enrich the prose fields afterwards (see ai_provider), but rule content
always comes from these templates.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.services.ai_intelligence.miner import PatternDraft

_UNSAFE = re.compile(r'[";\n\r\\]|--')


def _clean_token(token: str) -> str:
    return _UNSAFE.sub("", token).strip()[:48]


@dataclass
class GeneratedRule:
    rule_name: str
    severity: str
    description: str
    reason: str
    expected_behavior: str
    false_positive_risks: str
    test_cases: list[dict] = field(default_factory=list)
    content: str = ""
    confidence: float | None = None


def _top_tokens(evidence: dict, defaults: tuple[str, ...], limit: int = 2) -> list[str]:
    counts: dict = evidence.get("tokens") or {}
    observed = [t for t, _ in sorted(counts.items(), key=lambda kv: -int(kv[1])) if t in defaults]
    picked = [_clean_token(t) for t in observed[:limit]]
    return [t for t in picked if t] or [_clean_token(defaults[0])]


def _suricata_rule(msg: str, buffer: str, token: str, sid: int, classtype: str) -> str:
    safe_msg = _UNSAFE.sub("", msg)[:90]
    return (
        f'alert http any any -> $HTTP_SERVERS $HTTP_PORTS '
        f'(msg:"AIR {safe_msg}"; flow:to_server,established; {buffer}; '
        f'content:"{token}"; nocase; classtype:{classtype}; sid:{sid}; rev:1;)'
    )


def generate(draft: PatternDraft, *, proposed_id: int) -> GeneratedRule:
    key = draft.pattern_key
    count = draft.event_count
    if key == "ssh-auth-failure-burst":
        return _ssh_rule(draft, proposed_id)
    if key == "web-xss-payloads":
        tokens = _top_tokens(draft.evidence, ("<script", "onerror", "javascript:", "<svg", "<iframe", "alert("))
        lines = [
            _suricata_rule(f"XSS attempt ({tok})", "http.uri", tok, proposed_id + i, "web-application-attack")
            for i, tok in enumerate(tokens)
        ]
        return GeneratedRule(
            rule_name="AIR XSS Payload Detection (Suricata)",
            severity="high",
            description="Detects cross-site scripting payloads in HTTP request URIs at the network layer, before they reach the web server.",
            reason=f"{count} stored events matched XSS rules or payload patterns in the last 30 days. Wazuh catches these in logs today; a network-layer rule also covers encrypted-log gaps and gives independent detection.",
            expected_behavior="Fires when an HTTP request URI contains the observed scripting tokens (case-insensitive).",
            false_positive_risks="Legitimate pages discussing script tags or documentation about onerror= could match. Tokens are payload-shaped (<script, onerror=, javascript:) to keep this low.",
            content="\n".join(lines) + "\n",
            test_cases=[
                {"name": "xss script tag", "input": "GET /login.php?username=<script>alert(1)</script>", "expect_match": True},
                {"name": "xss onerror", "input": "GET /search?q=<img src=x onerror=alert(1)>", "expect_match": True},
                {"name": "benign page", "input": "GET /index.html?page=home", "expect_match": False},
            ],
            confidence=0.8,
        )
    if key == "web-sqli-payloads":
        tokens = _top_tokens(draft.evidence, ("union select", "sleep(", "information_schema", "or 1=1", "drop table", "benchmark("))
        lines = [
            _suricata_rule(f"SQL injection ({tok})", "http.uri", tok, proposed_id + i, "web-application-attack")
            for i, tok in enumerate(tokens)
        ]
        return GeneratedRule(
            rule_name="AIR SQL Injection Detection (Suricata)",
            severity="high",
            description="Detects SQL injection payloads in HTTP request URIs at the network layer.",
            reason=f"{count} stored events matched SQL injection rules or payload patterns in the last 30 days. Network-layer coverage complements log-based Wazuh detection.",
            expected_behavior="Fires when an HTTP URI contains observed injection tokens such as UNION SELECT or SLEEP( (case-insensitive).",
            false_positive_risks="Search pages literally querying 'union select' or documentation could match; tokens require SQL syntax shapes, keeping risk low.",
            content="\n".join(lines) + "\n",
            test_cases=[
                {"name": "sqli union", "input": "GET /login.php?id=1 UNION SELECT user,pass FROM users", "expect_match": True},
                {"name": "sqli sleep", "input": "GET /item?id=1 AND SLEEP(5)", "expect_match": True},
                {"name": "benign search", "input": "GET /search?q=select+good+shoes", "expect_match": False},
            ],
            confidence=0.8,
        )
    if key == "web-traversal":
        tokens = _top_tokens(draft.evidence, ("../", "etc/passwd", "..;/", "boot.ini"), limit=2)
        lines = [
            _suricata_rule(f"Directory traversal ({tok})", "http.uri", tok, proposed_id + i, "attempted-admin")
            for i, tok in enumerate(tokens)
        ]
        return GeneratedRule(
            rule_name="AIR Directory Traversal Detection (Suricata)",
            severity="medium",
            description="Detects directory-traversal sequences in HTTP request URIs.",
            reason=f"{count} stored events matched traversal rules or suspicious URL patterns in the last 30 days.",
            expected_behavior="Fires when a request URI contains traversal tokens such as ../ or etc/passwd.",
            false_positive_risks="Rarely legitimate in web URIs; some APIs encode paths legitimately. Review matches before acting on them.",
            content="\n".join(lines) + "\n",
            test_cases=[
                {"name": "traversal passwd", "input": "GET /static/../../etc/passwd", "expect_match": True},
                {"name": "benign path", "input": "GET /docs/../index.html", "expect_match": True},
                {"name": "benign page", "input": "GET /about/team", "expect_match": False},
            ],
            confidence=0.75,
        )
    if key == "web-scanner-ua":
        tokens = _top_tokens(draft.evidence, ("sqlmap", "nikto", "nmap", "masscan", "zgrab"))
        lines = [
            _suricata_rule(f"Scanner user-agent ({tok})", "http.user_agent", tok, proposed_id + i, "policy-violation")
            for i, tok in enumerate(tokens)
        ]
        return GeneratedRule(
            rule_name="AIR Vulnerability Scanner Detection (Suricata)",
            severity="medium",
            description="Detects known vulnerability-scanner user-agents in HTTP requests.",
            reason=f"{count} stored events carried scanner user-agents in the last 30 days. Network-layer detection catches scanning even when applications do not log user-agents.",
            expected_behavior="Fires when the HTTP User-Agent contains a known scanner name.",
            false_positive_risks="Authorized pentests will match by design — allowlist test windows with your allowlist process if needed.",
            content="\n".join(lines) + "\n",
            test_cases=[
                {"name": "sqlmap ua", "input": "User-Agent: sqlmap/1.8.2", "expect_match": True},
                {"name": "nikto ua", "input": "User-Agent: Nikto/2.5.0", "expect_match": True},
                {"name": "browser ua", "input": "User-Agent: Mozilla/5.0 (Windows NT 10.0)", "expect_match": False},
            ],
            confidence=0.85,
        )
    if key == "network-port-scan-burst":
        content = (
            f'alert tcp any any -> $HOME_NET any '
            f'(msg:"AIR Port scan burst (SYN threshold)"; flags:S; '
            f'threshold: type both, track by_src, count 15, seconds 60; '
            f'classtype:attempted-recon; sid:{proposed_id}; rev:1;)\n'
        )
        return GeneratedRule(
            rule_name="AIR Port Scan Burst Detection (Suricata)",
            severity="medium",
            description="Detects hosts sending many initial connection attempts in a short window (possible port scanning).",
            reason=f"{count} enumeration-burst events were stored in the last 30 days. A Suricata threshold rule detects scanning at SYN speed, including targets that never complete a web request.",
            expected_behavior="Fires once per source that exceeds 15 SYN packets within 60 seconds.",
            false_positive_risks="Busy NAT gateways or misconfigured monitors can aggregate many SYNs; threshold chosen (15/min) to stay above normal bursts.",
            content=content,
            test_cases=[
                {"name": "syn burst over threshold", "input": "20 SYNs from one source in 60s", "expect_match": True},
                {"name": "normal browsing", "input": "3 SYNs from one source in 60s", "expect_match": False},
            ],
            confidence=0.7,
        )
    raise ValueError(f"No generator for pattern key: {key}")


def _ssh_rule(draft: PatternDraft, proposed_id: int) -> GeneratedRule:
    content = (
        f'<rule id="{proposed_id}" level="12" frequency="10" timeframe="120">\n'
        f'<if_matched_sid>5760</if_matched_sid>\n'
        f'<same_srcip />\n'
        f'<description>AIR: SSH authentication failure burst (possible brute force).</description>\n'
        f'<mitre><id>T1110</id></mitre>\n'
        f'<group>authentication_failures,brute_force,air_contain,</group>\n'
        f'</rule>\n'
    )
    return GeneratedRule(
        rule_name="AIR SSH Authentication Failure Burst (Wazuh)",
        severity="high",
        description="Correlates repeated SSH authentication failures from the same source into one high-severity brute-force alert tagged for the AIR response pipeline.",
        reason=f"{draft.event_count} SSH authentication-failure events were stored in the last 30 days. The built-in rule records each failure; this correlation raises one air_contain-tagged alert per burst for response processing.",
        expected_behavior="Fires once per source after 10 sshd authentication failures (rule 5760) within 120 seconds.",
        false_positive_risks="A user who forgets a password repeatedly could trigger it; the 10-in-120s threshold and per-source scoping keep this unlikely.",
        content=content,
        test_cases=[
            {"name": "burst within window", "input": "10 sshd failures from one IP in 120s", "expect_match": True},
            {"name": "slow failures", "input": "10 sshd failures from one IP over 2 hours", "expect_match": False},
            {"name": "mixed sources", "input": "10 failures split across 5 IPs", "expect_match": False},
        ],
        confidence=0.85,
    )
