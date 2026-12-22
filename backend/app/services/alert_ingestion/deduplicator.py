"""Deduplication keys for Wazuh alert documents.

Primary key: the stable Wazuh document identifier (``_source.id`` or the
Indexer ``_id``), stored in the unique ``alerts.wazuh_alert_id`` column.

Fallback: when a document carries no stable identifier, a deterministic
fingerprint is derived from the stable alert attributes (timestamp, rule,
agent, decoder, location, network fields and the full log line). The
fingerprint is a SHA-256 hex digest prefixed with ``fp-`` so fallback rows are
recognizable in the database.

Limitations of the fallback (documented Phase 5 behaviour):

* Two genuinely distinct alerts that share every fingerprinted attribute
  (same timestamp, rule, agent, IPs/ports, location and log line) would be
  merged. This is accepted because such documents are indistinguishable from
  a redelivery of the same event; the original is never deleted, only the
  duplicate insert is skipped.
* Conversely, if Wazuh re-emits the same event with a different timestamp or
  log line, the fingerprint changes and a second row is created. The stable
  document ID path does not have this limitation.
* Fingerprints are only used when no stable ID exists; the vast majority of
  indexer documents carry ``_source.id``.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from app.integrations.wazuh.normalization import NormalizedAlert
from app.services.alert_ingestion.validator import validate_ip, validate_port

FINGERPRINT_PREFIX = "fp-"


def extract_stable_id(hit: dict[str, Any]) -> str | None:
    """Return the stable document identifier from an indexer hit, if present."""

    if not isinstance(hit, dict):
        return None
    source = hit.get("_source")
    if isinstance(source, dict):
        source_id = source.get("id")
        if source_id is not None and str(source_id).strip():
            return str(source_id).strip()
    hit_id = hit.get("_id")
    if hit_id is not None and str(hit_id).strip():
        return str(hit_id).strip()
    return None


def _nested(parent: Any, *keys: str) -> Any:
    current = parent
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def compute_fingerprint(source: dict[str, Any]) -> str:
    """Compute the deterministic fallback fingerprint for a ``_source`` body."""

    data = source.get("data") if isinstance(source.get("data"), dict) else {}
    canonical: dict[str, Any] = {
        "timestamp": _text(source.get("@timestamp") or source.get("timestamp")),
        "rule_id": _text(_nested(source, "rule", "id")),
        "rule_level": _nested(source, "rule", "level"),
        "rule_description": _text(_nested(source, "rule", "description")),
        "agent_id": _text(_nested(source, "agent", "id")),
        "agent_name": _text(_nested(source, "agent", "name")),
        "manager_name": _text(_nested(source, "manager", "name")),
        "decoder_name": _text(_nested(source, "decoder", "name")),
        "location": _text(source.get("location")),
        "src_ip": validate_ip(
            data.get("srcip") or data.get("src_ip") or data.get("srcIp")
        ),
        "dst_ip": validate_ip(
            data.get("dstip") or data.get("dst_ip") or data.get("dstIp")
        ),
        "src_port": validate_port(
            data.get("srcport") or data.get("src_port") or data.get("sport")
        ),
        "dst_port": validate_port(
            data.get("dstport") or data.get("dst_port") or data.get("dport")
        ),
        "protocol": _text(
            data.get("protocol") or data.get("proto") or data.get("app_protocol")
        ),
        "full_log": _text(source.get("full_log")),
    }
    payload = json.dumps(
        canonical,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
        separators=(",", ":"),
    )
    return FINGERPRINT_PREFIX + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def deduplication_key(alert: NormalizedAlert) -> str:
    """Return the unique storage key for a normalized alert."""

    return alert.wazuh_alert_id


def unique_in_batch(
    alerts: list[NormalizedAlert],
) -> tuple[list[NormalizedAlert], int]:
    """Drop repeats within one batch. Returns ``(unique, duplicate_count)``."""

    seen: set[str] = set()
    unique: list[NormalizedAlert] = []
    duplicates = 0
    for alert in alerts:
        key = deduplication_key(alert)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(alert)
    return unique, duplicates
