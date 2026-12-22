"""Ingestion-facing normalization built on the Phase 4 normalizer.

The Phase 4 :func:`app.integrations.wazuh.normalization.normalize_wazuh_alert`
stays strict (a document without a stable identifier is rejected, which is the
right behaviour for live search responses). The ingestion pipeline is more
forgiving: documents without a stable ID receive the deterministic fingerprint
from :mod:`.deduplicator` so they can still be deduplicated, and every result
is re-validated before it may reach PostgreSQL.
"""

from __future__ import annotations

from typing import Any

from app.integrations.wazuh.normalization import (
    InvalidWazuhAlert,
    NormalizedAlert,
    normalize_wazuh_alert,
)
from app.services.alert_ingestion.deduplicator import (
    compute_fingerprint,
    extract_stable_id,
)
from app.services.alert_ingestion.validator import validate_normalized


class InvalidAlertDocument(InvalidWazuhAlert):
    """An indexer document cannot be normalized into a storable alert."""


def _sanitize_rule_groups(groups: list[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for group in groups:
        text = str(group).strip().lower()[:128]
        if text and text not in seen:
            seen.add(text)
            cleaned.append(text)
        if len(cleaned) >= 50:
            break
    return cleaned


def normalize_for_ingestion(hit: Any) -> NormalizedAlert:
    """Normalize one indexer hit for storage, or raise InvalidAlertDocument."""

    if not isinstance(hit, dict):
        raise InvalidAlertDocument("The alert document must be an object.")
    source = hit.get("_source")
    if not isinstance(source, dict):
        raise InvalidAlertDocument("The alert document has no _source object.")

    prepared = dict(hit)
    if extract_stable_id(prepared) is None:
        prepared["_id"] = compute_fingerprint(source)

    try:
        alert = normalize_wazuh_alert(prepared)
    except InvalidWazuhAlert as exc:
        raise InvalidAlertDocument(str(exc)) from None

    alert.rule_groups = _sanitize_rule_groups(alert.rule_groups)

    errors = validate_normalized(alert)
    if errors:
        raise InvalidAlertDocument("Invalid alert document: " + "; ".join(errors))
    return alert
