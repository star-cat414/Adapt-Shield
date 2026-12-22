"""Phase 5 alert ingestion: normalization, validation, deduplication, storage."""

from app.services.alert_ingestion.deduplicator import (
    compute_fingerprint,
    deduplication_key,
    extract_stable_id,
    unique_in_batch,
)
from app.services.alert_ingestion.ingestion_service import (
    INGESTION_LOCK,
    IngestionStats,
    get_ingestion_status,
    is_running,
    run_ingestion,
)
from app.services.alert_ingestion.normalizer import (
    InvalidAlertDocument,
    normalize_for_ingestion,
)
from app.services.alert_ingestion.validator import (
    validate_ip,
    validate_normalized,
    validate_port,
)

__all__ = [
    "INGESTION_LOCK",
    "IngestionStats",
    "InvalidAlertDocument",
    "compute_fingerprint",
    "deduplication_key",
    "extract_stable_id",
    "get_ingestion_status",
    "is_running",
    "normalize_for_ingestion",
    "run_ingestion",
    "unique_in_batch",
    "validate_ip",
    "validate_normalized",
    "validate_port",
]
