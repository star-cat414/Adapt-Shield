"""Read-only Wazuh Manager and Indexer integration."""

from app.integrations.wazuh.exceptions import WazuhError, WazuhErrorCategory
from app.integrations.wazuh.indexer import WazuhIndexerClient, default_window
from app.integrations.wazuh.manager import WazuhManagerClient, validate_agent_id
from app.integrations.wazuh.normalization import (
    InvalidWazuhAlert,
    NormalizedAlert,
    alert_to_dto,
    normalize_wazuh_alert,
    severity_for_level,
)

__all__ = [
    "InvalidWazuhAlert",
    "NormalizedAlert",
    "WazuhError",
    "WazuhErrorCategory",
    "WazuhIndexerClient",
    "WazuhManagerClient",
    "alert_to_dto",
    "default_window",
    "normalize_wazuh_alert",
    "severity_for_level",
    "validate_agent_id",
]
