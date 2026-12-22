"""VirusTotal integration package (Phase 16)."""

from app.integrations.virustotal.client import VirusTotalClient, VirusTotalIPReport
from app.integrations.virustotal.exceptions import (
    VirusTotalError,
    VirusTotalErrorCategory,
)

__all__ = [
    "VirusTotalClient",
    "VirusTotalError",
    "VirusTotalErrorCategory",
    "VirusTotalIPReport",
]
