"""Application configuration loaded from environment variables and ``.env``."""

import re
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

WAZUH_INDEX_PATTERN = re.compile(r"^wazuh-alerts[a-z0-9._-]*\*?$")


class Settings(BaseSettings):
    """Runtime settings for the AIR-System backend.

    Secrets use ``SecretStr`` so accidental log statements cannot reveal them.
    The checked-in ``.env.example`` documents every supported value.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Automated Incident Response System"
    app_version: str = "0.1.0"
    environment: Literal["development", "testing", "production"] = "development"
    debug: bool = False
    api_prefix: str = "/api"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ]
    )
    log_level: str = "INFO"

    # PostgreSQL (SQLAlchemy 2.x + psycopg 3).
    database_url: SecretStr = SecretStr(
        "postgresql+psycopg://air_user:CHANGE_ME@localhost:5432/"
        "automated_incident_response"
    )
    database_pool_size: int = Field(default=5, ge=1, le=50)
    database_max_overflow: int = Field(default=10, ge=0, le=50)
    database_pool_recycle_seconds: int = Field(default=1800, ge=60)
    database_connect_timeout_seconds: int = Field(default=3, ge=1, le=30)
    database_echo: bool = False

    # Authentication (Phase 3). The secret is mandatory outside tests and must be
    # generated locally; never commit a real value.
    jwt_secret_key: SecretStr = SecretStr("")
    jwt_algorithm: Literal["HS256"] = "HS256"
    jwt_issuer: str = "air-soc-control-plane"
    access_token_expire_minutes: int = Field(default=15, ge=5, le=1440)
    auth_cookie_name: str = "air_access_token"
    csrf_cookie_name: str = "air_csrf_token"
    auth_cookie_secure: bool = False
    auth_cookie_samesite: Literal["lax", "strict"] = "lax"
    # Single-administrator deployment: when username+password are set, startup
    # ensures exactly this administrator exists (Argon2id hash in DB, never
    # plaintext). Empty values leave account provisioning to the CLI.
    initial_admin_username: str = ""
    initial_admin_email: str = ""
    initial_admin_password: SecretStr = SecretStr("")

    # Wazuh integration (Phase 4). Empty URLs mean the integration is not
    # configured; the control plane and Phase 1-3 features keep working.
    wazuh_manager_url: str = ""
    wazuh_manager_username: SecretStr = SecretStr("")
    wazuh_manager_password: SecretStr = SecretStr("")
    wazuh_indexer_url: str = ""
    wazuh_indexer_username: SecretStr = SecretStr("")
    wazuh_indexer_password: SecretStr = SecretStr("")
    wazuh_indexer_alerts_index: str = "wazuh-alerts-*"
    wazuh_ssl_verify: bool = True
    wazuh_ca_bundle: str | None = None
    wazuh_connect_timeout: float = Field(default=10.0, ge=1.0, le=120.0)
    wazuh_read_timeout: float = Field(default=30.0, ge=1.0, le=300.0)
    wazuh_max_alerts_per_sync: int = Field(default=1000, ge=1, le=10000)
    wazuh_sync_page_size: int = Field(default=200, ge=1, le=500)
    wazuh_sync_lookback_minutes: int = Field(default=60, ge=1, le=10080)
    wazuh_sync_max_window_hours: int = Field(default=24, ge=1, le=168)
    wazuh_sync_interval_seconds: int = Field(default=300, ge=30, le=86400)
    wazuh_sync_enabled: bool = False
    # Phase 15: bounded exponential backoff between failed sync attempts and
    # the SSH-tunnel TCP probe timeout used before each scheduled run.
    wazuh_sync_retry_base_seconds: int = Field(default=30, ge=5, le=3600)
    wazuh_sync_retry_max_seconds: int = Field(default=900, ge=30, le=86400)
    wazuh_sync_tunnel_probe_timeout_seconds: float = Field(default=2.0, ge=0.2, le=10.0)

    # Policy engine (Phase 7). Auto-evaluation only *records decisions*; it
    # never executes firewall or response actions.
    policy_auto_evaluation_enabled: bool = False
    protected_ips: list[str] = Field(default_factory=list)
    protected_cidrs: list[str] = Field(default_factory=list)

    # Ubuntu SSH firewall integration (Phase 8). Key-based auth only, host
    # keys always verified from the configured known_hosts file. Disabled by
    # default; dry-run by default even when enabled.
    ubuntu_ssh_host: str = ""
    ubuntu_ssh_port: int = Field(default=22, ge=1, le=65535)
    ubuntu_ssh_username: str = "ir-firewall"
    # Password auth is used only when set (preferred over key when present);
    # otherwise private-key auth via ubuntu_ssh_private_key_path is used.
    ubuntu_ssh_password: SecretStr = SecretStr("")
    ubuntu_ssh_private_key_path: str = ""
    ubuntu_ssh_known_hosts_file: str = ""
    ubuntu_ssh_connect_timeout: float = Field(default=10.0, ge=1.0, le=60.0)
    ubuntu_ssh_command_timeout: float = Field(default=15.0, ge=1.0, le=120.0)
    ubuntu_firewall_enabled: bool = False
    ubuntu_firewall_dry_run: bool = True
    # AI attack intelligence (Phase 17). Optional LLM enrichment of generated
    # recommendations; deterministic template generators always work without
    # a provider. Credentials stay backend-only and are never sent upstream
    # with infrastructure secrets (only sanitized aggregates).
    ai_enabled: bool = False
    ai_api_key: SecretStr = SecretStr("")
    ai_base_url: str = "https://api.openai.com/v1"
    ai_model: str = ""
    ai_timeout_seconds: float = Field(default=20.0, ge=1.0, le=60.0)
    ai_discovery_min_events: int = Field(default=5, ge=2, le=1000)
    # Phase 23: in-process fixed-window limits for AI/rule mutations. Deployment
    # changes have a tighter limit than review actions.
    ai_mutation_rate_limit: int = Field(default=30, ge=1, le=1000)
    ai_deployment_rate_limit: int = Field(default=8, ge=1, le=200)
    ai_rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    # Centralized infrastructure health (SSH/UFW/WebSocket/Wazuh/...): fresh
    # SSH/helper probes are cached for this many seconds so dashboard polling
    # cannot hammer Ubuntu with repeated SSH connections.
    infrastructure_health_cache_seconds: int = Field(default=30, ge=5, le=300)
    # Network monitoring (Phase 18): Kali host resolution for availability
    # checks. KALI_HOST wins when set; otherwise the IPv4 for KALI_MAC is
    # read passively from the Windows ARP cache. Empty = unknown.
    kali_host: str = ""
    kali_mac: str = ""
    # Security Testing Center (Phase 19): scan jobs run on the Kali VM over
    # key-verified SSH (dedicated key, forced-command runner).
    kali_ssh_username: str = "kali"
    kali_ssh_private_key_path: str = ""
    kali_ssh_known_hosts_file: str = ""
    ai_scan_allowed_targets: str = ""
    host_metrics_enabled: bool = False
    host_metrics_ssh_username: str = "ir-metrics"
    host_metrics_ssh_private_key_path: str = ""

    # Automated response engine (Phase 9). The *mode* (dry_run /
    # approval_required / auto_block) is runtime admin configuration stored
    # in system_status and always starts at dry_run; execution additionally
    # requires the Phase 8 env gates above.
    response_default_block_seconds: int = Field(default=900, ge=60, le=86_400)
    response_expiration_poll_seconds: int = Field(default=60, ge=10, le=3600)

    # VirusTotal IP reputation (Phase 16). Disabled by default: no outbound
    # request is ever made unless VIRUSTOTAL_ENABLED is true *and* an API key
    # is configured. The key is backend-only and never serialized.
    virustotal_enabled: bool = False
    virustotal_api_key: SecretStr = SecretStr("")
    virustotal_api_url: str = "https://www.virustotal.com/api/v3"
    virustotal_timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    virustotal_max_attempts: int = Field(default=2, ge=1, le=5)
    virustotal_malicious_threshold: int = Field(default=3, ge=1, le=100)
    virustotal_cache_ttl_seconds: int = Field(default=86_400, ge=0, le=604_800)

    # Telegram notifications (Phase 16). Disabled by default; an administrator
    # must provide both a bot token and a chat id. Token stays server-side.
    telegram_enabled: bool = False
    telegram_bot_token: SecretStr = SecretStr("")
    telegram_chat_id: str = ""
    telegram_timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    telegram_max_attempts: int = Field(default=2, ge=1, le=5)

    # Automatic incident correlation (Phase 16). Disabled by default; when
    # enabled it only groups alerts into incidents and never executes a
    # firewall/response action.
    incident_auto_correlation_enabled: bool = False
    incident_correlation_window_seconds: int = Field(default=3600, ge=60, le=86_400)
    incident_correlation_min_alerts: int = Field(default=3, ge=2, le=1000)
    incident_correlation_severity_threshold: int = Field(default=7, ge=0, le=15)

    # Response-time / latency monitoring (Phase 20). Real ICMP + HTTP
    # probes executed by a background worker; results persist in
    # latency_measurements and publish over the realtime hub.
    latency_monitoring_enabled: bool = True
    latency_interval_seconds: int = Field(default=10, ge=5, le=300)
    latency_ping_count: int = Field(default=4, ge=1, le=10)
    latency_probe_timeout_seconds: float = Field(default=3.0, ge=0.5, le=30.0)
    latency_slow_threshold_ms: float = Field(default=200.0, ge=10, le=60000)
    latency_critical_threshold_ms: float = Field(default=500.0, ge=10, le=60000)
    latency_packet_loss_threshold_pct: float = Field(default=50.0, ge=0, le=100)
    latency_alert_cooldown_seconds: int = Field(default=300, ge=0, le=86400)
    # Optional extra approved targets: comma-separated "key=host" pairs.
    # Built-in targets are always: ubuntu (ICMP+HTTP health), school-portal
    # (HTTP), fastapi (HTTP), postgresql (TCP). Nothing else is probed.
    latency_extra_targets: str = ""

    @field_validator("api_prefix")
    @classmethod
    def normalize_api_prefix(cls, value: str) -> str:
        value = value.strip()
        if not value.startswith("/"):
            value = f"/{value}"
        return value.rstrip("/") or "/"

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> object:
        """Accept a JSON array or a comma-separated list from the environment."""

        if isinstance(value, str) and not value.lstrip().startswith("["):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("cors_origins")
    @classmethod
    def validate_cors_origins(cls, value: list[str]) -> list[str]:
        origins = [origin.rstrip("/") for origin in value if origin.strip()]
        if not origins:
            raise ValueError("At least one CORS origin must be configured.")
        return origins

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: SecretStr) -> SecretStr:
        url = value.get_secret_value()
        if not url.startswith("postgresql+psycopg://"):
            raise ValueError(
                "DATABASE_URL must use postgresql+psycopg:// (SQLAlchemy + psycopg 3)."
            )

        try:
            parsed = make_url(url)
        except ArgumentError as exc:
            raise ValueError("DATABASE_URL is not a valid SQLAlchemy URL.") from exc

        if not parsed.database:
            raise ValueError("DATABASE_URL must include a database name.")
        if parsed.username and parsed.username.lower() in {"postgres", "postgresql"}:
            raise ValueError(
                "DATABASE_URL must not use the PostgreSQL superuser account."
            )
        return value

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret(cls, value: SecretStr) -> SecretStr:
        secret = value.get_secret_value()
        if not secret:
            raise ValueError(
                "JWT_SECRET_KEY is required. Generate one locally and place it in .env."
            )
        if "CHANGE_ME" in secret:
            raise ValueError("JWT_SECRET_KEY must not use the example placeholder.")
        if len(secret) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 characters long.")
        return value

    @field_validator("wazuh_manager_url", "wazuh_indexer_url")
    @classmethod
    def validate_wazuh_url(cls, value: str) -> str:
        """Require an absolute origin URL and remove a single trailing slash.

        An empty value means "not configured" so the rest of the control plane can
        keep running without Wazuh.
        """

        value = value.strip().rstrip("/")
        if not value:
            return ""
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(
                "Wazuh URLs must be absolute http(s) origins, for example "
                "https://192.168.56.10:55000."
            )
        if parsed.path or parsed.query or parsed.fragment:
            raise ValueError(
                "Wazuh URLs must not include a path, query string or fragment."
            )
        return value

    @field_validator("wazuh_indexer_alerts_index")
    @classmethod
    def validate_wazuh_alerts_index(cls, value: str) -> str:
        value = value.strip()
        if not WAZUH_INDEX_PATTERN.fullmatch(value):
            raise ValueError(
                "WAZUH_INDEXER_ALERTS_INDEX must be a restricted Wazuh alert index "
                "pattern such as 'wazuh-alerts-*'."
            )
        return value

    @field_validator("wazuh_ca_bundle")
    @classmethod
    def validate_wazuh_ca_bundle(cls, value: str | None) -> str | None:
        if not value:
            return None
        path = Path(value).expanduser()
        if not path.is_file():
            raise ValueError("WAZUH_CA_BUNDLE must point to an existing CA file.")
        return str(path)

    @field_validator("protected_ips", "protected_cidrs", mode="before")
    @classmethod
    def parse_protected_networks(cls, value: object) -> object:
        """Accept a JSON array or a comma-separated list from the environment."""

        if isinstance(value, str) and not value.lstrip().startswith("["):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("protected_ips", "protected_cidrs")
    @classmethod
    def validate_protected_networks(cls, values: list[str], info: object) -> list[str]:
        """Fail fast on invalid protected IP/CIDR configuration (never ignore)."""

        import ipaddress

        field_name = getattr(info, "field_name", "")
        normalized: list[str] = []
        for value in values:
            text = str(value).strip()
            if not text:
                continue
            try:
                if field_name == "protected_cidrs" or "/" in text:
                    normalized.append(str(ipaddress.ip_network(text, strict=False)))
                else:
                    normalized.append(str(ipaddress.ip_address(text)))
            except ValueError:
                label = "PROTECTED_CIDRS" if field_name == "protected_cidrs" else "PROTECTED_IPS"
                raise ValueError(f"{label} contains an invalid IP or CIDR value.") from None
        return normalized

    @field_validator("ubuntu_ssh_host")
    @classmethod
    def validate_ubuntu_ssh_host(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        if "://" in value or "/" in value or "@" in value or any(ch.isspace() for ch in value):
            raise ValueError("UBUNTU_SSH_HOST must be a bare hostname or IP address.")
        return value

    @field_validator("ubuntu_ssh_private_key_path", "ubuntu_ssh_known_hosts_file")
    @classmethod
    def validate_ubuntu_ssh_paths(cls, value: str, info: object) -> str:
        value = str(value or "").strip()
        if not value:
            return ""
        path = Path(value).expanduser()
        if not path.is_file():
            label = "UBUNTU_SSH_PRIVATE_KEY_PATH" if getattr(info, "field_name", "") == "ubuntu_ssh_private_key_path" else "UBUNTU_SSH_KNOWN_HOSTS_FILE"
            raise ValueError(f"{label} must point to an existing file.")
        return str(path)

    @field_validator("host_metrics_ssh_private_key_path")
    @classmethod
    def validate_host_metrics_key_path(cls, value: str) -> str:
        value = str(value or "").strip()
        if not value:
            return ""
        path = Path(value).expanduser()
        if not path.is_file():
            raise ValueError("HOST_METRICS_SSH_PRIVATE_KEY_PATH must point to an existing file.")
        return str(path)

    @property
    def ubuntu_ssh_configured(self) -> bool:
        return bool(
            self.ubuntu_ssh_host
            and self.ubuntu_ssh_username.strip()
            and (
                self.ubuntu_ssh_private_key_path
                or self.ubuntu_ssh_password.get_secret_value()
            )
            and self.ubuntu_ssh_known_hosts_file
        )

    @property
    def host_metrics_configured(self) -> bool:
        """Host/known-hosts reuse the firewall SSH settings; user+key are metrics-specific."""

        return bool(
            self.ubuntu_ssh_host
            and self.host_metrics_ssh_username.strip()
            and self.host_metrics_ssh_private_key_path
            and self.ubuntu_ssh_known_hosts_file
        )

    @field_validator("wazuh_connect_timeout", "wazuh_read_timeout")
    @classmethod
    def validate_wazuh_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("Wazuh timeouts must be positive.")
        return value

    @model_validator(mode="after")
    def validate_wazuh_credentials(self) -> "Settings":
        pairs = (
            (
                "WAZUH_MANAGER_URL",
                self.wazuh_manager_url,
                self.wazuh_manager_username.get_secret_value(),
                self.wazuh_manager_password.get_secret_value(),
            ),
            (
                "WAZUH_INDEXER_URL",
                self.wazuh_indexer_url,
                self.wazuh_indexer_username.get_secret_value(),
                self.wazuh_indexer_password.get_secret_value(),
            ),
        )
        for label, url, username, password in pairs:
            if url and (not username or not password):
                raise ValueError(
                    f"{label} is set, so its username and password must also be set."
                )
        return self

    @model_validator(mode="after")
    def validate_wazuh_sync_retry(self) -> "Settings":
        if self.wazuh_sync_retry_max_seconds < self.wazuh_sync_retry_base_seconds:
            raise ValueError(
                "WAZUH_SYNC_RETRY_MAX_SECONDS must be >= WAZUH_SYNC_RETRY_BASE_SECONDS."
            )
        return self

    @field_validator("virustotal_api_url")
    @classmethod
    def validate_virustotal_api_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value:
            raise ValueError("VIRUSTOTAL_API_URL must not be empty.")
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(
                "VIRUSTOTAL_API_URL must be an absolute http(s) URL such as "
                "https://www.virustotal.com/api/v3."
            )
        if parsed.query or parsed.fragment:
            raise ValueError("VIRUSTOTAL_API_URL must not include a query or fragment.")
        return value

    @field_validator("telegram_chat_id")
    @classmethod
    def validate_telegram_chat_id(cls, value: str) -> str:
        value = value.strip()
        if any(ch.isspace() for ch in value):
            raise ValueError("TELEGRAM_CHAT_ID must not contain whitespace.")
        return value

    @model_validator(mode="after")
    def validate_virustotal_config(self) -> "Settings":
        if self.virustotal_enabled and not self.virustotal_api_key.get_secret_value():
            raise ValueError(
                "VIRUSTOTAL_ENABLED requires VIRUSTOTAL_API_KEY to be configured."
            )
        return self

    @model_validator(mode="after")
    def validate_telegram_config(self) -> "Settings":
        if self.telegram_enabled and (
            not self.telegram_bot_token.get_secret_value()
            or not self.telegram_chat_id
        ):
            raise ValueError(
                "TELEGRAM_ENABLED requires TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID."
            )
        return self

    @property
    def virustotal_configured(self) -> bool:
        return bool(
            self.virustotal_enabled and self.virustotal_api_key.get_secret_value()
        )

    @property
    def telegram_configured(self) -> bool:
        return bool(
            self.telegram_enabled
            and self.telegram_bot_token.get_secret_value()
            and self.telegram_chat_id
        )

    @model_validator(mode="after")
    def validate_production_safety(self) -> "Settings":
        if self.environment != "production":
            return self
        if self.debug:
            raise ValueError("DEBUG must be disabled in production.")
        if "*" in self.cors_origins:
            raise ValueError("Wildcard CORS origins are not allowed in production.")
        if "CHANGE_ME" in self.database_url.get_secret_value():
            raise ValueError("The example database password cannot be used in production.")
        if not self.auth_cookie_secure:
            raise ValueError("AUTH_COOKIE_SECURE must be enabled in production.")
        if not self.wazuh_ssl_verify:
            raise ValueError("WAZUH_SSL_VERIFY must stay enabled in production.")
        for label, url in (
            ("WAZUH_MANAGER_URL", self.wazuh_manager_url),
            ("WAZUH_INDEXER_URL", self.wazuh_indexer_url),
        ):
            if url and not url.startswith("https://"):
                raise ValueError(f"{label} must use HTTPS in production.")
        if self.virustotal_enabled and not self.virustotal_api_url.startswith("https://"):
            raise ValueError("VIRUSTOTAL_API_URL must use HTTPS in production.")
        return self

    @property
    def wazuh_manager_configured(self) -> bool:
        return bool(self.wazuh_manager_url)

    @property
    def wazuh_indexer_configured(self) -> bool:
        return bool(self.wazuh_indexer_url)


@lru_cache
def get_settings() -> Settings:
    """Return a cached settings object for the lifetime of the process."""

    return Settings()
