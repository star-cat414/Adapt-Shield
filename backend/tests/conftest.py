"""Shared pytest fixtures and test environment isolation."""

import os

os.environ["ENVIRONMENT"] = "testing"
os.environ["LOG_LEVEL"] = "WARNING"
os.environ["CORS_ORIGINS"] = '["http://localhost:3000"]'
os.environ["DATABASE_URL"] = (
    "postgresql+psycopg://air_test:not-a-real-password@127.0.0.1:5432/"
    "automated_incident_response_test"
)
os.environ["DATABASE_CONNECT_TIMEOUT_SECONDS"] = "1"
# Deterministic, non-production signing key used only by the test process.
os.environ["JWT_SECRET_KEY"] = "test-only-jwt-signing-key-do-not-use-outside-tests"
os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "15"
os.environ["AUTH_COOKIE_SECURE"] = "false"
# Keep the suite independent of a developer's local .env. Integration toggles
# default to the safe/off state; tests that need them on pass explicit Settings.
os.environ["WAZUH_SYNC_ENABLED"] = "false"
os.environ["INCIDENT_AUTO_CORRELATION_ENABLED"] = "false"
os.environ["VIRUSTOTAL_ENABLED"] = "false"
os.environ["TELEGRAM_ENABLED"] = "false"

# PostgreSQL integration tests read TEST_DATABASE_URL directly from the caller's
# environment. They are skipped when it is unset, so the default unit-test run never
# needs a live database.

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings

get_settings.cache_clear()


@pytest.fixture(scope="session")
def client() -> TestClient:
    from app.main import app

    with TestClient(app) as test_client:
        yield test_client
