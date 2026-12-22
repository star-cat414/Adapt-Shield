"""Versioned API router."""

from fastapi import APIRouter

from app.api.routes import (
    ai_intelligence,
    alerts,
    auth,
    dashboard,
    firewall,
    incidents,
    integrations,
    investigation,
    mitigations,
    network,
    notifications,
    policies,
    realtime,
    reports,
    response,
    security_testing,
    system,
    wazuh_sync,
    whitelist,
)

api_router = APIRouter()
api_router.include_router(system.router)
api_router.include_router(auth.router)
api_router.include_router(integrations.router)
api_router.include_router(alerts.router)
api_router.include_router(incidents.router)
api_router.include_router(policies.router)
api_router.include_router(firewall.router)
api_router.include_router(response.router)
api_router.include_router(dashboard.router)
api_router.include_router(investigation.router)
api_router.include_router(mitigations.router)
api_router.include_router(reports.router)
api_router.include_router(notifications.router)
api_router.include_router(wazuh_sync.router)
api_router.include_router(whitelist.router)
api_router.include_router(network.router)
api_router.include_router(security_testing.router)
api_router.include_router(ai_intelligence.ai_router)
api_router.include_router(ai_intelligence.rules_router)
api_router.include_router(ai_intelligence.adaptive_router)
api_router.include_router(ai_intelligence.security_rules_router)
