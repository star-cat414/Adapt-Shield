"""Phase 7 policy engine: declarative conditions, deterministic evaluation.

Decision-making only — this package never executes firewall or response
actions. Recommendations are recorded as dry-run response actions.

Intentionally import-free: eagerly importing submodules here creates a
circular import with `app.schemas.policy` (which reuses the condition
schema). Import from the submodules directly.
"""
