"""Policy-engine internal exceptions."""


class InvalidPolicyConditions(Exception):
    """Stored policy conditions fail schema validation.

    Raised when evaluating a policy whose persisted JSONB conditions were
    written outside the API validation path. The evaluator records the
    policy as non-matching with this reason instead of failing the whole
    evaluation.
    """


class PolicyEvaluationError(Exception):
    """An evaluation could not be completed (e.g. unknown alert reference)."""
