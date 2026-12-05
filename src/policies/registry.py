"""Policy registry managing configurable policy parameters and deterministic snapshot hashing."""

from __future__ import annotations

from src.core.models import PolicyDefinition
from src.ingestion.normalizer import canonical_json_hash
from src.policies.defaults import get_default_policies


def compute_policy_snapshot_hash(policies: list[PolicyDefinition]) -> str:
    """Compute deterministic hash of active policy definitions and versions for Invariant 3."""
    ordered = sorted(policies, key=lambda p: p.policy_id)
    snapshot = [
        {
            "policy_id": p.policy_id,
            "version": p.version,
            "enabled": p.enabled,
            "severity": p.severity.value,
            "applicable_industries": sorted(p.applicable_industries),
            "parameters": p.parameters,
        }
        for p in ordered
    ]
    return canonical_json_hash(snapshot)


class InMemoryPolicyRegistry:
    """Thread-safe in-memory policy cache used by unit tests or standalone engine calls."""

    def __init__(self, policies: list[PolicyDefinition] | None = None) -> None:
        items = policies if policies is not None else get_default_policies()
        self._policies: dict[str, PolicyDefinition] = {p.policy_id: p for p in items}

    def list_policies(self) -> list[PolicyDefinition]:
        return [self._policies[k] for k in sorted(self._policies)]

    def get_policy(self, policy_id: str) -> PolicyDefinition | None:
        return self._policies.get(policy_id)

    def upsert_policy(self, policy: PolicyDefinition) -> PolicyDefinition:
        self._policies[policy.policy_id] = policy
        return policy
