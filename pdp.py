"""Policy Decision Point (PDP) implementing ABAC evaluation with Deny-Overrides."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from abac_dal.models import (
    Action,
    Condition,
    ConditionResult,
    Decision,
    Environment,
    Policy,
    PolicyTrace,
    Resource,
    Subject,
)

DEFAULT_POLICIES_PATH = Path(__file__).with_name("policies.json")


def load_policies(path: Path | str = DEFAULT_POLICIES_PATH) -> tuple[Policy, ...]:
    """Load declarative ABAC policies from a JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    policies: list[Policy] = []
    for item in raw:
        conditions = tuple(
            Condition(
                attribute=c["attribute"],
                operator=c["operator"],
                value=c["value"],
            )
            for c in item.get("conditions", [])
        )
        policies.append(
            Policy(
                policy_id=item["policy_id"],
                description=item["description"],
                effect=item["effect"].upper(),
                priority=int(item.get("priority", 0)),
                conditions=conditions,
                obligations=dict(item.get("obligations", {})),
            )
        )
    # Sort descending by priority so higher-priority rules appear first in traces
    policies.sort(key=lambda p: p.priority, reverse=True)
    return tuple(policies)


class PolicyDecisionPoint:
    """Evaluates ABAC requests against declarative policies using Deny-Overrides."""

    def __init__(self, policies: tuple[Policy, ...] | list[Policy] | None = None) -> None:
        if policies is None:
            self.policies = load_policies()
        else:
            self.policies = tuple(sorted(policies, key=lambda p: p.priority, reverse=True))

    @staticmethod
    def _resolve_attribute(context: dict[str, Any], path: str) -> Any:
        """Resolve a dotted attribute path like 'subject.clearance_level'."""
        parts = path.split(".")
        if len(parts) != 2:
            raise ValueError(f"Invalid attribute path '{path}'; expected '<entity>.<field>'.")
        entity_key, field_name = parts
        entity = context.get(entity_key)
        if entity is None:
            raise ValueError(f"Unknown context entity '{entity_key}' in path '{path}'.")
        if not hasattr(entity, field_name):
            raise ValueError(f"Unknown attribute '{field_name}' on '{entity_key}'.")
        return getattr(entity, field_name)

    def _resolve_expected(self, context: dict[str, Any], raw_value: Any) -> Any:
        """Resolve dynamic '${entity.field}' references inside condition values."""
        if isinstance(raw_value, str) and raw_value.startswith("${") and raw_value.endswith("}"):
            ref_path = raw_value[2:-1].strip()
            return self._resolve_attribute(context, ref_path)
        return raw_value

    @staticmethod
    def _eval_operator(operator: str, actual: Any, expected: Any) -> bool:
        """Evaluate a single ABAC predicate operator."""
        if operator == "eq":
            return actual == expected
        if operator == "neq":
            return actual != expected
        if operator == "in":
            return actual in expected
        if operator == "not_in":
            return actual not in expected
        if operator == "gte":
            return actual >= expected
        if operator == "lte":
            return actual <= expected
        if operator == "gt":
            return actual > expected
        if operator == "lt":
            return actual < expected
        if operator == "contains":
            return expected in actual
        if operator == "not_contains":
            return expected not in actual
        if operator == "time_between_hours":
            start, end = expected
            return start <= actual <= end
        if operator == "time_outside_hours":
            start, end = expected
            return actual < start or actual > end
        raise ValueError(f"Unsupported condition operator: {operator}")

    @staticmethod
    def _merge_obligations(
        matched_allows: list[Policy],
        subject: Subject,
        resource: Resource,
    ) -> dict[str, Any]:
        """Conservatively combine obligations from all matched ALLOW policies."""
        tenant_filter_required = any(
            bool(p.obligations.get("tenant_row_filter", False)) for p in matched_allows
        )
        mask_pii_required = any(
            bool(p.obligations.get("mask_pii", False)) for p in matched_allows
        )
        row_caps = [
            int(p.obligations["max_rows"])
            for p in matched_allows
            if p.obligations.get("max_rows") is not None
        ]

        obligations: dict[str, Any] = {}
        if tenant_filter_required and subject.tenant_id != "*":
            obligations["tenant_row_filter"] = subject.tenant_id
        if mask_pii_required and resource.contains_pii and resource.pii_columns:
            obligations["mask_columns"] = list(resource.pii_columns)
        if row_caps:
            obligations["max_rows"] = min(row_caps)
        return obligations

    def evaluate(
        self,
        subject: Subject,
        resource: Resource,
        action: Action,
        environment: Environment,
    ) -> Decision:
        """Evaluate an access request and return a Decision with full trace."""
        start_ns = time.perf_counter_ns()
        context = {
            "subject": subject,
            "resource": resource,
            "action": action,
            "environment": environment,
        }

        traces: list[PolicyTrace] = []
        matched_allows: list[Policy] = []
        matched_denies: list[Policy] = []

        for policy in self.policies:
            cond_results: list[ConditionResult] = []
            all_passed = True
            for cond in policy.conditions:
                actual = self._resolve_attribute(context, cond.attribute)
                expected = self._resolve_expected(context, cond.value)
                passed = self._eval_operator(cond.operator, actual, expected)
                cond_results.append(
                    ConditionResult(
                        attribute=cond.attribute,
                        operator=cond.operator,
                        expected=expected,
                        actual=actual,
                        passed=passed,
                    )
                )
                if not passed:
                    all_passed = False

            traces.append(
                PolicyTrace(
                    policy_id=policy.policy_id,
                    description=policy.description,
                    effect=policy.effect,
                    matched=all_passed,
                    condition_results=tuple(cond_results),
                )
            )
            if all_passed:
                if policy.effect == "DENY":
                    matched_denies.append(policy)
                elif policy.effect == "ALLOW":
                    matched_allows.append(policy)

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

        # Deny-Overrides Combining Algorithm
        if matched_denies:
            top_deny = matched_denies[0]
            return Decision(
                effect="DENY",
                reason=f"Explicitly denied by policy '{top_deny.policy_id}': {top_deny.description}",
                matched_allow_policies=tuple(p.policy_id for p in matched_allows),
                matched_deny_policies=tuple(p.policy_id for p in matched_denies),
                obligations={},
                trace=tuple(traces),
                evaluation_ms=elapsed_ms,
            )

        if matched_allows:
            obligations = self._merge_obligations(matched_allows, subject, resource)
            allow_ids = ", ".join(p.policy_id for p in matched_allows)
            return Decision(
                effect="ALLOW",
                reason=f"Allowed by policy [{allow_ids}].",
                matched_allow_policies=tuple(p.policy_id for p in matched_allows),
                matched_deny_policies=(),
                obligations=obligations,
                trace=tuple(traces),
                evaluation_ms=elapsed_ms,
            )

        # Default Deny (Implicit)
        return Decision(
            effect="DENY",
            reason="Implicit deny: no matching ALLOW policy satisfied the request attributes.",
            matched_allow_policies=(),
            matched_deny_policies=(),
            obligations={},
            trace=tuple(traces),
            evaluation_ms=elapsed_ms,
        )
