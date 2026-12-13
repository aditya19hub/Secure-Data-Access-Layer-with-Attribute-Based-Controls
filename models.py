"""Core data models for the ABAC Policy Decision Point and Enforcement Layer."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any
import uuid


class Classification(IntEnum):
    """Data sensitivity classification levels."""

    PUBLIC = 1
    INTERNAL = 2
    CONFIDENTIAL = 3
    RESTRICTED = 4


@dataclass(frozen=True)
class Subject:
    """Attributes describing the user or service principal making a request."""

    user_id: str
    display_name: str
    organization: str
    tenant_id: str  # Specific tenant (e.g., "acme") or "*" for platform-wide internal
    department: str
    clearance_level: int  # 1..4 matching Classification
    is_external: bool
    allowed_regions: tuple[str, ...]
    mfa_verified: bool
    employment_status: str = "active"  # "active", "contractor", "suspended"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["allowed_regions"] = list(self.allowed_regions)
        return data


@dataclass(frozen=True)
class Resource:
    """Attributes describing the target data asset (table/dataset)."""

    resource_id: str
    display_name: str
    tenant_id: str  # "multi-tenant", "internal", or a specific tenant like "acme"
    classification: int  # 1..4 matching Classification
    domain: str
    contains_pii: bool
    pii_columns: tuple[str, ...] = ()
    region: str = "GLOBAL"
    owner_department: str = "analytics"
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["pii_columns"] = list(self.pii_columns)
        return data


@dataclass(frozen=True)
class Action:
    """Attributes describing the requested operation on the resource."""

    name: str  # "read", "aggregate", "export", "write", "delete"
    requested_columns: tuple[str, ...] | None = None
    row_limit: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "requested_columns": list(self.requested_columns) if self.requested_columns else None,
            "row_limit": self.row_limit,
        }


@dataclass(frozen=True)
class Environment:
    """Contextual environment attributes at request evaluation time."""

    ip_address: str = "10.10.1.25"
    network_zone: str = "corp_vpn"  # "corp_vpn", "partner_gateway", "public_internet"
    device_trusted: bool = True
    timestamp: datetime = field(default_factory=lambda: datetime(2026, 12, 13, 14, 0, tzinfo=timezone.utc))
    request_id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])

    @property
    def hour_utc(self) -> int:
        return self.timestamp.astimezone(timezone.utc).hour

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip_address": self.ip_address,
            "network_zone": self.network_zone,
            "device_trusted": self.device_trusted,
            "timestamp": self.timestamp.isoformat(),
            "hour_utc": self.hour_utc,
            "request_id": self.request_id,
        }


@dataclass(frozen=True)
class Condition:
    """A single declarative attribute predicate within a policy rule."""

    attribute: str  # e.g., "subject.clearance_level", "environment.hour_utc"
    operator: str   # eq, neq, in, not_in, gte, lte, gt, lt, contains, not_contains, time_between_hours, time_outside_hours
    value: Any      # Literal value OR reference like "${resource.classification}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Policy:
    """An ABAC policy rule with target conditions, effect, and obligations."""

    policy_id: str
    description: str
    effect: str  # "ALLOW" or "DENY"
    priority: int
    conditions: tuple[Condition, ...]
    obligations: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "description": self.description,
            "effect": self.effect,
            "priority": self.priority,
            "conditions": [c.to_dict() for c in self.conditions],
            "obligations": self.obligations,
        }


@dataclass(frozen=True)
class ConditionResult:
    """Detailed evaluation outcome of a single condition for audit/debugging."""

    attribute: str
    operator: str
    expected: Any
    actual: Any
    passed: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PolicyTrace:
    """Evaluation trace for a single policy rule."""

    policy_id: str
    description: str
    effect: str
    matched: bool
    condition_results: tuple[ConditionResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "description": self.description,
            "effect": self.effect,
            "matched": self.matched,
            "condition_results": [cr.to_dict() for cr in self.condition_results],
        }


@dataclass(frozen=True)
class Decision:
    """Final PDP evaluation decision with obligations and explainability trace."""

    effect: str  # "ALLOW" or "DENY"
    reason: str
    matched_allow_policies: tuple[str, ...]
    matched_deny_policies: tuple[str, ...]
    obligations: dict[str, Any]
    trace: tuple[PolicyTrace, ...]
    evaluation_ms: float

    @property
    def allowed(self) -> bool:
        return self.effect == "ALLOW"

    def to_dict(self) -> dict[str, Any]:
        return {
            "effect": self.effect,
            "allowed": self.allowed,
            "reason": self.reason,
            "matched_allow_policies": list(self.matched_allow_policies),
            "matched_deny_policies": list(self.matched_deny_policies),
            "obligations": self.obligations,
            "evaluation_ms": round(self.evaluation_ms, 3),
            "trace": [t.to_dict() for t in self.trace],
        }


@dataclass(frozen=True)
class AccessResult:
    """End-to-end result returned by the Policy Enforcement Point (PEP)."""

    decision: Decision
    rows: tuple[dict[str, Any], ...]
    columns: tuple[str, ...]
    obligations_applied: tuple[str, ...]
    execution_ms: float
    audit_event_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.to_dict(),
            "rows": list(self.rows),
            "columns": list(self.columns),
            "row_count": len(self.rows),
            "obligations_applied": list(self.obligations_applied),
            "execution_ms": round(self.execution_ms, 3),
            "audit_event_id": self.audit_event_id,
        }
