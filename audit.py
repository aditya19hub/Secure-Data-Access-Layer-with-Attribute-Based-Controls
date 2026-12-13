"""Structured compliance audit logging for ABAC access decisions."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
import uuid

from abac_dal.models import Action, Decision, Environment, Resource, Subject


class AuditLogger:
    """Logs all ABAC decisions to an append-only JSONL trail and in-memory buffer."""

    def __init__(self, log_path: Path | str | None = None) -> None:
        self.log_path = Path(log_path) if log_path else None
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._events: list[dict[str, Any]] = []

    def log_decision(
        self,
        subject: Subject,
        resource: Resource,
        action: Action,
        environment: Environment,
        decision: Decision,
        obligations_applied: tuple[str, ...] = (),
        rows_returned: int = 0,
    ) -> dict[str, Any]:
        """Record a complete, immutable audit event for an access check."""
        event = {
            "event_id": f"aud-{uuid.uuid4().hex[:10]}",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "request_id": environment.request_id,
            "decision": decision.effect,
            "reason": decision.reason,
            "matched_allow_policies": list(decision.matched_allow_policies),
            "matched_deny_policies": list(decision.matched_deny_policies),
            "obligations": decision.obligations,
            "obligations_applied": list(obligations_applied),
            "evaluation_ms": round(decision.evaluation_ms, 3),
            "rows_returned": rows_returned,
            "subject": {
                "user_id": subject.user_id,
                "organization": subject.organization,
                "tenant_id": subject.tenant_id,
                "department": subject.department,
                "clearance_level": subject.clearance_level,
                "is_external": subject.is_external,
                "mfa_verified": subject.mfa_verified,
                "employment_status": subject.employment_status,
            },
            "resource": {
                "resource_id": resource.resource_id,
                "tenant_id": resource.tenant_id,
                "classification": resource.classification,
                "contains_pii": resource.contains_pii,
                "region": resource.region,
            },
            "action": action.to_dict(),
            "environment": environment.to_dict(),
        }

        self._events.append(event)
        if self.log_path:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event) + "\n")
        return event

    def get_events(
        self,
        decision: str | None = None,
        user_id: str | None = None,
        resource_id: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Query recorded audit events (most recent first)."""
        events = list(self._events)
        if self.log_path and not events and self.log_path.exists():
            events = [
                json.loads(line)
                for line in self.log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        if decision:
            events = [e for e in events if e["decision"] == decision.upper()]
        if user_id:
            events = [e for e in events if e["subject"]["user_id"] == user_id]
        if resource_id:
            events = [e for e in events if e["resource"]["resource_id"] == resource_id]
        events.reverse()
        if limit is not None:
            events = events[:limit]
        return events

    def get_stats(self) -> dict[str, Any]:
        """Compute compliance summary metrics across logged events."""
        events = self.get_events()
        total = len(events)
        allows = sum(1 for e in events if e["decision"] == "ALLOW")
        denies = total - allows

        deny_policy_counts: dict[str, int] = {}
        for e in events:
            for pid in e.get("matched_deny_policies", []):
                deny_policy_counts[pid] = deny_policy_counts.get(pid, 0) + 1
            if e["decision"] == "DENY" and not e.get("matched_deny_policies"):
                deny_policy_counts["implicit-deny"] = deny_policy_counts.get("implicit-deny", 0) + 1

        return {
            "total_requests": total,
            "allow_count": allows,
            "deny_count": denies,
            "allow_rate_pct": round((allows / total) * 100, 1) if total else 0.0,
            "top_deny_reasons": sorted(
                deny_policy_counts.items(), key=lambda kv: kv[1], reverse=True
            ),
        }
