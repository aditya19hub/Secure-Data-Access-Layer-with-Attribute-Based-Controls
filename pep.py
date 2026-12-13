"""Policy Enforcement Point (PEP) wrapping data store queries with ABAC & obligations."""

from __future__ import annotations

import time
from typing import Any

from abac_dal.audit import AuditLogger
from abac_dal.data_store import AnalyticsDataStore, RESOURCE_CATALOG
from abac_dal.models import AccessResult, Action, Environment, Resource, Subject
from abac_dal.pdp import PolicyDecisionPoint


class AccessDeniedError(PermissionError):
    """Raised by strict callers when the PDP returns a DENY decision."""

    def __init__(self, result: AccessResult) -> None:
        super().__init__(result.decision.reason)
        self.result = result


def mask_pii_value(column_name: str, value: Any) -> Any:
    """Apply format-preserving redaction to sensitive PII column values."""
    if value is None:
        return None
    text = str(value)
    if "@" in text:
        local, domain = text.split("@", 1)
        prefix = local[0] if local else "*"
        return f"{prefix}***@{domain}"
    if len(text) > 4:
        return f"***-{text[-4:]}"
    return "****"


class SecureDataAccessLayer:
    """Policy Enforcement Point (PEP) for multi-tenant analytics queries."""

    def __init__(
        self,
        pdp: PolicyDecisionPoint | None = None,
        data_store: AnalyticsDataStore | None = None,
        audit_logger: AuditLogger | None = None,
        catalog: dict[str, Resource] | None = None,
    ) -> None:
        self.pdp = pdp or PolicyDecisionPoint()
        self.data_store = data_store or AnalyticsDataStore()
        self.audit_logger = audit_logger or AuditLogger()
        self.catalog = catalog or RESOURCE_CATALOG

    def access(
        self,
        subject: Subject,
        resource_id: str,
        action_name: str = "read",
        environment: Environment | None = None,
        requested_columns: tuple[str, ...] | None = None,
        row_limit: int | None = None,
    ) -> AccessResult:
        """Evaluate ABAC policy, enforce obligations on data retrieval, and audit the decision."""
        start_ns = time.perf_counter_ns()
        if resource_id not in self.catalog:
            raise KeyError(f"Resource '{resource_id}' does not exist in the data catalog.")

        resource = self.catalog[resource_id]
        env = environment or Environment()
        action = Action(
            name=action_name.lower(),
            requested_columns=requested_columns,
            row_limit=row_limit,
        )

        decision = self.pdp.evaluate(subject, resource, action, env)
        if not decision.allowed:
            event = self.audit_logger.log_decision(
                subject=subject,
                resource=resource,
                action=action,
                environment=env,
                decision=decision,
                obligations_applied=(),
                rows_returned=0,
            )
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return AccessResult(
                decision=decision,
                rows=(),
                columns=(),
                obligations_applied=(),
                execution_ms=elapsed_ms,
                audit_event_id=event["event_id"],
            )

        # Enforce PDP obligations during query execution
        obligations = decision.obligations
        obligations_applied: list[str] = []

        tenant_filter = obligations.get("tenant_row_filter")
        if tenant_filter:
            obligations_applied.append(f"tenant_row_filter={tenant_filter}")

        effective_limit = row_limit
        max_rows = obligations.get("max_rows")
        if max_rows is not None:
            effective_limit = min(effective_limit, max_rows) if effective_limit else max_rows
            obligations_applied.append(f"max_rows={effective_limit}")

        cols, raw_rows = self.data_store.execute_query(
            table_name=resource_id,
            action_name=action.name,
            columns=requested_columns,
            tenant_filter=tenant_filter,
            limit=effective_limit,
        )

        mask_cols = set(obligations.get("mask_columns", []))
        active_masked = [c for c in cols if c in mask_cols]
        if active_masked and action.name != "aggregate":
            obligations_applied.append(f"mask_pii={','.join(active_masked)}")
            processed_rows = tuple(
                {
                    k: (mask_pii_value(k, v) if k in mask_cols else v)
                    for k, v in row.items()
                }
                for row in raw_rows
            )
        else:
            processed_rows = raw_rows

        event = self.audit_logger.log_decision(
            subject=subject,
            resource=resource,
            action=action,
            environment=env,
            decision=decision,
            obligations_applied=tuple(obligations_applied),
            rows_returned=len(processed_rows),
        )
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return AccessResult(
            decision=decision,
            rows=processed_rows,
            columns=cols,
            obligations_applied=tuple(obligations_applied),
            execution_ms=elapsed_ms,
            audit_event_id=event["event_id"],
        )

    def access_or_raise(
        self,
        subject: Subject,
        resource_id: str,
        action_name: str = "read",
        environment: Environment | None = None,
        requested_columns: tuple[str, ...] | None = None,
        row_limit: int | None = None,
    ) -> AccessResult:
        """Strict enforcement helper that raises AccessDeniedError when denied."""
        result = self.access(
            subject=subject,
            resource_id=resource_id,
            action_name=action_name,
            environment=environment,
            requested_columns=requested_columns,
            row_limit=row_limit,
        )
        if not result.decision.allowed:
            raise AccessDeniedError(result)
        return result
