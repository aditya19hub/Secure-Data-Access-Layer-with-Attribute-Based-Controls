"""SQLite-backed multi-tenant analytics data store and resource catalog."""

from __future__ import annotations

import sqlite3
from typing import Any

from abac_dal.models import Classification, Resource


RESOURCE_CATALOG: dict[str, Resource] = {
    "partner_kpis": Resource(
        resource_id="partner_kpis",
        display_name="Partner KPI Summary",
        tenant_id="multi-tenant",
        classification=Classification.PUBLIC,
        domain="analytics",
        contains_pii=False,
        pii_columns=(),
        region="GLOBAL",
        owner_department="analytics",
        description="Public/aggregated quarterly partner KPIs across tenants.",
    ),
    "sales_events": Resource(
        resource_id="sales_events",
        display_name="Multi-Tenant Sales Events",
        tenant_id="multi-tenant",
        classification=Classification.INTERNAL,
        domain="sales",
        contains_pii=False,
        pii_columns=(),
        region="US",
        owner_department="sales",
        description="Transaction-level regional sales events for Acme and Globex.",
    ),
    "customer_profiles": Resource(
        resource_id="customer_profiles",
        display_name="EU Customer Profiles (PII)",
        tenant_id="multi-tenant",
        classification=Classification.CONFIDENTIAL,
        domain="crm",
        contains_pii=True,
        pii_columns=("email", "phone"),
        region="EU",
        owner_department="crm",
        description="Confidential EU customer accounts containing PII columns.",
    ),
    "financial_ledger": Resource(
        resource_id="financial_ledger",
        display_name="Internal Financial Ledger",
        tenant_id="internal",
        classification=Classification.RESTRICTED,
        domain="finance",
        contains_pii=True,
        pii_columns=("tax_id", "bank_account"),
        region="US",
        owner_department="finance",
        description="Restricted corporate revenue, payouts, and tax identifiers.",
    ),
    "acme_custom_forecast": Resource(
        resource_id="acme_custom_forecast",
        display_name="Acme Dedicated Forecast",
        tenant_id="acme",
        classification=Classification.CONFIDENTIAL,
        domain="sales",
        contains_pii=False,
        pii_columns=(),
        region="US",
        owner_department="partner_bi",
        description="Single-tenant proprietary demand forecast owned by Acme.",
    ),
}


class AnalyticsDataStore:
    """In-memory or file-backed SQLite store with sample multi-tenant tables."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema_and_seed()

    def _init_schema_and_seed(self) -> None:
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS partner_kpis (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                quarter TEXT NOT NULL,
                active_users INTEGER NOT NULL,
                conversion_rate REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sales_events (
                event_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                product TEXT NOT NULL,
                amount_usd REAL NOT NULL,
                region TEXT NOT NULL,
                event_date TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS customer_profiles (
                customer_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL,
                tier TEXT NOT NULL,
                country TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS financial_ledger (
                entry_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                cost_center TEXT NOT NULL,
                gross_amount_usd REAL NOT NULL,
                tax_id TEXT NOT NULL,
                bank_account TEXT NOT NULL,
                fiscal_period TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS acme_custom_forecast (
                forecast_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                sku TEXT NOT NULL,
                projected_units INTEGER NOT NULL,
                confidence REAL NOT NULL
            );
            """
        )

        # Idempotent seed
        if cur.execute("SELECT COUNT(*) FROM partner_kpis").fetchone()[0] == 0:
            cur.executemany(
                "INSERT INTO partner_kpis VALUES (?, ?, ?, ?, ?)",
                [
                    (1, "acme", "2026-Q3", 14200, 0.048),
                    (2, "acme", "2026-Q4", 16850, 0.053),
                    (3, "globex", "2026-Q3", 9100, 0.039),
                    (4, "globex", "2026-Q4", 10400, 0.041),
                ],
            )
            cur.executemany(
                "INSERT INTO sales_events VALUES (?, ?, ?, ?, ?, ?)",
                [
                    ("SE-101", "acme", "CloudSync Pro", 12500.00, "US-EAST", "2026-12-01"),
                    ("SE-102", "acme", "DataVault Enterprise", 28400.00, "US-WEST", "2026-12-03"),
                    ("SE-103", "acme", "EdgeStream", 6200.00, "US-EAST", "2026-12-07"),
                    ("SE-201", "globex", "Telemetry Core", 9800.00, "US-CENTRAL", "2026-12-02"),
                    ("SE-202", "globex", "Telemetry Pro", 15300.00, "US-WEST", "2026-12-06"),
                ],
            )
            cur.executemany(
                "INSERT INTO customer_profiles VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    ("C-9001", "acme", "Elena Rostova", "elena.rostova@acme-client.eu", "+49-30-5550192", "Enterprise", "DE"),
                    ("C-9002", "acme", "Lucas Meyer", "lucas.meyer@nordic.eu", "+46-8-5550148", "Growth", "SE"),
                    ("C-9501", "globex", "Claire Dubois", "claire.dubois@globex-eu.fr", "+33-1-5550188", "Enterprise", "FR"),
                    ("C-9502", "globex", "Marco Rossi", "marco.rossi@italia.it", "+39-02-5550111", "Starter", "IT"),
                ],
            )
            cur.executemany(
                "INSERT INTO financial_ledger VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    ("FIN-001", "internal", "CC-CLOUD-INFRA", 420500.00, "US-EIN-94-3381920", "ACCT-8841-0092", "2026-12"),
                    ("FIN-002", "internal", "CC-PARTNER-PAYOUT", 185000.00, "US-EIN-94-7712044", "ACCT-8841-4410", "2026-12"),
                    ("FIN-003", "internal", "CC-EXEC-RESERVE", 95000.00, "US-EIN-94-1109821", "ACCT-8841-9901", "2026-12"),
                ],
            )
            cur.executemany(
                "INSERT INTO acme_custom_forecast VALUES (?, ?, ?, ?, ?)",
                [
                    ("FC-01", "acme", "SKU-CLOUDSYNC-2027", 4500, 0.91),
                    ("FC-02", "acme", "SKU-DATAVAULT-2027", 1900, 0.87),
                ],
            )
            self._conn.commit()

    def get_table_columns(self, table_name: str) -> tuple[str, ...]:
        """Return valid column names for a catalogued table."""
        if table_name not in RESOURCE_CATALOG:
            raise KeyError(f"Unknown resource '{table_name}'.")
        cur = self._conn.execute(f"PRAGMA table_info({table_name})")
        return tuple(row[1] for row in cur.fetchall())

    def execute_query(
        self,
        table_name: str,
        action_name: str,
        columns: tuple[str, ...] | None = None,
        tenant_filter: str | None = None,
        limit: int | None = None,
    ) -> tuple[tuple[str, ...], tuple[dict[str, Any], ...]]:
        """Execute a validated, tenant-scoped SQL query against the analytics database."""
        if table_name not in RESOURCE_CATALOG:
            raise KeyError(f"Unknown resource '{table_name}'.")

        valid_cols = self.get_table_columns(table_name)
        if columns:
            unknown = [c for c in columns if c not in valid_cols]
            if unknown:
                raise ValueError(f"Unknown columns requested for '{table_name}': {unknown}")
            selected_cols = tuple(columns)
        else:
            selected_cols = valid_cols

        params: list[Any] = []
        where_clause = ""
        if tenant_filter is not None and "tenant_id" in valid_cols:
            where_clause = " WHERE tenant_id = ?"
            params.append(tenant_filter)

        if action_name == "aggregate":
            # Safe server-side tenant summary aggregation
            group_col = "tenant_id" if "tenant_id" in valid_cols else valid_cols[0]
            numeric_cols = [
                c
                for c in valid_cols
                if c in {"active_users", "amount_usd", "gross_amount_usd", "projected_units"}
            ]
            agg_parts = [group_col, "COUNT(*) AS row_count"]
            for nc in numeric_cols:
                agg_parts.append(f"ROUND(SUM({nc}), 2) AS total_{nc}")
            sql = f"SELECT {', '.join(agg_parts)} FROM {table_name}{where_clause} GROUP BY {group_col}"
            if limit is not None:
                sql += " LIMIT ?"
                params.append(int(limit))
            cur = self._conn.execute(sql, params)
            rows = tuple(dict(r) for r in cur.fetchall())
            out_cols = tuple(rows[0].keys()) if rows else tuple(
                p.split(" AS ")[-1] for p in agg_parts
            )
            return out_cols, rows

        col_sql = ", ".join(selected_cols)
        sql = f"SELECT {col_sql} FROM {table_name}{where_clause}"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))

        cur = self._conn.execute(sql, params)
        rows = tuple(dict(r) for r in cur.fetchall())
        return selected_cols, rows

    def close(self) -> None:
        self._conn.close()
