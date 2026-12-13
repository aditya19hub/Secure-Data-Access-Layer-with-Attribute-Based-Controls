"""Comprehensive unit and integration tests for the ABAC Data Access Layer."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.request import Request, urlopen

from abac_dal import (
    AccessDeniedError,
    Action,
    AuditLogger,
    Condition,
    PERSONAS,
    Policy,
    PolicyDecisionPoint,
    RESOURCE_CATALOG,
    SecureDataAccessLayer,
    make_environment,
)
from abac_dal.dashboard import create_server


class TestPolicyDecisionPoint(unittest.TestCase):
    def test_deny_overrides_allow(self) -> None:
        pdp = PolicyDecisionPoint(
            policies=[
                Policy(
                    policy_id="allow-all-test",
                    description="Allow read",
                    effect="ALLOW",
                    priority=10,
                    conditions=(Condition("action.name", "eq", "read"),),
                ),
                Policy(
                    policy_id="deny-public-test",
                    description="Deny public internet",
                    effect="DENY",
                    priority=20,
                    conditions=(Condition("environment.network_zone", "eq", "public_internet"),),
                ),
            ]
        )
        decision = pdp.evaluate(
            PERSONAS["alice_internal_analyst"],
            RESOURCE_CATALOG["partner_kpis"],
            Action(name="read"),
            make_environment("public_internet_untrusted"),
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.effect, "DENY")
        self.assertIn("deny-public-test", decision.matched_deny_policies)
        self.assertIn("allow-all-test", decision.matched_allow_policies)

    def test_implicit_deny_when_no_policy_matches(self) -> None:
        pdp = PolicyDecisionPoint(policies=[])
        decision = pdp.evaluate(
            PERSONAS["alice_internal_analyst"],
            RESOURCE_CATALOG["partner_kpis"],
            Action(name="read"),
            make_environment("corp_vpn_day"),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("Implicit deny", decision.reason)


class TestPersonaScenariosAndPEP(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.audit_path = Path(self.tmpdir.name) / "audit.jsonl"
        self.dal = SecureDataAccessLayer(audit_logger=AuditLogger(log_path=self.audit_path))

    def tearDown(self) -> None:
        self.dal.data_store.close()
        self.tmpdir.cleanup()

    def test_internal_analyst_masked_pii_and_clearance(self) -> None:
        alice = PERSONAS["alice_internal_analyst"]
        vpn_day = make_environment("corp_vpn_day")

        # Multi-tenant sales_events: sees both acme and globex
        sales = self.dal.access(alice, "sales_events", "read", vpn_day)
        self.assertTrue(sales.decision.allowed)
        tenants = {r["tenant_id"] for r in sales.rows}
        self.assertEqual(tenants, {"acme", "globex"})

        # EU customer_profiles: allowed, but email & phone are masked
        profiles = self.dal.access(alice, "customer_profiles", "read", vpn_day)
        self.assertTrue(profiles.decision.allowed)
        self.assertTrue(any(o.startswith("mask_pii=") for o in profiles.obligations_applied))
        for row in profiles.rows:
            self.assertIn("***@", row["email"])
            self.assertTrue(row["phone"].startswith("***-"))

        # Restricted financial_ledger: denied (clearance 3 < 4)
        ledger = self.dal.access(alice, "financial_ledger", "read", vpn_day)
        self.assertFalse(ledger.decision.allowed)
        self.assertEqual(ledger.rows, ())

        # Public internet access to internal sales_events: denied
        pub = self.dal.access(alice, "sales_events", "read", make_environment("public_internet_untrusted"))
        self.assertFalse(pub.decision.allowed)
        self.assertIn("deny-untrusted-public-sensitive", pub.decision.matched_deny_policies)

    def test_finance_exec_unmasked_and_eu_residency_deny(self) -> None:
        marcus = PERSONAS["marcus_finance_exec"]
        vpn_day = make_environment("corp_vpn_day")

        # Unmasked access to Restricted financial_ledger on trusted device
        ledger = self.dal.access(marcus, "financial_ledger", "read", vpn_day)
        self.assertTrue(ledger.decision.allowed)
        self.assertEqual(len(ledger.rows), 3)
        self.assertTrue(ledger.rows[0]["tax_id"].startswith("US-EIN-"))

        # Untrusted device denied on Restricted table
        untrusted = self.dal.access(
            marcus,
            "financial_ledger",
            "read",
            make_environment("corp_vpn_day", device_trusted=False),
        )
        self.assertFalse(untrusted.decision.allowed)
        self.assertIn("deny-untrusted-device-restricted", untrusted.decision.matched_deny_policies)

        # EU customer_profiles denied due to regional data residency
        eu_res = self.dal.access(marcus, "customer_profiles", "read", vpn_day)
        self.assertFalse(eu_res.decision.allowed)
        self.assertIn("deny-data-residency-mismatch", eu_res.decision.matched_deny_policies)

    def test_external_partner_tenant_isolation_and_context_controls(self) -> None:
        priya = PERSONAS["priya_acme_partner"]
        gw_day = make_environment("partner_gateway_day")

        # Strictly scoped to acme rows only
        sales = self.dal.access(priya, "sales_events", "read", gw_day)
        self.assertTrue(sales.decision.allowed)
        self.assertTrue(len(sales.rows) > 0)
        self.assertEqual({r["tenant_id"] for r in sales.rows}, {"acme"})

        # Customer profiles: acme rows only AND PII masked
        profiles = self.dal.access(priya, "customer_profiles", "read", gw_day)
        self.assertTrue(profiles.decision.allowed)
        self.assertEqual({r["tenant_id"] for r in profiles.rows}, {"acme"})
        for row in profiles.rows:
            self.assertIn("***@", row["email"])

        # Exporting PII as external partner is denied
        export_res = self.dal.access(priya, "customer_profiles", "export", gw_day)
        self.assertFalse(export_res.decision.allowed)
        self.assertIn("deny-external-export-pii", export_res.decision.matched_deny_policies)

        # After-hours confidential access denied (02:00 UTC)
        after_hours = self.dal.access(priya, "customer_profiles", "read", make_environment("partner_after_hours"))
        self.assertFalse(after_hours.decision.allowed)
        self.assertIn("deny-external-after-hours-confidential", after_hours.decision.matched_deny_policies)

    def test_contractor_and_suspended_user_controls(self) -> None:
        liam = PERSONAS["liam_globex_contractor"]
        gw_day = make_environment("partner_gateway_day")

        # Allowed globex-only sales_events
        sales = self.dal.access(liam, "sales_events", "read", gw_day)
        self.assertTrue(sales.decision.allowed)
        self.assertEqual({r["tenant_id"] for r in sales.rows}, {"globex"})

        # Aggregate works and stays tenant-scoped
        agg = self.dal.access(liam, "sales_events", "aggregate", gw_day)
        self.assertTrue(agg.decision.allowed)
        self.assertEqual(len(agg.rows), 1)
        self.assertEqual(agg.rows[0]["tenant_id"], "globex")

        # Denied cross-tenant single-tenant table
        with self.assertRaises(AccessDeniedError):
            self.dal.access_or_raise(liam, "acme_custom_forecast", "read", gw_day)

        # Denied contractor export
        exp = self.dal.access(liam, "sales_events", "export", gw_day)
        self.assertFalse(exp.decision.allowed)
        self.assertIn("deny-contractor-write-export", exp.decision.matched_deny_policies)

        # Suspended user denied even on public KPIs
        zoe = PERSONAS["zoe_suspended_user"]
        zoe_res = self.dal.access(zoe, "partner_kpis", "read", make_environment("corp_vpn_day"))
        self.assertFalse(zoe_res.decision.allowed)
        self.assertIn("deny-suspended-user", zoe_res.decision.matched_deny_policies)

        # MFA required when Confidential is requested without MFA
        priya_no_mfa = replace(PERSONAS["priya_acme_partner"], mfa_verified=False)
        mfa_res = self.dal.access(priya_no_mfa, "customer_profiles", "read", gw_day)
        self.assertFalse(mfa_res.decision.allowed)
        self.assertIn("deny-mfa-required-confidential", mfa_res.decision.matched_deny_policies)

    def test_audit_logging_persists_full_context(self) -> None:
        self.dal.access(PERSONAS["alice_internal_analyst"], "sales_events", "read", make_environment("corp_vpn_day"))
        self.dal.access(PERSONAS["zoe_suspended_user"], "partner_kpis", "read", make_environment("corp_vpn_day"))

        lines = self.audit_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 2)
        records = [json.loads(line) for line in lines]
        self.assertEqual(records[0]["decision"], "ALLOW")
        self.assertEqual(records[0]["rows_returned"], 5)
        self.assertEqual(records[1]["decision"], "DENY")
        self.assertEqual(records[1]["rows_returned"], 0)

        stats = self.dal.audit_logger.get_stats()
        self.assertEqual(stats["total_requests"], 2)
        self.assertEqual(stats["allow_count"], 1)
        self.assertEqual(stats["deny_count"], 1)


class TestDashboardServer(unittest.TestCase):
    def test_dashboard_http_endpoints(self) -> None:
        server = create_server(host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/") as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("ABAC Secure Data Access Layer", html)

            with urlopen(f"http://127.0.0.1:{port}/api/bootstrap") as resp:
                self.assertEqual(resp.status, 200)
                boot = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(len(boot["personas"]), 4)
                self.assertGreaterEqual(len(boot["resources"]), 5)

            req = Request(
                f"http://127.0.0.1:{port}/api/evaluate",
                data=json.dumps(
                    {
                        "subject": PERSONAS["priya_acme_partner"].to_dict(),
                        "resource_id": "customer_profiles",
                        "action": "read",
                        "environment": {
                            "network_zone": "partner_gateway",
                            "hour_utc": 14,
                            "device_trusted": True,
                        },
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                payload = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(payload["result"]["decision"]["allowed"])
                self.assertEqual(
                    {r["tenant_id"] for r in payload["result"]["rows"]},
                    {"acme"},
                )

            with urlopen(f"http://127.0.0.1:{port}/api/audit") as resp:
                audit_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(audit_data["stats"]["total_requests"], 1)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
