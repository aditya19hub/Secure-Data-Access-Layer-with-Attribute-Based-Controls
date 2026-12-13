"""CLI entrypoint for demonstrating and operating the ABAC Secure Data Access Layer."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path
from typing import Any

from abac_dal import (
    AuditLogger,
    PERSONAS,
    RESOURCE_CATALOG,
    SecureDataAccessLayer,
    make_environment,
)
from abac_dal.dashboard import serve_dashboard

DEFAULT_AUDIT_LOG = Path(__file__).resolve().parent / "logs" / "audit.jsonl"


def _format_table(columns: tuple[str, ...], rows: tuple[dict[str, Any], ...], max_rows: int = 5) -> str:
    if not rows:
        return "  (0 rows)"
    shown = rows[:max_rows]
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in shown)) for c in columns}
    header = "  | " + " | ".join(c.ljust(widths[c]) for c in columns) + " |"
    sep = "  +-" + "-+-".join("-" * widths[c] for c in columns) + "-+"
    lines = [sep, header, sep]
    for r in shown:
        lines.append("  | " + " | ".join(str(r.get(c, "")).ljust(widths[c]) for c in columns) + " |")
    lines.append(sep)
    if len(rows) > max_rows:
        lines.append(f"  ... ({len(rows) - max_rows} more rows)")
    return "\n".join(lines)


def cmd_demo(args: argparse.Namespace) -> int:
    audit_path = Path(args.audit_log)
    if audit_path.exists():
        audit_path.unlink()

    dal = SecureDataAccessLayer(audit_logger=AuditLogger(log_path=audit_path))

    scenarios = [
        ("1. Internal Analyst -> Sales Events (Corp VPN, Day)", "alice_internal_analyst", "sales_events", "read", make_environment("corp_vpn_day")),
        ("2. Internal Analyst -> EU Customer Profiles (PII Masked)", "alice_internal_analyst", "customer_profiles", "read", make_environment("corp_vpn_day")),
        ("3. Internal Analyst -> Financial Ledger (Insufficient Clearance)", "alice_internal_analyst", "financial_ledger", "read", make_environment("corp_vpn_day")),
        ("4. Internal Analyst -> Sales Events from Public Internet (Zone Deny)", "alice_internal_analyst", "sales_events", "read", make_environment("public_internet_untrusted")),
        ("5. Finance Exec -> Financial Ledger (Corp VPN + Trusted Device)", "marcus_finance_exec", "financial_ledger", "read", make_environment("corp_vpn_day")),
        ("6. Finance Exec -> Financial Ledger (Untrusted Device Deny)", "marcus_finance_exec", "financial_ledger", "read", make_environment("corp_vpn_day", device_trusted=False)),
        ("7. Finance Exec -> EU Customer Profiles (GDPR Residency Deny)", "marcus_finance_exec", "customer_profiles", "read", make_environment("corp_vpn_day")),
        ("8. Acme Partner BI -> Sales Events (Tenant Row Isolation: acme)", "priya_acme_partner", "sales_events", "read", make_environment("partner_gateway_day")),
        ("9. Acme Partner BI -> Customer Profiles (Tenant Scope + PII Mask)", "priya_acme_partner", "customer_profiles", "read", make_environment("partner_gateway_day")),
        ("10. Acme Partner BI -> Export PII Profiles (Action Deny)", "priya_acme_partner", "customer_profiles", "export", make_environment("partner_gateway_day")),
        ("11. Acme Partner BI -> Confidential Profiles at 02:00 UTC (Hours Deny)", "priya_acme_partner", "customer_profiles", "read", make_environment("partner_after_hours")),
        ("12. Globex Contractor -> Partner KPIs (Tenant Scope + Row Cap)", "liam_globex_contractor", "partner_kpis", "read", make_environment("partner_gateway_day")),
        ("13. Globex Contractor -> Acme Dedicated Forecast (Cross-Tenant Deny)", "liam_globex_contractor", "acme_custom_forecast", "read", make_environment("partner_gateway_day")),
        ("14. Globex Contractor -> Export Sales Events (Contractor Export Deny)", "liam_globex_contractor", "sales_events", "export", make_environment("partner_gateway_day")),
        ("15. Suspended User -> Public KPIs (Account Status Deny)", "zoe_suspended_user", "partner_kpis", "read", make_environment("corp_vpn_day")),
    ]

    print("=" * 82)
    print("ABAC SECURE DATA ACCESS LAYER — SCENARIO DEMONSTRATION")
    print("=" * 82)

    for title, user_id, resource_id, action_name, env in scenarios:
        subject = PERSONAS[user_id]
        result = dal.access(subject, resource_id, action_name, env)
        dec = result.decision
        print(f"\n{title}")
        print(f"  Subject : {subject.display_name} [tenant={subject.tenant_id}, clr={subject.clearance_level}, mfa={subject.mfa_verified}]")
        print(f"  Request : action={action_name} resource={resource_id} | zone={env.network_zone} trusted={env.device_trusted} hour={env.hour_utc:02d}:00Z")
        print(f"  Decision: {dec.effect} ({dec.evaluation_ms:.2f} ms) | Audit={result.audit_event_id}")
        print(f"  Reason  : {dec.reason}")
        if result.obligations_applied:
            print(f"  Obligations: {', '.join(result.obligations_applied)}")
        if dec.allowed:
            print(_format_table(result.columns, result.rows))

    stats = dal.audit_logger.get_stats()
    print("\n" + "=" * 82)
    print("AUDIT COMPLIANCE SUMMARY")
    print("=" * 82)
    print(
        f"Total Requests: {stats['total_requests']} | "
        f"Allowed: {stats['allow_count']} | "
        f"Denied: {stats['deny_count']} | "
        f"Allow Rate: {stats['allow_rate_pct']}%"
    )
    print("Top Deny Policies:")
    for pid, count in stats["top_deny_reasons"]:
        print(f"  - {pid}: {count}")
    print(f"Full JSONL audit trail written to: {audit_path}")
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    if args.user not in PERSONAS:
        print(f"Unknown user '{args.user}'. Available: {', '.join(PERSONAS)}")
        return 1
    if args.resource not in RESOURCE_CATALOG:
        print(f"Unknown resource '{args.resource}'. Available: {', '.join(RESOURCE_CATALOG)}")
        return 1

    subject = PERSONAS[args.user]
    if args.mfa is not None:
        subject = replace(subject, mfa_verified=(args.mfa.lower() == "true"))
    if args.clearance is not None:
        subject = replace(subject, clearance_level=args.clearance)

    preset = "partner_gateway_day" if subject.is_external else "corp_vpn_day"
    env = make_environment(
        preset=preset,
        hour_utc=args.hour,
        network_zone=args.zone,
        device_trusted=(None if args.trusted is None else args.trusted.lower() == "true"),
    )

    dal = SecureDataAccessLayer(audit_logger=AuditLogger(log_path=args.audit_log))
    result = dal.access(subject, args.resource, args.action, env)
    dec = result.decision

    print(f"Decision   : {dec.effect}")
    print(f"Reason     : {dec.reason}")
    print(f"Obligations: {', '.join(result.obligations_applied) if result.obligations_applied else 'none'}")
    print(f"Audit ID   : {result.audit_event_id}")
    if dec.allowed:
        print("\nReturned Rows:")
        print(_format_table(result.columns, result.rows, max_rows=20))

    if args.trace:
        print("\nPolicy Evaluation Trace:")
        for t in dec.trace:
            marker = "MATCH" if t.matched else "skip "
            print(f"  [{marker}] ({t.effect:<5}) {t.policy_id}")
            for cr in t.condition_results:
                status = "PASS" if cr.passed else "FAIL"
                print(f"      {status}: {cr.attribute} {cr.operator} {cr.expected!r} (actual={cr.actual!r})")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    logger = AuditLogger(log_path=args.audit_log)
    events = logger.get_events(decision=args.decision, user_id=args.user, limit=args.limit)
    if not events:
        print("No audit events found matching filter.")
        return 0

    for ev in events:
        obs = ", ".join(ev.get("obligations_applied") or []) or "-"
        print(
            f"{ev['timestamp_utc']} | {ev['event_id']} | {ev['decision']:<5} | "
            f"user={ev['subject']['user_id']} | res={ev['resource']['resource_id']} | "
            f"act={ev['action']['name']} | zone={ev['environment']['network_zone']} | "
            f"rows={ev['rows_returned']} | obs={obs} | {ev['reason']}"
        )
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    serve_dashboard(host=args.host, port=args.port, audit_log_path=args.audit_log)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ABAC Secure Data Access Layer CLI & Dashboard"
    )
    parser.add_argument(
        "--audit-log",
        default=str(DEFAULT_AUDIT_LOG),
        help="Path to JSONL audit log file (default: logs/audit.jsonl)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run realistic multi-persona ABAC demo scenarios")

    ev = sub.add_parser("evaluate", help="Evaluate an ad-hoc access request")
    ev.add_argument("--user", required=True, choices=list(PERSONAS.keys()))
    ev.add_argument("--resource", required=True, choices=list(RESOURCE_CATALOG.keys()))
    ev.add_argument("--action", default="read", choices=["read", "aggregate", "export", "write", "delete"])
    ev.add_argument("--zone", choices=["corp_vpn", "partner_gateway", "public_internet"])
    ev.add_argument("--hour", type=int, help="UTC hour (0-23)")
    ev.add_argument("--trusted", choices=["true", "false"], help="Override device_trusted")
    ev.add_argument("--mfa", choices=["true", "false"], help="Override subject mfa_verified")
    ev.add_argument("--clearance", type=int, choices=[1, 2, 3, 4], help="Override subject clearance_level")
    ev.add_argument("--trace", action="store_true", help="Show rule-by-rule condition trace")

    au = sub.add_parser("audit", help="Inspect recorded ABAC audit events")
    au.add_argument("--decision", choices=["ALLOW", "DENY"])
    au.add_argument("--user", help="Filter by subject user_id")
    au.add_argument("--limit", type=int, default=25)

    db = sub.add_parser("dashboard", help="Start the interactive web dashboard")
    db.add_argument("--host", default="127.0.0.1")
    db.add_argument("--port", type=int, default=8080)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    handlers = {
        "demo": cmd_demo,
        "evaluate": cmd_evaluate,
        "audit": cmd_audit,
        "dashboard": cmd_dashboard,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
