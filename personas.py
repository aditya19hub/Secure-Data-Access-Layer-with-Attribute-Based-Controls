"""Realistic user personas and environment presets for ABAC simulation."""

from __future__ import annotations

from datetime import datetime, timezone

from abac_dal.models import Environment, Subject

PERSONAS: dict[str, Subject] = {
    "alice_internal_analyst": Subject(
        user_id="alice_internal_analyst",
        display_name="Alice Chen (Internal Senior Analyst)",
        organization="internal",
        tenant_id="*",
        department="analytics",
        clearance_level=3,
        is_external=False,
        allowed_regions=("US", "EU", "GLOBAL"),
        mfa_verified=True,
        employment_status="active",
    ),
    "marcus_finance_exec": Subject(
        user_id="marcus_finance_exec",
        display_name="Marcus Vance (VP Finance Controller)",
        organization="internal",
        tenant_id="*",
        department="finance",
        clearance_level=4,
        is_external=False,
        allowed_regions=("US", "GLOBAL"),  # Not cleared for EU GDPR residency
        mfa_verified=True,
        employment_status="active",
    ),
    "priya_acme_partner": Subject(
        user_id="priya_acme_partner",
        display_name="Priya Patel (Acme Partner BI Lead)",
        organization="partner-acme",
        tenant_id="acme",
        department="partner_bi",
        clearance_level=3,
        is_external=True,
        allowed_regions=("US", "EU", "GLOBAL"),
        mfa_verified=True,
        employment_status="active",
    ),
    "liam_globex_contractor": Subject(
        user_id="liam_globex_contractor",
        display_name="Liam O'Connor (Globex BI Contractor)",
        organization="partner-globex",
        tenant_id="globex",
        department="partner_bi",
        clearance_level=2,
        is_external=True,
        allowed_regions=("US", "GLOBAL"),
        mfa_verified=False,
        employment_status="contractor",
    ),
    "zoe_suspended_user": Subject(
        user_id="zoe_suspended_user",
        display_name="Zoe Kim (Suspended Former Employee)",
        organization="internal",
        tenant_id="*",
        department="finance",
        clearance_level=4,
        is_external=False,
        allowed_regions=("US", "EU", "GLOBAL"),
        mfa_verified=True,
        employment_status="suspended",
    ),
}


def make_environment(
    preset: str = "corp_vpn_day",
    hour_utc: int | None = None,
    network_zone: str | None = None,
    device_trusted: bool | None = None,
    ip_address: str | None = None,
) -> Environment:
    """Create a realistic Environment context from a preset with optional overrides."""
    presets = {
        "corp_vpn_day": {
            "ip_address": "10.24.8.42",
            "network_zone": "corp_vpn",
            "device_trusted": True,
            "hour": 14,
        },
        "partner_gateway_day": {
            "ip_address": "198.51.100.77",
            "network_zone": "partner_gateway",
            "device_trusted": True,
            "hour": 15,
        },
        "public_internet_untrusted": {
            "ip_address": "203.0.113.19",
            "network_zone": "public_internet",
            "device_trusted": False,
            "hour": 14,
        },
        "partner_after_hours": {
            "ip_address": "198.51.100.88",
            "network_zone": "partner_gateway",
            "device_trusted": True,
            "hour": 2,
        },
    }
    if preset not in presets:
        raise ValueError(f"Unknown environment preset '{preset}'. Choose from {list(presets)}")

    cfg = presets[preset]
    hr = cfg["hour"] if hour_utc is None else hour_utc
    return Environment(
        ip_address=ip_address or cfg["ip_address"],
        network_zone=network_zone or cfg["network_zone"],
        device_trusted=cfg["device_trusted"] if device_trusted is None else device_trusted,
        timestamp=datetime(2026, 12, 13, hr, 30, tzinfo=timezone.utc),
    )
