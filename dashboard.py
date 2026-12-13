"""Zero-dependency interactive web dashboard for the ABAC Data Access Layer."""

from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from abac_dal.audit import AuditLogger
from abac_dal.data_store import AnalyticsDataStore, RESOURCE_CATALOG
from abac_dal.models import Environment, Subject
from abac_dal.pdp import PolicyDecisionPoint
from abac_dal.pep import SecureDataAccessLayer
from abac_dal.personas import PERSONAS, make_environment

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>ABAC Secure Data Access Layer — Policy Console</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #131a2e;
    --panel-alt: #18223b;
    --border: #263354;
    --text: #e6ecf8;
    --muted: #93a3c7;
    --accent: #4f8cff;
    --allow: #19c37d;
    --allow-bg: rgba(25, 195, 125, 0.14);
    --deny: #ff5c77;
    --deny-bg: rgba(255, 92, 119, 0.14);
    --warn: #ffb020;
    --warn-bg: rgba(255, 176, 32, 0.14);
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text);
    line-height: 1.45;
  }
  header {
    padding: 18px 28px; border-bottom: 1px solid var(--border);
    background: linear-gradient(90deg, #10172b 0%, #15213e 100%);
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
  }
  header h1 { margin: 0; font-size: 19px; letter-spacing: 0.2px; }
  header .sub { font-size: 13px; color: var(--muted); }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
    border-radius: 999px; font-size: 12px; font-weight: 600;
    border: 1px solid var(--border); background: var(--panel-alt);
  }
  .pill.allow { color: var(--allow); background: var(--allow-bg); border-color: rgba(25,195,125,0.4); }
  .pill.deny { color: var(--deny); background: var(--deny-bg); border-color: rgba(255,92,119,0.4); }
  .pill.warn { color: var(--warn); background: var(--warn-bg); border-color: rgba(255,176,32,0.4); }
  .container { max-width: 1380px; margin: 0 auto; padding: 20px 24px 48px; }
  .grid-2 { display: grid; grid-template-columns: 380px 1fr; gap: 20px; align-items: start; }
  @media (max-width: 980px) { .grid-2 { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px 18px; margin-bottom: 18px;
  }
  .card h2 {
    margin: 0 0 12px; font-size: 15px; font-weight: 650; color: #f2f6ff;
    display: flex; justify-content: space-between; align-items: center;
  }
  .section-label {
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.9px;
    color: var(--accent); margin: 14px 0 8px; font-weight: 700;
  }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
  select, input[type="text"], input[type="number"] {
    width: 100%; padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--bg); color: var(--text); font-size: 13px; margin-bottom: 10px;
  }
  .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .check-row {
    display: flex; align-items: center; gap: 8px; font-size: 13px; margin: 6px 0 10px;
    color: var(--text);
  }
  .check-row input { width: 16px; height: 16px; margin: 0; }
  button.primary {
    width: 100%; padding: 10px 14px; border: none; border-radius: 8px; cursor: pointer;
    background: var(--accent); color: #fff; font-weight: 650; font-size: 14px;
    margin-top: 6px;
  }
  button.primary:hover { filter: brightness(1.1); }
  button.secondary {
    padding: 6px 11px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel-alt); color: var(--text); cursor: pointer; font-size: 12px;
  }
  .decision-banner {
    padding: 14px 16px; border-radius: 10px; border: 1px solid var(--border);
    margin-bottom: 14px; display: flex; justify-content: space-between; align-items: flex-start; gap: 12px;
  }
  .decision-banner.allow { background: var(--allow-bg); border-color: rgba(25,195,125,0.45); }
  .decision-banner.deny { background: var(--deny-bg); border-color: rgba(255,92,119,0.45); }
  .decision-title { font-size: 18px; font-weight: 750; }
  .mono { font-family: var(--mono); font-size: 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.4px; }
  tr:hover td { background: rgba(255,255,255,0.02); }
  .trace-item {
    border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
    margin-bottom: 8px; background: var(--panel-alt);
  }
  .trace-item.matched-allow { border-color: rgba(25,195,125,0.55); }
  .trace-item.matched-deny { border-color: rgba(255,92,119,0.65); }
  .cond-list { margin-top: 6px; padding-left: 14px; font-size: 12px; font-family: var(--mono); color: var(--muted); }
  .cond-pass { color: var(--allow); }
  .cond-fail { color: var(--deny); }
  .stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }
  @media (max-width: 720px) { .stats-grid { grid-template-columns: repeat(2, 1fr); } }
  .stat-box { background: var(--panel-alt); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
  .stat-val { font-size: 22px; font-weight: 750; }
  .stat-lbl { font-size: 11.5px; color: var(--muted); }
  .tabs { display: flex; gap: 8px; margin-bottom: 14px; }
  .tab-btn {
    padding: 7px 14px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel-alt); color: var(--muted); cursor: pointer; font-size: 13px; font-weight: 600;
  }
  .tab-btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .scroll-x { overflow-x: auto; }
</style>
</head>
<body>
<header>
  <div>
    <h1>ABAC Secure Data Access Layer</h1>
    <div class="sub">Multi-Tenant Analytics Policy Decision Point (PDP) &amp; Enforcement Console</div>
  </div>
  <div style="display:flex; gap:8px; align-items:center;">
    <span class="pill">Deny-Overrides Engine</span>
    <span class="pill" id="policy-count-pill">Loading policies...</span>
  </div>
</header>

<div class="container">
  <div class="stats-grid">
    <div class="stat-box"><div class="stat-val" id="stat-total">0</div><div class="stat-lbl">Audited Requests</div></div>
    <div class="stat-box"><div class="stat-val" style="color:var(--allow)" id="stat-allow">0</div><div class="stat-lbl">Allowed</div></div>
    <div class="stat-box"><div class="stat-val" style="color:var(--deny)" id="stat-deny">0</div><div class="stat-lbl">Denied</div></div>
    <div class="stat-box"><div class="stat-val" id="stat-rate">0%</div><div class="stat-lbl">Allow Rate</div></div>
  </div>

  <div class="tabs">
    <button class="tab-btn active" onclick="switchTab('playground', this)">Interactive Simulator</button>
    <button class="tab-btn" onclick="switchTab('matrix', this)">Persona &times; Table Matrix</button>
    <button class="tab-btn" onclick="switchTab('audit', this)">Audit Log Trail</button>
  </div>

  <div id="tab-playground" class="grid-2">
    <div class="card">
      <h2>Request Attributes <button class="secondary" onclick="resetPersonaAttrs()">Reset Persona</button></h2>

      <div class="section-label">1. Subject (User) Attributes</div>
      <label for="persona-select">Persona Preset</label>
      <select id="persona-select" onchange="loadSelectedPersona()"></select>

      <div class="row-2">
        <div>
          <label for="attr-tenant">Tenant ID</label>
          <input type="text" id="attr-tenant" />
        </div>
        <div>
          <label for="attr-dept">Department</label>
          <input type="text" id="attr-dept" />
        </div>
      </div>
      <div class="row-2">
        <div>
          <label for="attr-clearance">Clearance (1-4)</label>
          <select id="attr-clearance">
            <option value="1">1 - Public</option>
            <option value="2">2 - Internal</option>
            <option value="3">3 - Confidential</option>
            <option value="4">4 - Restricted</option>
          </select>
        </div>
        <div>
          <label for="attr-status">Employment Status</label>
          <select id="attr-status">
            <option value="active">active</option>
            <option value="contractor">contractor</option>
            <option value="suspended">suspended</option>
          </select>
        </div>
      </div>
      <label for="attr-regions">Allowed Regions (comma-separated)</label>
      <input type="text" id="attr-regions" />
      <div class="row-2">
        <label class="check-row"><input type="checkbox" id="attr-external" /> External User</label>
        <label class="check-row"><input type="checkbox" id="attr-mfa" /> MFA Verified</label>
      </div>

      <div class="section-label">2. Resource &amp; Action</div>
      <label for="resource-select">Target Analytics Table</label>
      <select id="resource-select"></select>
      <label for="action-select">Action</label>
      <select id="action-select">
        <option value="read">read</option>
        <option value="aggregate">aggregate</option>
        <option value="export">export</option>
        <option value="write">write</option>
      </select>

      <div class="section-label">3. Environment Context</div>
      <div class="row-2">
        <div>
          <label for="env-zone">Network Zone</label>
          <select id="env-zone">
            <option value="corp_vpn">corp_vpn</option>
            <option value="partner_gateway">partner_gateway</option>
            <option value="public_internet">public_internet</option>
          </select>
        </div>
        <div>
          <label for="env-hour">Hour (UTC 0-23)</label>
          <input type="number" id="env-hour" min="0" max="23" value="14" />
        </div>
      </div>
      <label class="check-row"><input type="checkbox" id="env-trusted" checked /> Managed / Trusted Device</label>

      <button class="primary" onclick="evaluateRequest()">Evaluate Policy &amp; Query Data</button>
    </div>

    <div>
      <div class="card" id="result-card">
        <h2>Evaluation Decision &amp; Enforcement</h2>
        <div id="decision-area" style="color:var(--muted); font-size:13px;">
          Click <strong>Evaluate Policy &amp; Query Data</strong> to run a live PDP check and SQLite query.
        </div>
      </div>

      <div class="card">
        <h2>Query Results (SQLite PEP Output) <span class="mono" id="row-count-badge"></span></h2>
        <div class="scroll-x" id="data-area" style="color:var(--muted); font-size:13px;">No query executed yet.</div>
      </div>

      <div class="card">
        <h2>Policy Evaluation Trace <span class="mono" id="trace-latency"></span></h2>
        <div id="trace-area" style="color:var(--muted); font-size:13px;">Rule-by-rule evaluation trace will appear here.</div>
      </div>
    </div>
  </div>

  <div id="tab-matrix" class="card" style="display:none;">
    <h2>Live Persona &times; Resource Access Matrix (Action: read)</h2>
    <p style="font-size:13px; color:var(--muted); margin-top:0;">
      Internal personas use <span class="mono">corp_vpn</span>; external personas use <span class="mono">partner_gateway</span> (14:00 UTC, trusted device).
    </p>
    <div class="scroll-x" id="matrix-area"></div>
  </div>

  <div id="tab-audit" class="card" style="display:none;">
    <h2>
      Compliance Audit Trail
      <span style="display:flex; gap:8px;">
        <select id="audit-filter" onchange="refreshAudit()" style="width:auto; margin:0; padding:4px 8px;">
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW only</option>
          <option value="DENY">DENY only</option>
        </select>
        <button class="secondary" onclick="refreshAudit()">Refresh</button>
      </span>
    </h2>
    <div class="scroll-x" id="audit-area"></div>
  </div>
</div>

<script>
let BOOT = null;

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, s => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
  }[s]));
}

function switchTab(name, btn) {
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  document.getElementById("tab-playground").style.display = name === "playground" ? "grid" : "none";
  document.getElementById("tab-matrix").style.display = name === "matrix" ? "block" : "none";
  document.getElementById("tab-audit").style.display = name === "audit" ? "block" : "none";
  if (name === "audit") refreshAudit();
}

async function init() {
  const res = await fetch("/api/bootstrap");
  BOOT = await res.json();
  document.getElementById("policy-count-pill").textContent = `${BOOT.policies.length} Active Policies`;

  const pSel = document.getElementById("persona-select");
  pSel.innerHTML = BOOT.personas.map(p => `<option value="${esc(p.user_id)}">${esc(p.display_name)}</option>`).join("");

  const rSel = document.getElementById("resource-select");
  rSel.innerHTML = BOOT.resources.map(r =>
    `<option value="${esc(r.resource_id)}">${esc(r.resource_id)} (Class ${r.classification}, ${r.region}${r.contains_pii ? ", PII" : ""})</option>`
  ).join("");

  loadSelectedPersona();
  renderMatrix(BOOT.matrix);
  updateStats(BOOT.stats);
  await evaluateRequest();
}

function loadSelectedPersona() {
  const uid = document.getElementById("persona-select").value;
  const p = BOOT.personas.find(x => x.user_id === uid);
  if (!p) return;
  document.getElementById("attr-tenant").value = p.tenant_id;
  document.getElementById("attr-dept").value = p.department;
  document.getElementById("attr-clearance").value = String(p.clearance_level);
  document.getElementById("attr-status").value = p.employment_status;
  document.getElementById("attr-regions").value = p.allowed_regions.join(", ");
  document.getElementById("attr-external").checked = p.is_external;
  document.getElementById("attr-mfa").checked = p.mfa_verified;
  document.getElementById("env-zone").value = p.is_external ? "partner_gateway" : "corp_vpn";
}

function resetPersonaAttrs() { loadSelectedPersona(); }

function updateStats(stats) {
  document.getElementById("stat-total").textContent = stats.total_requests;
  document.getElementById("stat-allow").textContent = stats.allow_count;
  document.getElementById("stat-deny").textContent = stats.deny_count;
  document.getElementById("stat-rate").textContent = `${stats.allow_rate_pct}%`;
}

async function evaluateRequest() {
  const uid = document.getElementById("persona-select").value;
  const basePersona = BOOT.personas.find(x => x.user_id === uid);
  const payload = {
    subject: {
      user_id: uid,
      display_name: basePersona ? basePersona.display_name : uid,
      organization: basePersona ? basePersona.organization : "custom",
      tenant_id: document.getElementById("attr-tenant").value.trim(),
      department: document.getElementById("attr-dept").value.trim(),
      clearance_level: parseInt(document.getElementById("attr-clearance").value, 10),
      is_external: document.getElementById("attr-external").checked,
      allowed_regions: document.getElementById("attr-regions").value.split(",").map(s => s.trim()).filter(Boolean),
      mfa_verified: document.getElementById("attr-mfa").checked,
      employment_status: document.getElementById("attr-status").value
    },
    resource_id: document.getElementById("resource-select").value,
    action: document.getElementById("action-select").value,
    environment: {
      network_zone: document.getElementById("env-zone").value,
      hour_utc: parseInt(document.getElementById("env-hour").value, 10),
      device_trusted: document.getElementById("env-trusted").checked
    }
  };

  const res = await fetch("/api/evaluate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  renderResult(data.result);
  updateStats(data.stats);
}

function renderResult(result) {
  const dec = result.decision;
  const isAllow = dec.allowed;
  const obTags = (result.obligations_applied || []).map(o => `<span class="pill warn">${esc(o)}</span>`).join(" ");
  document.getElementById("decision-area").innerHTML = `
    <div class="decision-banner ${isAllow ? "allow" : "deny"}">
      <div>
        <div class="decision-title" style="color:var(--${isAllow ? "allow" : "deny"})">${esc(dec.effect)}</div>
        <div style="font-size:13.5px; margin-top:4px;">${esc(dec.reason)}</div>
        <div style="margin-top:8px; display:flex; gap:6px; flex-wrap:wrap;">
          <span class="pill mono">audit: ${esc(result.audit_event_id)}</span>
          <span class="pill mono">exec: ${result.execution_ms} ms</span>
          ${obTags}
        </div>
      </div>
    </div>
  `;

  document.getElementById("row-count-badge").textContent = `${result.row_count} row(s)`;
  if (!isAllow) {
    document.getElementById("data-area").innerHTML = `<div style="color:var(--deny);">Access denied by PDP — 0 rows returned.</div>`;
  } else if (result.rows.length === 0) {
    document.getElementById("data-area").innerHTML = `<div>Query allowed, 0 rows matched filter.</div>`;
  } else {
    const cols = result.columns;
    document.getElementById("data-area").innerHTML = `
      <table>
        <thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join("")}</tr></thead>
        <tbody>
          ${result.rows.map(r => `<tr>${cols.map(c => `<td class="mono">${esc(r[c])}</td>`).join("")}</tr>`).join("")}
        </tbody>
      </table>
    `;
  }

  document.getElementById("trace-latency").textContent = `${dec.evaluation_ms} ms`;
  document.getElementById("trace-area").innerHTML = dec.trace.map(t => {
    const cls = t.matched ? (t.effect === "ALLOW" ? "matched-allow" : "matched-deny") : "";
    const badge = t.matched
      ? `<span class="pill ${t.effect === "ALLOW" ? "allow" : "deny"}">MATCHED (${t.effect})</span>`
      : `<span class="pill">not matched</span>`;
    const conds = t.condition_results.map(c =>
      `<li class="${c.passed ? "cond-pass" : "cond-fail"}">${c.passed ? "PASS" : "FAIL"}: ${esc(c.attribute)} ${esc(c.operator)} ${esc(JSON.stringify(c.expected))} (actual=${esc(JSON.stringify(c.actual))})</li>`
    ).join("");
    return `
      <div class="trace-item ${cls}">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
          <div><strong class="mono">${esc(t.policy_id)}</strong> <span style="color:var(--muted); font-size:12px;">— ${esc(t.description)}</span></div>
          ${badge}
        </div>
        <ul class="cond-list">${conds}</ul>
      </div>
    `;
  }).join("");
}

function renderMatrix(matrix) {
  const resources = BOOT.resources.map(r => r.resource_id);
  document.getElementById("matrix-area").innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Persona</th>
          ${resources.map(r => `<th>${esc(r)}</th>`).join("")}
        </tr>
      </thead>
      <tbody>
        ${matrix.map(row => `
          <tr>
            <td><strong>${esc(row.display_name)}</strong><div class="mono" style="color:var(--muted)">tenant=${esc(row.tenant_id)}, clr=${row.clearance_level}</div></td>
            ${resources.map(r => {
              const cell = row.cells[r];
              const ob = cell.obligations.length ? `<div class="mono" style="font-size:11px; color:var(--warn); margin-top:3px;">${esc(cell.obligations.join(", "))}</div>` : "";
              return `<td><span class="pill ${cell.allowed ? "allow" : "deny"}">${cell.allowed ? "ALLOW" : "DENY"}</span>${ob}</td>`;
            }).join("")}
          </tr>
        `).join("")}
      </tbody>
    </table>
  `;
}

async function refreshAudit() {
  const dec = document.getElementById("audit-filter").value;
  const qs = dec ? `?decision=${encodeURIComponent(dec)}` : "";
  const res = await fetch("/api/audit" + qs);
  const data = await res.json();
  updateStats(data.stats);
  document.getElementById("audit-area").innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Event</th><th>Decision</th><th>Subject</th><th>Resource</th><th>Action</th><th>Zone / Hour</th><th>Obligations / Reason</th><th>Rows</th>
        </tr>
      </thead>
      <tbody>
        ${data.events.map(e => `
          <tr>
            <td class="mono">${esc(e.event_id)}</td>
            <td><span class="pill ${e.decision === "ALLOW" ? "allow" : "deny"}">${esc(e.decision)}</span></td>
            <td class="mono">${esc(e.subject.user_id)}<br/><span style="color:var(--muted)">tenant=${esc(e.subject.tenant_id)}</span></td>
            <td class="mono">${esc(e.resource.resource_id)}</td>
            <td class="mono">${esc(e.action.name)}</td>
            <td class="mono">${esc(e.environment.network_zone)} @ ${e.environment.hour_utc}:00Z</td>
            <td style="font-size:12px;">${e.decision === "ALLOW" ? esc((e.obligations_applied || []).join("; ") || "Full access") : esc(e.reason)}</td>
            <td class="mono">${e.rows_returned}</td>
          </tr>
        `).join("")}
      </tbody>
    </table>
  `;
}

init();
</script>
</body>
</html>
"""


def build_access_matrix(dal: SecureDataAccessLayer) -> list[dict[str, Any]]:
    """Compute a non-audited preview matrix of Persona x Resource for the UI."""
    rows: list[dict[str, Any]] = []
    for persona in PERSONAS.values():
        env = make_environment("partner_gateway_day" if persona.is_external else "corp_vpn_day")
        cells: dict[str, Any] = {}
        for res_id, resource in dal.catalog.items():
            from abac_dal.models import Action

            dec = dal.pdp.evaluate(persona, resource, Action(name="read"), env)
            obs = []
            if "tenant_row_filter" in dec.obligations:
                obs.append(f"tenant={dec.obligations['tenant_row_filter']}")
            if "mask_columns" in dec.obligations:
                obs.append(f"mask={','.join(dec.obligations['mask_columns'])}")
            if "max_rows" in dec.obligations:
                obs.append(f"cap={dec.obligations['max_rows']}")
            cells[res_id] = {"allowed": dec.allowed, "obligations": obs}
        rows.append(
            {
                "user_id": persona.user_id,
                "display_name": persona.display_name,
                "tenant_id": persona.tenant_id,
                "clearance_level": persona.clearance_level,
                "cells": cells,
            }
        )
    return rows


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    audit_log_path: Path | str | None = None,
) -> ThreadingHTTPServer:
    """Create the dashboard HTTP server bound to a SecureDataAccessLayer instance."""
    audit_logger = AuditLogger(log_path=audit_log_path)
    dal = SecureDataAccessLayer(
        pdp=PolicyDecisionPoint(),
        data_store=AnalyticsDataStore(),
        audit_logger=audit_logger,
    )

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, payload: Any, status: int = 200) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep console clean

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/":
                self._send_html(DASHBOARD_HTML)
                return
            if parsed.path == "/api/bootstrap":
                self._send_json(
                    {
                        "personas": [p.to_dict() for p in PERSONAS.values()],
                        "resources": [r.to_dict() for r in RESOURCE_CATALOG.values()],
                        "policies": [p.to_dict() for p in dal.pdp.policies],
                        "matrix": build_access_matrix(dal),
                        "stats": dal.audit_logger.get_stats(),
                    }
                )
                return
            if parsed.path == "/api/audit":
                qs = parse_qs(parsed.query)
                decision = qs.get("decision", [None])[0]
                self._send_json(
                    {
                        "events": dal.audit_logger.get_events(decision=decision, limit=100),
                        "stats": dal.audit_logger.get_stats(),
                    }
                )
                return
            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/api/evaluate":
                self._send_json({"error": "Not found"}, status=404)
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            data = json.loads(raw)

            s = data["subject"]
            subject = Subject(
                user_id=s["user_id"],
                display_name=s.get("display_name", s["user_id"]),
                organization=s.get("organization", "custom"),
                tenant_id=s["tenant_id"],
                department=s["department"],
                clearance_level=int(s["clearance_level"]),
                is_external=bool(s["is_external"]),
                allowed_regions=tuple(s.get("allowed_regions", ["GLOBAL"])),
                mfa_verified=bool(s["mfa_verified"]),
                employment_status=s.get("employment_status", "active"),
            )

            e = data.get("environment", {})
            hour = max(0, min(23, int(e.get("hour_utc", 14))))
            env = Environment(
                ip_address=e.get("ip_address", "10.24.8.42"),
                network_zone=e.get("network_zone", "corp_vpn"),
                device_trusted=bool(e.get("device_trusted", True)),
                timestamp=datetime(2026, 12, 13, hour, 30, tzinfo=timezone.utc),
            )

            result = dal.access(
                subject=subject,
                resource_id=data["resource_id"],
                action_name=data.get("action", "read"),
                environment=env,
            )
            self._send_json(
                {
                    "result": result.to_dict(),
                    "stats": dal.audit_logger.get_stats(),
                }
            )

    return ThreadingHTTPServer((host, port), Handler)


def serve_dashboard(
    host: str = "127.0.0.1",
    port: int = 8080,
    audit_log_path: Path | str | None = None,
) -> None:
    """Start the ABAC web dashboard server and block until interrupted."""
    server = create_server(host=host, port=port, audit_log_path=audit_log_path)
    print(f"ABAC Dashboard running at http://{host}:{port}  (Press Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard server.")
    finally:
        server.server_close()
