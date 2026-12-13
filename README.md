# Secure Data Access Layer with Attribute-Based Access Control (ABAC)

A multi-tenant analytics data access layer implementing **Attribute-Based Access Control (ABAC)** with a declarative Policy Decision Point (PDP), a SQLite-backed Policy Enforcement Point (PEP) supporting dynamic row-level tenant isolation and column-level PII masking obligations, structured compliance audit logging, a CLI, and an interactive web dashboard.

## Architecture

```
Request (User + Resource + Action + Environment)
   │
   ▼
Policy Enforcement Point (PEP)  ──►  Data Catalog (Resource Metadata)
   │
   ▼
Policy Decision Point (PDP)     ──►  Declarative Policies (policies.json)
   │   • Deny-Overrides Combining Algorithm
   │   • Condition Evaluator (Subject / Resource / Action / Environment)
   │   • Obligation Resolver (tenant_row_filter, mask_pii, max_rows)
   ▼
Audit Logger                    ──►  JSONL Audit Trail + Queryable Store
   │
   ▼
Secure Data Store (SQLite)      ──►  Enforces SQL WHERE tenant_id, LIMIT, PII Masking
```

## Quick Start

Requires Python 3.10+ (zero external dependencies — uses the Python standard library).

### 1. Run the Automated Scenario Demo (CLI)
```powershell
python cli.py demo
```

### 2. Evaluate an Ad-Hoc Request with Rule Trace
```powershell
python cli.py evaluate --user priya_acme_partner --resource customer_profiles --action read --zone partner_gateway --hour 14
```

### 3. Launch the Interactive Web Dashboard
```powershell
python cli.py dashboard --port 8080
```
Then open `http://localhost:8080` in your browser.

### 4. Inspect Audit Logs
```powershell
python cli.py audit --decision DENY
```

### 5. Run the Test Suite
```powershell
python -m unittest discover -s tests -v
```
