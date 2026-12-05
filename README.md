# Cloud Security Change Intelligence Platform (CCI)

Detects AWS configuration changes (CloudTrail -> EventBridge -> SQS, plus snapshot diff), assesses their security impact in context,
opens incidents when warranted, and shows everything in a live dashboard. Remediation is **dry-run by default** and never runs without your explicit approval.

```
cci-platform/
  AWS-CONF/            Part 1 collector — UNCHANGED (SHA-256 checked by a test)
  integrated/          Parts 2-5 (python package `cci`) + frontend
    cci/changes/         snapshot_diff (all resource types), from_event (CloudTrail APIs), assessment (context-aware severity)
    cci/graph/           security graph + attack paths          cci/intelligence/  incidents, risk, correlation, MITRE
    cci/snapshot/        Part 1 adapter + read-only enrichment  cci/remediation/   catalog, verify, executor (dry-run default)
    cci/backend/         Flask API, SQLite store, orchestrator (shared pipeline), SQS consumer + scanner threads
    frontend/            Change Intelligence Console (vanilla JS, no build step; see docs/FRONTEND_INTEGRATION.md)  infra/ iam/  EventBridge + IAM TEMPLATES (not applied)
    tests/  scripts/ (PowerShell)  docs/  .env.example  requirements.txt
  originals_backup/    your original csci-platform, change-intelligence-handover, AWS Project_Detection
```

## Install and start (Windows PowerShell, from `cci-platform\integrated`)
```powershell
..\AWS-CONF\venv\Scripts\Activate.ps1          # or your own venv (Python 3.10+)
.\scripts\00_setup.ps1                         # pip install -r requirements.txt ; creates .env
notepad .env                                   # set ADMIN_PASSWORD and JWT_SECRET; keep AWS_PROFILE=cci-collector, AWS_REGION=eu-north-1
.\scripts\01_check_access.ps1                  # read-only probe: which AWS permissions are OK / DENIED
.\scripts\02_run_tests.ps1                     # expect: 81 passed (the browser test is skipped if Playwright is not installed)
.\scripts\03_start_backend.ps1                 # http://127.0.0.1:8000/  -> log in with ADMIN_USER / ADMIN_PASSWORD
.\scripts\04_api_smoke_real.ps1                # 2nd terminal: real read-only collection, paths, scan, changes
```
Offline demo with mock data only: `.\scripts\05_mock_end_to_end.ps1`.  Browser test (optional): `pip install playwright; playwright install chromium; .\scripts\08_run_browser_test.ps1`.

## Configuration (`.env`, placeholders only in `.env.example`)
`SNAPSHOT_SOURCE=aws` (real read-only collection via Part 1) · `SQS_QUEUE_URL` + `SQS_CONSUMER=true` (continuous event consumer) ·
`AUTO_SCAN_MINUTES=10` (continuous snapshot diff) · `REMEDIATION_MODE=dry_run` (default; `boto3` needs a separate profile + `ALLOWED_*` lists).
With both background workers on, changes and incidents appear in the dashboard by themselves (it polls every 8 s); the **Collect Changes** button (ingests collected events, takes a snapshot and diffs it against the previous one) is optional.

## Using the dashboard
Overview (counts, posture, charts) · Change Monitoring (filter/search, side-by-side previous vs new configuration, review status, escalate) ·
Incident Management (investigation view, status: Open / Under Review / In Progress / Resolved / False Positive, remediation preview, dry-run approval, timeline) ·
Resource Inventory (9 AWS resource types) · Attack Paths (graph, exposed chain in red) · Remediation (history, rollback).

## Read next
`docs/AUDIT.md` (problems found) · `docs/ARCHITECTURE.md` (data flow, DB changes) · `docs/API.md` · `docs/PERMISSIONS.md` ·
`docs/EVENTBRIDGE.md` (SQS wiring check + rule changes that need your approval) · `docs/TEST_REPORT.md` (what was and was not tested) · `docs/REAL_AWS_TEST.md` · `docs/CHANGELOG.md`.

## Honest status
81 automated tests pass (including a real-Chromium dashboard test and tests on your real Part 1 snapshots). **Not tested here:** live AWS collection, your real SQS/EventBridge
wiring, the PowerShell scripts, live remediation. The EventBridge rule in your account likely covers fewer API calls than the dashboard supports: see `docs/EVENTBRIDGE.md`.

## Running (any OS, from `cci-platform/integrated`)
```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                      # set ADMIN_PASSWORD and JWT_SECRET; keep REMEDIATION_MODE=dry_run unless you intend live fixes
python -m cci.backend --port 8000                         # open http://127.0.0.1:8000/ and sign in
# tests (mock data only, never touches AWS/SQS):
python -m pytest -q                                       # browser test needs: pip install playwright && playwright install chromium
cd frontend && npm test && npm run check                  # adapter/layout unit tests + syntax check (Node 18+)
```
Fonts load from Google Fonts (as in the provided design); offline they fall back to system fonts.
