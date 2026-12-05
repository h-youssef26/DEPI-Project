# Test report (honest status)

Build sandbox: Linux, Python 3.12, **no internet, no AWS credentials**: nothing below touched your real AWS account.
Command: `python -m pytest` in `integrated/`. **Result: 81 passed, 0 failed** (about 7 s).

| File | Tests | Data | Covers |
|---|---|---|---|
| test_part1_integration.py | 6 | **your real Part 1 snapshots + events.db**, fake boto3 clients | Part 1 SHA-256 unchanged; real snapshot adapts (9 resource types, incl. route tables, ENIs, policies) and builds a graph; data gaps reported; enrichment feeds the graph; Part 1 `events.db` consumed idempotently |
| test_snapshot_diff.py | 6 | mock + real snapshot | no-change = no records; **all 9 types created and deleted**; modifications carry previous/new configuration; removed rules/policies; unknown attribute changes still reported; real-snapshot diff |
| test_events_and_assessment.py | 29 | mock events/snapshots | event->change mapping for 18 API families + generic fallback; read-only/failed/unsupported events return a reason; TCP 8080 (reachable -> MEDIUM review+incident; unattached -> LOW review; with attack path -> HIGH); admin/db/web ports, /32 and private CIDRs, removals; IAM admin/wildcard/privesc/read-only/managed-policy cases; trust policy; S3 public/PAB/tag lowering; informational changes explained; new public instance, route to IGW; EventBridge rule template == code |
| test_pipeline.py | 25 | mock AWS + in-memory SQLite + fake SQS | SQS event persistence; dedupe by event_id; every ignored/malformed event logged with a reason; low/info changes recorded with explanation; scan detects all types through the same pipeline; **same change from SQS and snapshot diff = one record "both"**; snapshot reuse limits AWS calls; incident grouping and timeline updates; resolved incidents isolated; status workflow; analyst review/escalate; message deleted only after commit; failures recorded, retried and resolved; consumer thread with backoff; scanner; approve->resolved and rollback->open for S1/S2/S3; **dry-run changes nothing (default)**; failed fix; manual review 409 |
| test_executor.py | 6 | **fake boto3 clients** | exact rule revoked, allow-list, AdministratorAccess never attached, before-state + rollback, bucket partial-failure restore |
| test_api.py | 8 | Flask test client, mock AWS | auth/401/expired; changes filters/detail/review/escalate; incident fields/status/history; inventory, resource detail, graph, stats, worker, event-log, failures; events endpoint dedupe + "dashboard numbers change without any button"; remediation flow; 404/409/400; frontend served |
| test_frontend_browser.py | 1 | **real Chromium (Playwright)**, live server, mock AWS | login (bad/good), overview cards+charts (no raw JSON), change table + 3 filters + detail with side-by-side config + review save, **new change appears with no click (polling)**, incident list/investigation/status change/dry-run approval modal (AWS untouched), inventory, attack-path SVG, operations, logout, **no console errors**. Screenshots inspected by me |

Also executed outside pytest: the real server process (`python -m cci.backend`) on **your real Part 1 snapshot**: baseline of 12 real resources; a modified copy of your real snapshot with TCP 8080/0.0.0.0/0 on your real SG `launch-wizard-1` was detected: LOW, requires review, not reachable (instance has no public IP), no incident (as designed), dry-run default confirmed.

## NOT executed (need your AWS environment)
Real `POST /snapshots/collect` against AWS (live Part 1 call + enrichment); the SQS consumer against a real queue and your real EventBridge rules (consumer logic proven only with fake SQS clients); the PowerShell scripts (no PowerShell here); real AWS change events end to end; live remediation (`boto3` mode) and rollback; the dashboard on your browsers other than Chromium; Windows-specific behaviour.

## Needs your approval
Applying the EventBridge rule changes / DLQ redrive, creating `cci-remediator`, any `REMEDIATION_MODE=boto3` fix. **No real AWS remediation has been performed or tested.**

## Known limitations
Graph model ignores permission boundaries, SCPs, NACLs, bucket-policy denies, account-level Block Public Access, IAM conditions. One change record per resource per snapshot pair (several aspects inside). Actor is unknown for snapshot-diff-only changes. IAM events need a us-east-1 rule (open item in EVENTBRIDGE.md). Flask development server (not for internet exposure; it binds 127.0.0.1). MITRE ids should be re-checked.
