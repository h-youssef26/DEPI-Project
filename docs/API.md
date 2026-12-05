# REST API (all JSON; Bearer JWT except `/`, `/css/*`, `/js/*`, `/health`, `POST /auth/login`)

| Method & path | Purpose |
|---|---|
| POST `/auth/login` | `{username,password}` -> `{access_token}` (401 on failure) |
| GET `/health` | db, snapshot source, remediation mode, profiles |
| GET `/stats` | overview: totals, open / critical-high / resolved incidents, review count, posture score, charts data, recent changes |
| GET `/changes` | filters: `severity, resource_type, source (sqs\|snapshot_diff), review_status, action, q, incident_id, resource_id, limit, offset` -> `{total, items}` |
| GET `/changes/{id}` | full change: previous/new configuration, request parameters, assessment (reasons, impact, actions, incident decision) |
| PATCH `/changes/{id}` | `{review_status?, note?}` analyst review |
| POST `/changes/{id}/escalate` | open an incident from a reviewable change (409 if already linked) |
| GET `/incidents?status=&level=` | incident summaries |
| GET `/incidents/{id}` | title, description, severity, status, risk (breakdown, reasons), affected resources, related changes, explanation, impact, recommended actions, timeline, attack-path delta, MITRE, verification, remediation actions |
| PATCH `/incidents/{id}/status` | `{status: open\|under_review\|in_progress\|resolved\|false_positive, note?}` |
| GET `/incidents/{id}/graph?when=before\|after` | graph elements (new attack-path edges flagged) |
| GET `/incidents/{id}/fix-preview` | exact resource/change, permissions, identity, expected result, cost, verification, revert |
| POST `/incidents/{id}/approve-fix` | `{confirm:true}` required (400 otherwise). `dry_run` mode records only; `boto3` mode applies then re-collects and verifies. 404 / 409 |
| POST `/incidents/{id}/reanalyze` | re-collect (read-only) and re-verify |
| GET `/remediations`, POST `/remediations/{id}/rollback` | history; undo a completed action |
| GET `/resources?type=` | inventory of the latest snapshot (9 types) with findings counts |
| GET `/resources/{type}/{id}` | configuration, relationships, attack paths, changes, incidents |
| GET `/graph` | whole security graph of the latest snapshot, attack paths highlighted |
| POST `/snapshots/collect`, GET `/snapshots`, GET `/snapshots/latest/attack-paths` | read-only collection / history / paths |
| POST `/scan` | snapshot-diff detection through the shared pipeline |
| POST `/events` | submit one raw CloudTrail/EventBridge event through the pipeline |
| POST `/ingest/part1`, POST `/ingest/sqs?wait=` | consume Part 1 `events.db` / poll the SQS queue once |
| GET `/worker/status`, `/event-log?status=`, `/failures` | consumer / scanner state, why events were ignored, processing failures |
| `/demo/*` | mock mode only |
