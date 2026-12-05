# Modified / new / removed files (relative to the previous delivery)

**Part 1 `AWS-CONF/`: unchanged (0 files modified).**

New: `cci/changes/{snapshot_diff,from_event,assessment}.py`, `cci/backend/worker.py`, `frontend/*`, `infra/eventbridge-rules.TEMPLATE.json`,
`docs/{AUDIT,ARCHITECTURE,API,EVENTBRIDGE,CHANGELOG}.md`, `scripts/07_verify_sqs_readonly.ps1`, `scripts/08_run_browser_test.ps1`,
`tests/{test_snapshot_diff,test_events_and_assessment,test_pipeline,test_frontend_browser}.py`.
Rewritten: `cci/backend/orchestrator.py` (shared pipeline), `cci/intelligence/incident.py` (change-based, new fields),
`tests/test_api.py`.
Modified: `cci/backend/{app,db,__main__}.py` (new endpoints, tables, workers, serves `frontend/`), `cci/config.py`, `cci/common.py` (5 severities,
statuses), `cci/snapshot/adapter.py` (route tables, ENIs, policies), `cci/detection/normalizer.py` (event source, response elements),
`cci/intelligence/{risk,mitre,correlation}.py`, `cci/remediation/verify.py` (statuses, exact-rule check), `cci/mock.py`,
`.env.example`, `requirements.txt`, scripts 04/05, docs PERMISSIONS/TEST_REPORT, README.
Removed (superseded): `cci/detection/config_diff.py`, `cci/intelligence/diff.py`, `cci/backend/static/` (old JSON-popup page).
Kept for reference: `cci/detection/classifier.py` (its SG-permission parsers are reused), `risk.score_incident` (legacy, unused).
Incident statuses changed from open/remediated/verified to open/under_review/in_progress/resolved/false_positive.
