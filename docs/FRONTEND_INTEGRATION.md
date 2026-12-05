# Frontend integration (Change Intelligence Console)

The provided console replaces the old dashboard (`frontend/`). Static files, no build step, served by Flask.

| File | Role |
|---|---|
| `js/00-adapter.js` | pure mapping `/graph`, `/incidents/<id>` -> what the console draws (SG nodes become link gates, `bucket:` -> `s3:`, hot edges from the backend's own attack paths) |
| `js/00-layout.js` | dynamic layouts for the 4 graph views (positions computed from the nodes that exist) |
| `js/01-app.js` | login, polling (`/health /stats /graph /incidents`), graph painting, incident panel, actions. Original audio/icons/node art/backdrops are kept verbatim |
| `js/02-gdyn.js`, `css/01..04` | provided design, unchanged |
| `js/03-soc-graph.js` | provided graph layer; fixed 13-node layouts and the mock "play attack" replaced by data-driven versions |
| `js/04-guide.js` | provided guide; texts for removed mock features updated |
| `js/05-pages.js`, `css/05-pages.css` | Incidents, Changes, Attack paths, Resources, Remediation pages (existing tokens/classes only) |

Removed because they only existed for the built-in mock lab: scenario "Run" buttons, in-page detection/graph engine, Self-test, Reset demo, role switch, "Connect to AWS" 3-mode dialog.
Replaced: "Connect to AWS" button -> **Collect Changes** (POST /ingest/part1, POST /ingest/sqs only if a queue is configured and no background consumer runs, then POST /scan; all read-only toward AWS); mock dialog -> real **sign-in** (POST /auth/login).

Backend changes (non-protected): `cci/backend/app.py` serves `/css/*` and `/js/*` instead of `/assets/*`; `cci/graph/builder.py` skips `terminated/shutting-down` instances so removed instances leave the graph.

Run: see README "Running". Tests: `python -m pytest` (needs `playwright install chromium` for the browser test, skipped otherwise) and `cd frontend && npm test`.
