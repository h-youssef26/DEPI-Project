"""REST API (design 9.1). All endpoints except /auth/login, /health and the dashboard need `Authorization: Bearer <jwt>`."""
import functools
import json
import logging
from pathlib import Path

from flask import Flask, g, jsonify, request, send_from_directory
from flask_cors import CORS

from ..config import PART1_DIR, Settings, load_dotenv_file
from ..graph.builder import build_graph
from ..graph.attack_paths import find_attack_paths
from ..snapshot.provider import AwsSnapshotProvider, FileSnapshotProvider, MockSnapshotProvider
from ..remediation.executor import Boto3Remediator, DryRunRemediator, MockRemediator
from . import auth
from .db import Store
from .orchestrator import Conflict, NotFound, Orchestrator
from .worker import Scanner, SqsConsumer
from ..changes.snapshot_diff import TYPES, index
from ..common import ACTIVE_INCIDENT_STATUSES, SEV_RANK, SEVERITIES, parse_time

log = logging.getLogger("cci.api")
STATIC = Path(__file__).resolve().parents[2] / "frontend"


def build_components(s):
    store = Store(s.db_path)
    if s.snapshot_source == "mock":
        provider = MockSnapshotProvider()
    elif s.snapshot_source == "file":
        provider = FileSnapshotProvider(part1_dir=PART1_DIR)
    else:
        provider = AwsSnapshotProvider(s, PART1_DIR)
    if s.remediation_mode == "boto3":
        rem = Boto3Remediator(s)
    elif s.remediation_mode == "mock":
        rem = MockRemediator(provider)
    else:
        rem = DryRunRemediator(s)
    return store, provider, rem


def create_app(settings=None, store=None, provider=None, remediator=None):
    s = settings or Settings()
    if store is None:
        store, provider, remediator = build_components(s)
    orch = Orchestrator(store, provider, remediator, s)
    secret = s.jwt_secret
    if not secret:
        import secrets
        secret = secrets.token_hex(32)
        log.warning("JWT_SECRET not set: using a random one (tokens stop working on restart)")
    auth.seed_admin(store, s.admin_user, s.admin_password)

    app = Flask(__name__, static_folder=None)
    CORS(app, resources={r"/*": {"origins": ["http://127.0.0.1:5500"]}})
    app.config["orch"], app.config["settings"] = orch, s
    workers = {"sqs": None, "scan": None}
    app.config["workers"] = workers

    def start_workers():
        """Background SQS consumer / auto scan (only when configured; never in tests unless asked)."""
        if s.sqs_consumer and s.sqs_queue_url and workers["sqs"] is None:
            import boto3
            sqs = boto3.Session(profile_name=s.read_profile, region_name=s.region).client("sqs")
            workers["sqs"] = SqsConsumer(orch, sqs, s.sqs_queue_url); workers["sqs"].start()
        if s.auto_scan_minutes > 0 and workers["scan"] is None:
            workers["scan"] = Scanner(orch, s.auto_scan_minutes); workers["scan"].start()
    app.config["start_workers"] = start_workers

    def need_auth(fn):
        @functools.wraps(fn)
        def w(*a, **k):
            h = request.headers.get("Authorization", "")
            claims = auth.read_token(h[7:], secret) if h.startswith("Bearer ") else None
            if not claims:
                return jsonify(error="authentication required"), 401
            g.user = claims["sub"]
            return fn(*a, **k)
        return w

    @app.errorhandler(NotFound)
    def _nf(e):
        return jsonify(error=f"not found: {e}"), 404

    @app.errorhandler(Conflict)
    def _cf(e):
        return jsonify(error=str(e)), 409

    @app.errorhandler(ValueError)
    def _ve(e):
        return jsonify(error=str(e)), 400

    @app.errorhandler(Exception)
    def _ex(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return jsonify(error=e.description), e.code
        log.exception("unhandled error")
        return jsonify(error=f"{type(e).__name__}: {e}"), 500

    # ------------------------------------------------------------ public
    @app.get("/")
    def dashboard():
        return send_from_directory(STATIC, "index.html")

    @app.get("/css/<path:name>")
    def css_files(name):
        return send_from_directory(STATIC / "css", name)

    @app.get("/js/<path:name>")
    def js_files(name):
        return send_from_directory(STATIC / "js", name)

    @app.get("/health")
    def health():
        store.q("SELECT 1")
        return jsonify(status="ok", db="ok", snapshot_source=provider.name, remediation_mode=remediator.mode,
                       region=s.region, read_profile=s.read_profile,
                       remediation_profile=s.remediation_profile if remediator.mode == "boto3" else None,
                       snapshots=len(store.list_snapshots()))

    @app.post("/auth/login")
    def login():
        b = request.get_json(silent=True) or {}
        u = store.get_user(b.get("username", ""))
        if not u or not auth.verify_password(b.get("password", ""), u["password_hash"]):
            return jsonify(error="invalid credentials"), 401
        return jsonify(access_token=auth.make_token(u["username"], u["role"], secret, s.jwt_minutes),
                       token_type="bearer", expires_minutes=s.jwt_minutes)

    # ------------------------------------------------------------ incidents
    @app.get("/incidents")
    @need_auth
    def incidents():
        items = store.list_incidents(request.args.get("status"), request.args.get("level"))
        return jsonify([{k: i.get(k) for k in ("incident_id", "title", "status", "severity", "change_type", "first_event_time",
                                                "last_event_time", "detected_at", "explanation", "affected_resources")}
                        | {"risk": {"score": i["risk"]["score"], "level": i["risk"]["level"]}, "changes": len(i["related_changes"])}
                        for i in items])

    @app.get("/incidents/<iid>")
    @need_auth
    def incident(iid):
        inc = store.get_incident(iid)
        if not inc:
            raise NotFound(iid)
        return jsonify({**inc, "remediation_actions": store.list_actions(iid)})

    @app.get("/incidents/<iid>/graph")
    @need_auth
    def incident_graph(iid):
        inc = store.get_incident(iid)
        if not inc:
            raise NotFound(iid)
        when = request.args.get("when", "after")
        if when not in ("before", "after"):
            raise ValueError("when must be before|after")
        snap = store.get_snapshot(inc["meta"]["before_snapshot_id" if when == "before" else "after_snapshot_id"])
        if not snap:
            raise NotFound("snapshot")
        gr = build_graph(snap)
        el = gr.to_cytoscape()
        new_edges = set()
        if when == "after":
            for p in inc["attack_path_delta"]["new_paths"]:
                new_edges.update(zip(p["nodes"], p["nodes"][1:]))
            for e in el["edges"]:
                e["data"]["new_path"] = (e["data"]["source"], e["data"]["target"]) in new_edges
            for n in el["nodes"]:
                n["data"]["on_new_path"] = any(n["data"]["id"] in p["nodes"] for p in inc["attack_path_delta"]["new_paths"])
        return jsonify({"when": when, "snapshot_id": snap["snapshot_id"], "elements": el,
                        "paths": [p["id"] for p in find_attack_paths(gr)], "warnings": gr.warnings})

    @app.get("/incidents/<iid>/fix-preview")
    @need_auth
    def fix_preview(iid):
        return jsonify(orch.fix_preview(iid))

    @app.post("/incidents/<iid>/approve-fix")
    @need_auth
    def approve(iid):
        body = request.get_json(silent=True) or {}
        res = orch.approve_fix(iid, g.user, confirm=body.get("confirm") is True)
        return jsonify(res), (502 if res["status"] == "failed" else 200)

    @app.patch("/incidents/<iid>/status")
    @need_auth
    def incident_status(iid):
        b = request.get_json(silent=True) or {}
        return jsonify(orch.set_status(iid, b.get("status"), g.user, b.get("note")))

    @app.post("/incidents/<iid>/reanalyze")
    @need_auth
    def reanalyze(iid):
        return jsonify(orch.reanalyze(iid, g.user))

    @app.get("/remediations")
    @need_auth
    def remediations():
        return jsonify(store.list_actions())

    @app.post("/remediations/<int:aid>/rollback")
    @need_auth
    def rollback(aid):
        res = orch.rollback_action(aid, g.user)
        return jsonify(res), (502 if res["status"] == "failed" else 200)

    # ------------------------------------------------------------ collection / detection
    @app.post("/snapshots/collect")
    @need_auth
    def collect():
        snap = orch.take_snapshot()
        r = snap["resources"]
        return jsonify(snapshot_id=snap["snapshot_id"], account_id=snap.get("account_id"), taken_at=snap.get("taken_at"),
                       counts={k: len(v) for k, v in r.items()}, data_gaps=snap.get("data_gaps", []))

    @app.get("/snapshots")
    @need_auth
    def snapshots():
        return jsonify(store.list_snapshots())

    @app.get("/snapshots/latest/attack-paths")
    @need_auth
    def latest_paths():
        snap = store.latest_snapshot()
        if not snap:
            raise NotFound("no snapshot yet: POST /snapshots/collect")
        gr = build_graph(snap)
        return jsonify(snapshot_id=snap["snapshot_id"], warnings=gr.warnings, data_gaps=snap.get("data_gaps", []),
                       paths=find_attack_paths(gr))

    @app.post("/scan")
    @need_auth
    def scan():
        return jsonify(orch.scan())

    @app.post("/events")
    @need_auth
    def post_event():
        raw = request.get_json(silent=True)
        if not isinstance(raw, dict):
            raise ValueError("JSON object expected (raw CloudTrail/EventBridge event)")
        return jsonify(orch.handle_message(raw))

    @app.post("/ingest/part1")
    @need_auth
    def ingest_part1():
        return jsonify(orch.consume_part1_events())

    @app.post("/ingest/sqs")
    @need_auth
    def ingest_sqs():
        if not s.sqs_queue_url:
            raise ValueError("SQS_QUEUE_URL is not set")
        import boto3
        sqs = boto3.Session(profile_name=s.read_profile, region_name=s.region).client("sqs")
        return jsonify(results=orch.poll_sqs(sqs, s.sqs_queue_url, wait=int(request.args.get("wait", 5))))


    # ------------------------------------------------------------ changes / resources / stats / ops
    @app.get("/changes")
    @need_auth
    def changes():
        a = request.args
        rows, total = store.list_changes(a.get("severity"), a.get("resource_type"), a.get("source"), a.get("review_status"),
                                         a.get("action"), a.get("q"), a.get("incident_id"), a.get("resource_id"),
                                         min(int(a.get("limit", 100)), 500), int(a.get("offset", 0)))
        return jsonify({"total": total, "items": rows})

    @app.get("/changes/<cid>")
    @need_auth
    def change(cid):
        ch = store.get_change(cid)
        if not ch:
            raise NotFound(cid)
        return jsonify(ch)

    @app.patch("/changes/<cid>")
    @need_auth
    def change_patch(cid):
        b = request.get_json(silent=True) or {}
        return jsonify(orch.patch_change(cid, g.user, b.get("review_status"), b.get("note")))

    @app.post("/changes/<cid>/escalate")
    @need_auth
    def change_escalate(cid):
        return jsonify(orch.escalate_change(cid, g.user))

    def inventory():
        snap = store.latest_snapshot()
        out = {}
        if not snap:
            return snap, out
        for rtype in TYPES:
            out[rtype] = index(snap, rtype)
        return snap, out

    @app.get("/resources")
    @need_auth
    def resources():
        snap, inv = inventory()
        if not snap:
            return jsonify({"snapshot_id": None, "counts": {}, "items": []})
        sev_by = {}
        for r in store.q("SELECT resource_type, resource_id, severity, COUNT(*) n FROM changes GROUP BY resource_type, resource_id, severity"):
            k = (r["resource_type"], r["resource_id"])
            if SEV_RANK[r["severity"]] > SEV_RANK.get(sev_by.get(k, "INFORMATIONAL"), 0):
                sev_by[k] = r["severity"]
        open_by = {}
        for i in store.open_incidents():
            for a in i.get("affected_resources", []):
                open_by[(a["type"], a["id"])] = open_by.get((a["type"], a["id"]), 0) + 1
        items = []
        for rtype, d in inv.items():
            if request.args.get("type") and request.args["type"] != rtype:
                continue
            for rid, cfg in d.items():
                name = cfg.get("name") or (cfg.get("tags") or {}).get("Name") or cfg.get("policy_name")
                items.append({"type": rtype, "id": rid, "name": name, "open_incidents": open_by.get((rtype, rid), 0),
                              "highest_change_severity": sev_by.get((rtype, rid))})
        return jsonify({"snapshot_id": snap["snapshot_id"], "taken_at": snap["taken_at"], "account_id": snap.get("account_id"),
                        "region": snap.get("region"), "data_gaps": snap.get("data_gaps", []),
                        "counts": {k: len(v) for k, v in inv.items()}, "items": items})

    @app.get("/resources/<rtype>/<path:rid>")
    @need_auth
    def resource(rtype, rid):
        snap, inv = inventory()
        if rtype not in TYPES or not snap or rid not in inv.get(rtype, {}):
            raise NotFound(f"{rtype}/{rid}")
        rows, _ = store.list_changes(resource_type=rtype, resource_id=rid, limit=50)
        gr = build_graph(snap)
        pfx = {"security_group": "sg", "ec2_instance": "ec2", "iam_role": "role", "s3_bucket": "bucket"}.get(rtype)
        node = f"{pfx}:{rid}" if pfx else None
        rel = []
        if node and node in gr.nodes:
            for e in gr.edges.values():
                if e["src"] == node:
                    rel.append({"direction": "out", "to": e["dst"], "type": e["type"]})
                elif e["dst"] == node:
                    rel.append({"direction": "in", "from": e["src"], "type": e["type"]})
        paths = [p for p in find_attack_paths(gr) if node and node in p["nodes"]]
        incs = [{"incident_id": i["incident_id"], "title": i.get("title"), "severity": i.get("severity"), "status": i["status"]}
                for i in store.list_incidents() if (rtype, rid) in {(a["type"], a["id"]) for a in i.get("affected_resources", [])}]
        return jsonify({"type": rtype, "id": rid, "configuration": inv[rtype][rid], "changes": rows, "incidents": incs,
                        "relationships": rel, "attack_paths": paths})

    @app.get("/graph")
    @need_auth
    def graph_latest():
        snap = store.latest_snapshot()
        if not snap:
            raise NotFound("no snapshot yet")
        gr = build_graph(snap)
        paths = find_attack_paths(gr)
        on = {n for p in paths for n in p["nodes"]}
        el = gr.to_cytoscape()
        edges_on = {(a, b) for p in paths for a, b in zip(p["nodes"], p["nodes"][1:])}
        for n in el["nodes"]:
            n["data"]["on_attack_path"] = n["data"]["id"] in on
        for e in el["edges"]:
            e["data"]["on_attack_path"] = (e["data"]["source"], e["data"]["target"]) in edges_on
        return jsonify({"snapshot_id": snap["snapshot_id"], "elements": el, "paths": paths, "warnings": gr.warnings})

    @app.get("/stats")
    @need_auth
    def stats():
        snap = store.latest_snapshot()
        inc = store.list_incidents()
        active = [i for i in inc if i["status"] in ACTIVE_INCIDENT_STATUSES]
        by_sev = {x: 0 for x in SEVERITIES}
        for r in store.q("SELECT severity, COUNT(*) n FROM changes GROUP BY severity"):
            by_sev[r["severity"]] = r["n"]
        by_type = {r["resource_type"]: r["n"] for r in store.q("SELECT resource_type, COUNT(*) n FROM changes GROUP BY resource_type")}
        by_src = {}
        for r in store.q("SELECT detection_sources s, COUNT(*) n FROM changes GROUP BY detection_sources"):
            by_src[" + ".join(json.loads(r["s"]))] = r["n"]
        by_day = {r["d"]: r["n"] for r in store.q("SELECT substr(event_time,1,10) d, COUNT(*) n FROM changes GROUP BY d ORDER BY d DESC LIMIT 14")}
        crit_high = [i for i in active if i["severity"] in ("CRITICAL", "HIGH")]
        weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 6, "LOW": 2, "INFORMATIONAL": 0}
        posture = max(0, 100 - sum(weights[i["severity"]] for i in active))
        rows, _ = store.list_changes(limit=10)
        paths = len(find_attack_paths(build_graph(snap))) if snap else 0
        return jsonify({
            "total_resources": sum(len(index(snap, t)) for t in TYPES) if snap else 0,
            "resources_by_type": {t: len(index(snap, t)) for t in TYPES} if snap else {},
            "total_changes": sum(by_sev.values()), "open_incidents": len(active), "critical_high_incidents": len(crit_high),
            "changes_requiring_review": store.q("SELECT COUNT(*) n FROM changes WHERE review_status IN ('requires_review','suspicious','confirmed_high_risk')")[0]["n"],
            "resolved_incidents": len([i for i in inc if i["status"] == "resolved"]), "false_positive_incidents": len([i for i in inc if i["status"] == "false_positive"]),
            "attack_paths": paths, "posture_score": posture,
            "posture": "Good" if posture >= 85 else "Fair" if posture >= 60 else "At risk" if posture >= 30 else "Critical",
            "changes_by_severity": by_sev, "changes_by_type": by_type, "changes_by_source": by_src, "changes_by_day": by_day,
            "recent_changes": rows, "last_snapshot": snap["taken_at"] if snap else None,
            "pending_failures": store.q("SELECT COUNT(*) n FROM processing_failures WHERE resolved=0")[0]["n"]})

    @app.get("/worker/status")
    @need_auth
    def worker_status():
        return jsonify({"sqs_consumer": workers["sqs"].status if workers["sqs"] else {"running": False, "configured": bool(s.sqs_queue_url), "enabled": s.sqs_consumer},
                        "auto_scan": workers["scan"].status if workers["scan"] else {"running": False, "interval_minutes": s.auto_scan_minutes}})

    @app.get("/event-log")
    @need_auth
    def event_log():
        return jsonify(store.list_event_log(request.args.get("status"), min(int(request.args.get("limit", 100)), 500)))

    @app.get("/failures")
    @need_auth
    def failures():
        return jsonify(store.list_failures())

    # ------------------------------------------------------------ demo (mock mode only)
    if s.demo and s.snapshot_source == "mock":
        from .. import mock

        @app.get("/demo/scenarios")
        @need_auth
        def demo_list():
            return jsonify(["S1", "S2", "S3"])

        @app.post("/demo/scenarios/<name>")
        @need_auth
        def demo_play(name):
            fn = {"S1": (mock.apply_s1, mock.event_s1), "S2": (mock.apply_s2, mock.event_s2),
                  "S3": (mock.apply_s3, mock.event_s3_pab)}.get(name.upper())
            if not fn:
                raise NotFound(name)
            orch.ensure_baseline()
            fn[0](provider.world)
            return jsonify(orch.handle_message(fn[1]()))

        @app.post("/demo/reset")
        @need_auth
        def demo_reset():
            store.reset()
            provider.world = mock.lab_world()
            return jsonify(status="reset")
    return app
