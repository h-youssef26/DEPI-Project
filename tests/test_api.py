from cci.common import utcnow_iso
from cci.mock import *


def test_health_login_and_auth_required(client):
    assert client.get("/health").get_json()["status"] == "ok"
    for p in ("/incidents", "/changes", "/resources", "/stats", "/graph", "/event-log", "/failures", "/worker/status"):
        assert client.get(p).status_code == 401, p
    assert client.get("/incidents", headers={"Authorization": "Bearer garbage"}).status_code == 401
    assert client.post("/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    assert client.get("/incidents", headers=client.h).status_code == 200


def test_expired_token_rejected(client):
    from cci.backend import auth
    tok = auth.make_token("admin", "admin", "test-secret", minutes=-1)
    assert client.get("/incidents", headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def seed(client):
    w = client.prov.world
    apply_s1(w, port=8080); apply_s2(w); apply_s3(w)
    w["resources"]["vpcs"].append({"vpc_id": "vpc-new", "cidr": "10.7.0.0/16", "tags": {}})
    return client.post("/scan", headers=client.h).get_json()


def test_changes_api_filters_detail_and_review(client):
    h = client.h; seed(client)
    d = client.get("/changes", headers=h).get_json()
    assert d["total"] == 4 and {c["severity"] for c in d["items"]} >= {"CRITICAL", "INFORMATIONAL"}
    assert client.get("/changes?severity=critical", headers=h).get_json()["total"] >= 2
    assert client.get("/changes?resource_type=iam_role", headers=h).get_json()["total"] == 1
    assert client.get("/changes?source=snapshot_diff", headers=h).get_json()["total"] == 4
    assert client.get("/changes?source=sqs", headers=h).get_json()["total"] == 0
    assert client.get("/changes?q=AppRole", headers=h).get_json()["total"] == 1
    assert client.get("/changes?action=deleted", headers=h).get_json()["total"] == 0
    assert client.get("/changes?limit=2&offset=2", headers=h).get_json()["items"].__len__() == 2
    cid = client.get("/changes?resource_type=security_group", headers=h).get_json()["items"][0]["change_id"]
    ch = client.get(f"/changes/{cid}", headers=h).get_json()
    assert ch["previous"] and ch["new"] and ch["assessment"]["reasons"] and ch["detected_at"] and ch["detection_method"] == "snapshot-diff"
    assert client.patch(f"/changes/{cid}", json={"review_status": "expected", "note": "CAB-1"}, headers=h).get_json()["review_status"] == "expected"
    assert client.patch(f"/changes/{cid}", json={"review_status": "nope"}, headers=h).status_code == 400
    assert client.get("/changes/CHG-none", headers=h).status_code == 404
    inf = [c for c in d["items"] if c["severity"] == "INFORMATIONAL"][0]
    assert client.post(f"/changes/{inf['change_id']}/escalate", headers=h).status_code == 200
    assert client.post(f"/changes/{inf['change_id']}/escalate", headers=h).status_code == 409


def test_incident_api_fields_status_and_history(client):
    h = client.h; seed(client)
    lst = client.get("/incidents", headers=h).get_json()
    assert lst and all(k in lst[0] for k in ("incident_id", "title", "severity", "status", "risk", "affected_resources", "detected_at"))
    iid = lst[0]["incident_id"]
    d = client.get(f"/incidents/{iid}", headers=h).get_json()
    for k in ("title", "description", "severity", "status", "risk", "affected_resources", "related_changes", "explanation", "impact",
              "recommended_actions", "timeline", "attack_path_delta", "detected_at"):
        assert d[k] not in (None, "") or k == "impact", k
    assert client.patch(f"/incidents/{iid}/status", json={"status": "under_review", "note": "n"}, headers=h).status_code == 200
    assert client.patch(f"/incidents/{iid}/status", json={"status": "bogus"}, headers=h).status_code == 400
    assert client.get("/incidents?status=under_review", headers=h).get_json()[0]["incident_id"] == iid
    client.patch(f"/incidents/{iid}/status", json={"status": "resolved"}, headers=h)
    assert any(i["incident_id"] == iid for i in client.get("/incidents?status=resolved", headers=h).get_json())
    assert client.get("/incidents?level=critical", headers=h).status_code == 200


def test_inventory_graph_stats_and_ops_endpoints(client):
    h = client.h; seed(client)
    inv = client.get("/resources", headers=h).get_json()
    assert inv["counts"]["security_group"] == 1 and inv["counts"]["s3_bucket"] == 2 and inv["snapshot_id"]
    assert client.get("/resources?type=s3_bucket", headers=h).get_json()["items"][0]["type"] == "s3_bucket"
    r = client.get("/resources/security_group/sg-web", headers=h).get_json()
    assert r["configuration"]["group_id"] == "sg-web" and r["changes"] and r["incidents"] and r["attack_paths"]
    assert any(x["type"] == "attached" or x["direction"] in ("in", "out") for x in r["relationships"])
    assert client.get("/resources/security_group/nope", headers=h).status_code == 404
    g = client.get("/graph", headers=h).get_json()
    assert g["paths"] and any(e["data"]["on_attack_path"] for e in g["elements"]["edges"])
    s = client.get("/stats", headers=h).get_json()
    assert s["total_resources"] >= 5 and s["total_changes"] == 4 and s["open_incidents"] >= 1 and s["critical_high_incidents"] >= 1
    assert s["posture"] in ("Good", "Fair", "At risk", "Critical") and s["recent_changes"] and s["changes_by_severity"]["CRITICAL"] >= 1
    assert "snapshot_diff" in " ".join(s["changes_by_source"]) or s["changes_by_source"]
    assert client.get("/worker/status", headers=h).get_json()["sqs_consumer"]["running"] is False
    assert isinstance(client.get("/event-log", headers=h).get_json(), list) and client.get("/failures", headers=h).get_json() == []


def test_event_endpoint_dedupe_and_dashboard_updates_without_buttons(client):
    h = client.h
    apply_s1(client.prov.world)
    before = client.get("/stats", headers=h).get_json()
    r = client.post("/events", json=event_s1(event_id="api-1", time=utcnow_iso()), headers=h).get_json()
    assert r["status"] == "processed"
    after = client.get("/stats", headers=h).get_json()                       # what the polling UI reads
    assert after["total_changes"] == before["total_changes"] + 1 and after["open_incidents"] == before["open_incidents"] + 1
    assert client.post("/events", json=event_s1(event_id="api-1"), headers=h).get_json()["status"] == "duplicate"
    assert client.post("/events", data="notjson", headers=h).status_code == 400
    assert client.post("/events", json=eventbridge("DescribeVpcs", {}, source="aws.ec2"), headers=h).get_json()["status"] == "ignored"
    assert client.get("/event-log?status=ignored", headers=h).get_json()[0]["reason"]


def test_full_remediation_flow_over_http_dry_run_then_mock_live(client):
    h = client.h
    apply_s1(client.prov.world)
    iid = client.post("/events", json=event_s1(time=utcnow_iso()), headers=h).get_json()["incident_id"]
    assert client.get(f"/incidents/{iid}/fix-preview", headers=h).get_json()["fixes"][0]["how_to_revert"]
    assert client.post(f"/incidents/{iid}/approve-fix", json={}, headers=h).status_code == 400
    ok = client.post(f"/incidents/{iid}/approve-fix", json={"confirm": True}, headers=h)
    assert ok.status_code == 200 and ok.get_json()["status"] == "resolved"
    assert client.post(f"/incidents/{iid}/approve-fix", json={"confirm": True}, headers=h).status_code == 409
    acts = client.get("/remediations", headers=h).get_json()
    assert client.post(f"/remediations/{acts[0]['id']}/rollback", headers=h).get_json()["status"] == "rolled_back"
    assert client.get(f"/incidents/{iid}", headers=h).get_json()["status"] == "open"
    gb = client.get(f"/incidents/{iid}/graph?when=before", headers=h).get_json()
    ga = client.get(f"/incidents/{iid}/graph?when=after", headers=h).get_json()
    assert gb["paths"] == [] and ga["paths"] and client.get(f"/incidents/{iid}/graph?when=x", headers=h).status_code == 400


def test_404s_demo_and_frontend_served(client):
    h = client.h
    assert client.get("/incidents/INC-none", headers=h).status_code == 404
    assert client.post("/incidents/INC-none/approve-fix", json={"confirm": True}, headers=h).status_code == 404
    assert client.post("/remediations/999/rollback", headers=h).status_code == 404
    assert client.post("/ingest/sqs", headers=h).status_code == 400
    for n in ("S1", "S2", "S3"):
        client.post("/demo/reset", headers=h)
        iid = client.post(f"/demo/scenarios/{n}", headers=h).get_json()["incident_id"]
        assert client.post(f"/incidents/{iid}/approve-fix", json={"confirm": True}, headers=h).get_json()["status"] == "resolved"
    assert client.post("/demo/scenarios/S9", headers=h).status_code == 404
    page = client.get("/")
    assert page.status_code == 200 and b"Change Intelligence Console" in page.data and b"js/01-app.js" in page.data
    for f in ("js/00-adapter.js", "js/00-layout.js", "js/01-app.js", "js/03-soc-graph.js", "js/05-pages.js", "css/01-base.css", "css/05-pages.css"):
        assert client.get("/" + f).status_code == 200, f
    assert client.get("/js/../../.env").status_code == 404 and client.get("/js/nope.js").status_code == 404
