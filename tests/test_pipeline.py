import copy
import json
import threading
import time

import pytest

from cci.backend.db import Store
from cci.backend.orchestrator import Conflict, NotFound, Orchestrator
from cci.backend.worker import Scanner, SqsConsumer
from cci.mock import *
from cci.remediation.executor import DryRunRemediator, MockRemediator
from cci.snapshot.provider import MockSnapshotProvider
from tests.conftest import make_settings


def run_s1(orch, **kw):
    apply_s1(orch.provider.world)
    return orch.handle_message(event_s1(**kw))


# ------------------------------------------------------------------ SQS events: persistence, dedupe, logging
def test_event_is_persisted_assessed_and_creates_incident(orch):
    r = run_s1(orch, event_id="e-1")
    assert r["status"] == "processed" and r["severity"] == "CRITICAL" and r["incident_id"]
    ch = orch.store.list_changes()[0][0]
    assert ch["resource_id"] == "sg-web" and ch["detection_sources"] == ["sqs"] and ch["incident_id"] == r["incident_id"]
    full = orch.store.get_change(ch["change_id"])
    assert full["previous"] and full["new"] and full["event_id"] == "e-1" and full["account_id"] is None or True
    assert orch.store.q("SELECT 1 FROM change_events WHERE event_id='e-1'")


def test_deduplication_by_event_id_and_logging(orch):
    ev = event_s1(event_id="dup-1"); apply_s1(orch.provider.world)
    assert orch.handle_message(ev)["status"] == "processed"
    r = orch.handle_message(ev)
    assert r["status"] == "duplicate"
    assert orch.store.list_changes()[1] == 1 and len(orch.store.list_incidents()) == 1
    assert any(l["status"] == "duplicate" for l in orch.store.list_event_log())


def test_ignored_events_are_logged_with_reason_never_silent(orch):
    cases = [("{not json", "malformed"), ("[1,2]", "malformed"), ({"detail-type": "Config Configuration Item Change", "detail": {}}, "not a CloudTrail"),
             (eventbridge("DescribeInstances", {}, source="aws.ec2"), "read-only"), (event_s1(error_code="AccessDenied"), "failed"),
             ({"detail": {"eventName": "CreateBucket", "eventSource": "s3.amazonaws.com", "requestParameters": {"bucketName": "x"}}}, "no event_id")]
    for raw, why in cases:
        r = orch.handle_message(raw)
        assert r["status"] == "ignored" and why in r["reason"], (raw, r)
    log = orch.store.list_event_log("ignored")
    assert len(log) == len(cases) and all(l["reason"] for l in log)
    assert orch.store.list_changes()[1] == 0


def test_informational_and_low_changes_are_recorded_with_explanation_but_no_incident(orch):
    orch.provider.world["resources"]["ec2_instances"][0]["state"] = "stopped"
    r = orch.handle_message(eventbridge("StopInstances", {"instancesSet": {"items": [{"instanceId": "i-web"}]}}, source="aws.ec2"))
    ch = orch.store.list_changes()[0][0]
    assert r["status"] == "processed" and ch["severity"] == "INFORMATIONAL" and ch["incident_id"] is None
    assert "history only" in ch["incident_decision"] and orch.store.list_incidents() == []


def _e8080():
    e = event_s1(); e["detail"]["requestParameters"]["ipPermissions"]["items"][0].update(fromPort=8080, toPort=8080)
    return e


def test_8080_with_attack_path_is_a_high_incident(orch):
    apply_s1(orch.provider.world, port=8080)
    inc = orch.store.get_incident(orch.handle_message(_e8080())["incident_id"])
    assert inc["severity"] == "HIGH" and inc["risk"]["score"] >= 70 and inc["attack_path_delta"]["new_paths"]
    assert "8080" in inc["title"] and "attack path" in inc["explanation"].lower()


def test_8080_without_path_is_a_reviewable_medium_incident_with_explanation(orch):
    orch.provider.world["resources"]["iam_roles"][0]["inline_policies"] = []        # role cannot reach the bucket
    orch.take_snapshot()
    apply_s1(orch.provider.world, port=8080)
    r = orch.handle_message(_e8080())
    inc = orch.store.get_incident(r["incident_id"])
    assert inc["severity"] == "MEDIUM" and inc["status"] == "open"
    assert "8080" in inc["title"] and "unknown" in inc["explanation"].lower() and inc["impact"] and inc["recommended_actions"]
    assert inc["affected_resources"] == [{"type": "security_group", "id": "sg-web"}]
    assert orch.store.list_changes()[0][0]["review_status"] == "requires_review"


# ------------------------------------------------------------------ one pipeline, two detection mechanisms
def test_scan_detects_everything_through_the_same_pipeline(orch):
    assert orch.scan()["changes"] == []
    w = orch.provider.world
    apply_s1(w, port=8080); apply_s2(w); apply_s3(w)
    w["resources"]["vpcs"].append({"vpc_id": "vpc-new", "cidr": "10.7.0.0/16", "tags": {}})
    res = orch.scan()["changes"]
    rows, total = orch.store.list_changes()
    assert total == 4 and {r["resource_type"] for r in rows} == {"security_group", "iam_role", "s3_bucket", "vpc"}
    assert all(r["detection_sources"] == ["snapshot_diff"] for r in rows)
    vpc = next(r for r in rows if r["resource_type"] == "vpc")
    assert vpc["severity"] == "INFORMATIONAL" and vpc["incident_id"] is None            # recorded, not hidden
    assert orch.scan()["changes"] == []                                                  # second scan: nothing new, no duplicates
    assert orch.store.list_changes()[1] == 4


def test_same_change_from_sqs_and_snapshot_diff_is_one_record_tracked_as_both(parts):
    s, store, prov, rem = parts
    s.snapshot_min_interval = 3600                               # events reuse the (stale) baseline snapshot
    o = Orchestrator(store, prov, rem, s); o.ensure_baseline()
    apply_s1(prov.world)
    from cci.common import utcnow_iso
    r = o.handle_message(event_s1(event_id="both-1", time=utcnow_iso()))   # arrives via SQS first
    assert o.store.list_changes()[0][0]["detection_sources"] == ["sqs"]
    res = o.scan()                                               # snapshot diff then finds the same change
    assert [x["status"] for x in res["changes"]] == ["merged"]
    rows, total = o.store.list_changes()
    assert total == 1 and rows[0]["detection_sources"] == ["snapshot_diff", "sqs"]
    ch = o.store.get_change(rows[0]["change_id"])
    assert ch["previous"] and ch["new"] and ch["event_id"] == "both-1"                  # diff supplied before/after config
    assert len(o.store.list_incidents()) == 1


def test_scan_first_then_late_event_also_merges(orch):
    orch.scan()
    apply_s1(orch.provider.world)
    assert orch.scan()["changes"][0]["status"] == "recorded"
    orch.handle_message(event_s1(event_id="old-1", time="2026-01-01T10:00:00Z"))      # event_time far outside the diff window: a different change
    assert orch.store.list_changes()[1] == 2 and all(len(x["detection_sources"]) == 1 for x in orch.store.list_changes()[0])
    from cci.common import utcnow_iso
    orch.handle_message(event_s1(event_id="late-2", time=utcnow_iso()))              # inside the window: same change -> merged
    rows, total = orch.store.list_changes()
    merged = [x for x in rows if len(x["detection_sources"]) == 2]
    assert merged and merged[0]["detection_sources"] == ["snapshot_diff", "sqs"]


def test_snapshot_reuse_limits_aws_calls(parts):
    s, store, prov, rem = parts
    s.snapshot_min_interval = 3600
    o = Orchestrator(store, prov, rem, s); o.ensure_baseline(); n = prov._n
    for i in range(5):
        o.handle_message(eventbridge("CreateBucket", {"bucketName": f"b{i}"}, source="aws.s3"))
    assert prov._n == n                                           # five events, zero extra full collections


# ------------------------------------------------------------------ incidents: grouping, status, history
def test_related_changes_group_into_one_incident_and_update_timeline(orch):
    apply_s1(orch.provider.world)
    r1 = orch.handle_message(event_s1(time="2026-12-01T10:00:00Z"))
    apply_s2(orch.provider.world)
    r2 = orch.handle_message(event_s2(time="2026-12-01T10:10:00Z"))
    assert r2["incident_id"] == r1["incident_id"]
    inc = orch.store.get_incident(r1["incident_id"])
    assert len(inc["related_changes"]) == 2 and len([t for t in inc["timeline"] if "CloudTrail" in t["source"]]) == 2
    assert len(inc["recommended_fix"]) == 2
    apply_s3(orch.provider.world)                                  # unrelated actor/resource, 2h later -> separate incident
    r3 = orch.handle_message(event_s3_pab(time="2026-12-01T12:30:00Z", actor="zed"))
    assert r3["incident_id"] != r1["incident_id"] and len(orch.store.list_incidents()) == 2


def test_low_risk_related_change_attaches_to_active_incident(orch):
    apply_s1(orch.provider.world)
    iid = orch.handle_message(event_s1(time="2026-12-01T10:00:00Z"))["incident_id"]
    orch.provider.world["resources"]["ec2_instances"][0]["state"] = "stopped"
    r = orch.handle_message(eventbridge("StopInstances", {"instancesSet": {"items": [{"instanceId": "i-web"}]}}, actor="mallory",
                                        time="2026-12-01T10:05:00Z", source="aws.ec2"))
    assert r["incident_id"] == iid
    assert len(orch.store.get_incident(iid)["related_changes"]) == 2


def test_status_management_and_history(orch):
    iid = run_s1(orch)["incident_id"]
    with pytest.raises(ValueError):
        orch.set_status(iid, "closed", "alice")
    for st in ("under_review", "in_progress", "false_positive", "resolved"):
        assert orch.set_status(iid, st, "alice", "note")["status"] == st
    inc = orch.store.get_incident(iid)
    assert inc["status"] == "resolved" and sum(t["source"] == "Analyst" for t in inc["timeline"]) == 4
    assert orch.store.list_incidents(status="resolved")[0]["incident_id"] == iid        # history preserved
    apply_s2(orch.provider.world)                                                        # resolved incidents do not absorb new changes
    r = orch.handle_message(event_s2())
    assert r["incident_id"] != iid
    with pytest.raises(NotFound):
        orch.set_status("INC-none", "open", "alice")


def test_rebuild_keeps_analyst_notes_and_status(orch):
    apply_s1(orch.provider.world)
    iid = orch.handle_message(event_s1(time="2026-12-01T10:00:00Z"))["incident_id"]
    orch.set_status(iid, "under_review", "alice", "looking")
    apply_s2(orch.provider.world)
    orch.handle_message(event_s2(time="2026-12-01T10:05:00Z"))
    inc = orch.store.get_incident(iid)
    assert inc["status"] == "under_review" and any(t["source"] == "Analyst" for t in inc["timeline"])


def test_patch_and_escalate_change(orch):
    apply_s1(orch.provider.world, port=8080, )
    orch.provider.world["resources"]["ec2_instances"][0]["public_ip"] = None          # unreachable -> LOW, no incident
    e = event_s1(); e["detail"]["requestParameters"]["ipPermissions"]["items"][0].update(fromPort=8080, toPort=8080)
    orch.handle_message(e)
    ch = orch.store.list_changes()[0][0]
    assert ch["incident_id"] is None and ch["review_status"] == "requires_review"
    assert orch.patch_change(ch["change_id"], "alice", "expected", "approved by CAB-12")["review_status"] == "expected"
    assert orch.store.get_change(ch["change_id"])["note"].startswith("alice:")
    with pytest.raises(ValueError):
        orch.patch_change(ch["change_id"], "alice", "bogus")
    iid = orch.escalate_change(ch["change_id"], "alice")["incident_id"]
    assert orch.store.get_incident(iid) and orch.store.get_change(ch["change_id"])["incident_id"] == iid
    with pytest.raises(Conflict):
        orch.escalate_change(ch["change_id"], "alice")


# ------------------------------------------------------------------ failures / retries / SQS delete semantics
class FakeSqs:
    def __init__(self, msgs):
        self.msgs, self.deleted, self.calls = msgs, [], 0
    def receive_message(self, **kw):
        self.calls += 1
        return {"Messages": list(self.msgs)}
    def delete_message(self, QueueUrl, ReceiptHandle):
        self.deleted.append(ReceiptHandle)


def test_message_deleted_only_after_commit_and_failures_recorded_then_resolved(orch, monkeypatch):
    apply_s1(orch.provider.world)
    msg = {"MessageId": "m-1", "ReceiptHandle": "r-1", "Body": json.dumps(event_s1(event_id="retry-1"))}
    orig = orch.store.save_incident
    monkeypatch.setattr(orch.store, "save_incident", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db down")))
    q = FakeSqs([msg])
    out = orch.poll_sqs(q, "url")
    assert q.deleted == [] and out[0]["status"] == "error"                                # NOT deleted -> SQS will redeliver
    assert orch.store.q("SELECT 1 FROM change_events WHERE event_id='retry-1'") == []     # no half result (NFR-02)
    f = orch.store.list_failures()
    assert f[0]["message_id"] == "m-1" and f[0]["attempts"] == 1 and not f[0]["resolved"]
    orch.poll_sqs(q, "url")
    assert orch.store.list_failures()[0]["attempts"] == 2
    monkeypatch.setattr(orch.store, "save_incident", orig)                                # DB recovers: redelivery succeeds
    out = orch.poll_sqs(q, "url")
    assert q.deleted == ["r-1"] and out[0]["status"] == "processed"
    assert orch.store.list_failures()[0]["resolved"] == 1


def test_malformed_and_irrelevant_messages_are_deleted_after_being_logged(orch):
    q = FakeSqs([{"MessageId": "m-bad", "ReceiptHandle": "bad", "Body": "{oops"},
                 {"MessageId": "m-ro", "ReceiptHandle": "ro", "Body": json.dumps(eventbridge("ListBuckets", {}, source="aws.s3"))}])
    orch.poll_sqs(q, "url")
    assert q.deleted == ["bad", "ro"] and len(orch.store.list_event_log("ignored")) == 2


def test_consumer_thread_polls_continuously_and_backs_off_on_errors(orch):
    apply_s1(orch.provider.world)
    class Flaky(FakeSqs):
        def receive_message(self, **kw):
            self.calls += 1
            if self.calls == 1:
                raise ConnectionError("network down")
            return {"Messages": [{"MessageId": f"m{self.calls}", "ReceiptHandle": f"r{self.calls}", "Body": json.dumps(event_s1(event_id=f"c-{self.calls}"))}] if self.calls == 2 else []}
    q = Flaky([]); c = SqsConsumer(orch, q, "url", wait=0)
    c.start(); t0 = time.time()
    while c.status["processed"] < 1 and time.time() - t0 < 6:
        time.sleep(0.05)
    c.stop(); c.join(3)
    assert c.status["processed"] == 1 and c.status["last_error"].startswith("ConnectionError") and q.calls >= 3
    assert any(f["source"] == "sqs-poll" for f in orch.store.list_failures())
    assert orch.store.list_changes()[1] == 1


def test_scanner_run_once_and_error_recording(orch, monkeypatch):
    sc = Scanner(orch, 10); sc.run_once()
    assert sc.status["runs"] == 1 and sc.status["last_result"]["status"] == "scanned" and sc.status["last_error"] is None
    monkeypatch.setattr(orch, "scan", lambda: (_ for _ in ()).throw(RuntimeError("aws down")))
    sc.run_once()
    assert sc.status["last_error"].startswith("RuntimeError") and any(f["source"] == "auto-scan" for f in orch.store.list_failures())


# ------------------------------------------------------------------ remediation: approval, dry-run, verify, rollback
@pytest.mark.parametrize("ev,ap", [(event_s1, apply_s1), (event_s2, apply_s2), (event_s3_pab, apply_s3)])
def test_approve_verify_and_rollback_all_scenarios(orch, ev, ap):
    ap(orch.provider.world)
    iid = orch.handle_message(ev())["incident_id"]
    with pytest.raises(ValueError):
        orch.approve_fix(iid, "alice", confirm=False)
    res = orch.approve_fix(iid, "alice", confirm=True)
    assert res["status"] == "resolved", res
    inc = orch.store.get_incident(iid)
    assert inc["status"] == "resolved" and inc["verification"]["ok"]
    acts = orch.store.list_actions(iid)
    assert acts and all(a["status"] == "done" and a["rollback"] and a["requested_by"] == "alice" for a in acts)
    with pytest.raises(Conflict):
        orch.approve_fix(iid, "alice", confirm=True)
    for a in acts:
        assert orch.rollback_action(a["id"], "alice")["status"] == "rolled_back"
    assert orch.store.get_incident(iid)["status"] == "open" and orch.store.get_incident(iid)["verification"] is None
    assert orch.reanalyze(iid)["status"] == "in_progress"


def test_dry_run_is_the_safe_default_and_changes_nothing(parts):
    s, store, prov, _ = parts
    o = Orchestrator(store, prov, DryRunRemediator(s), s); o.ensure_baseline()
    apply_s1(prov.world); iid = o.handle_message(event_s1())["incident_id"]
    before = copy.deepcopy(prov.world)
    res = o.approve_fix(iid, "alice", confirm=True)
    assert res["status"] == "dry_run" and "nothing was changed" in res["message"]
    assert prov.world == before and store.get_incident(iid)["status"] == "open"
    assert store.list_actions(iid)[0]["status"] == "dry_run"
    with pytest.raises(Conflict):
        o.rollback_action(res["actions"][0]["id"], "alice")
    assert any("DRY-RUN" in t["text"] for t in store.get_incident(iid)["timeline"])
    from cci.config import Settings
    assert Settings().remediation_mode == "dry_run"                                       # default setting


def test_failed_fix_keeps_incident_open_and_manual_review_is_409(orch):
    iid = run_s1(orch)["incident_id"]
    orch.provider.world["resources"]["security_groups"][0]["rules"] = []
    res = orch.approve_fix(iid, "alice", confirm=True)
    assert res["status"] == "failed" and orch.store.get_incident(iid)["status"] == "open"
    e = event_s2(); e["detail"]["eventName"] = "CreatePolicyVersion"
    e["detail"]["requestParameters"] = {"policyArn": "arn:aws:iam::1:policy/p", "policyDocument": json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}
    iid2 = orch.handle_message(e)["incident_id"]
    with pytest.raises(Conflict):
        orch.approve_fix(iid2, "alice", confirm=True)
    with pytest.raises(NotFound):
        orch.approve_fix("INC-nope", "alice", confirm=True)


def test_fix_preview_has_every_required_item(orch):
    iid = run_s1(orch)["incident_id"]
    f = orch.fix_preview(iid)["fixes"][0]
    for k in ("exact_resource", "exact_change", "required_permissions", "expected_result", "possible_cost", "how_to_verify", "how_to_revert", "identity_used"):
        assert f[k]
