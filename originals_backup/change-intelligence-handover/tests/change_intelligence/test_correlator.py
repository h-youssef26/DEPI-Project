import json
from pathlib import Path

from src.change_intelligence.context import load_snapshot
from src.change_intelligence.models import Severity
from src.change_intelligence.pipeline import analyze

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def snapshot() -> dict:
    data = load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")
    role = next(r for r in data["resources"]["iam_roles"] if r["role_name"] == "AppRole")
    role["inline_policies"].append(
        {"policy_name": "TooBroad", "document": {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}}
    )
    return data


def s1_by_ahmed() -> dict:
    raw = load("s1_eventbridge_wrapped.json")
    raw["detail"]["eventTime"] = "2026-10-24T10:35:12Z"
    raw["detail"]["userIdentity"] = {"type": "IAMUser", "userName": "ahmed"}
    return raw


def all_events() -> list[dict]:
    return [
        s1_by_ahmed(),
        load("s2_put_role_policy.json"),
        load("s3a_delete_public_access_block.json"),
        load("s3b_put_bucket_policy.json"),
    ]


def test_s1_and_s2_form_one_incident():
    incidents = analyze([s1_by_ahmed(), load("s2_put_role_policy.json")], snapshot())

    assert len(incidents) == 1
    assert len(incidents[0].changes) == 2


def test_s3_pair_forms_one_incident():
    incidents = analyze([load("s3a_delete_public_access_block.json"), load("s3b_put_bucket_policy.json")], snapshot())

    assert len(incidents) == 1
    assert len(incidents[0].diffs) == 2


def test_four_events_make_two_incidents():
    assert len(analyze(all_events(), snapshot())) == 2


def test_events_outside_time_window_are_separate():
    late = load("s3b_put_bucket_policy.json")
    late["eventTime"] = "2026-10-24T13:21:30Z"

    incidents = analyze([load("s3a_delete_public_access_block.json"), late], snapshot())

    assert len(incidents) == 2


def test_different_actor_is_separate():
    other = load("s3b_put_bucket_policy.json")
    other["userIdentity"] = {"type": "IAMUser", "userName": "sara"}

    incidents = analyze([load("s3a_delete_public_access_block.json"), other], snapshot())

    assert len(incidents) == 2


def test_incident_risk_is_the_highest_of_its_changes():
    first, second = analyze(all_events(), snapshot())

    assert (first.risk.total, first.risk.severity) == (90, Severity.CRITICAL)
    assert (second.risk.total, second.risk.severity) == (70, Severity.HIGH)


def test_root_cause_is_the_first_change():
    first, second = analyze(all_events(), snapshot())

    assert first.root_cause.event_name == "AuthorizeSecurityGroupIngress"
    assert second.root_cause.event_name == "DeletePublicAccessBlock"


def test_failed_attempt_is_listed_but_not_counted():
    failed = load("s3b_put_bucket_policy.json")
    failed["errorCode"] = "AccessDenied"

    incident = analyze([load("s3a_delete_public_access_block.json"), failed], snapshot())[0]

    assert len(incident.changes) == 2
    assert len(incident.diffs) == 1
    assert incident.risk.total == 40
    assert any("failed" in line for line in incident.timeline)


def test_findings_are_attached_by_resource():
    findings = [{"resource_id": "customer-data", "type": "Policy:S3/BucketAnonymousAccessGranted"}, {"resource_id": "other"}]

    incident = analyze([load("s3b_put_bucket_policy.json")], snapshot(), findings=findings)[0]

    assert incident.findings == [findings[0]]