import json
from pathlib import Path

from src.change_intelligence.context import build_context, load_snapshot
from src.change_intelligence.differ import diff
from src.change_intelligence.models import Severity
from src.change_intelligence.normalizer import normalize
from src.change_intelligence.risk import score

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def snapshot_after_s1() -> dict:
    return load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")


def snapshot_baseline() -> dict:
    return load_snapshot(FIXTURES / "sample-snapshot-baseline.json")


def snapshot_with_too_broad_policy() -> dict:
    snapshot = snapshot_after_s1()
    role = next(r for r in snapshot["resources"]["iam_roles"] if r["role_name"] == "AppRole")
    role["inline_policies"].append(
        {
            "policy_name": "TooBroad",
            "document": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
            },
        }
    )
    return snapshot


def assess(raw: dict, snapshot: dict):
    event = normalize(raw)
    return score(event, diff(event), build_context(event, snapshot))


def parts(result):
    return (result.exposure, result.privilege, result.data_sensitivity, result.environment)


def test_s1_open_ssh_to_world_is_high():
    result = assess(load("s1_eventbridge_wrapped.json"), snapshot_after_s1())

    assert parts(result) == (40, 10, 20, 0)
    assert result.total == 70
    assert result.severity == Severity.HIGH
    assert len(result.reasons) == 4


def test_s2_s3_wildcard_on_public_server_role_is_high():
    result = assess(load("s2_put_role_policy.json"), snapshot_with_too_broad_policy())

    assert parts(result) == (25, 30, 20, 0)
    assert result.total == 75
    assert result.severity == Severity.HIGH


def test_s3a_public_access_block_removed_is_medium():
    result = assess(load("s3a_delete_public_access_block.json"), snapshot_after_s1())

    assert parts(result) == (20, 0, 20, 0)
    assert result.total == 40
    assert result.severity == Severity.MEDIUM


def test_s3b_public_bucket_policy_is_high():
    result = assess(load("s3b_put_bucket_policy.json"), snapshot_after_s1())

    assert parts(result) == (40, 10, 20, 0)
    assert result.total == 70
    assert result.severity == Severity.HIGH


def test_benign_web_port_is_low():
    raw = load("s1_eventbridge_wrapped.json")
    permission = raw["detail"]["requestParameters"]["ipPermissions"]["items"][0]
    permission["fromPort"] = 443
    permission["toPort"] = 443

    result = assess(raw, snapshot_baseline())

    assert result.exposure == 5
    assert result.total == 35
    assert result.severity == Severity.LOW