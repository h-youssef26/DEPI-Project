import json
from pathlib import Path

from src.change_intelligence.differ import diff
from src.change_intelligence.models import DiffItem
from src.change_intelligence.normalizer import normalize

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_diff_s1_open_ssh_to_world():
    result = diff(normalize(load("s1_authorize_sg_ingress.json")))

    assert result == [DiffItem(op="+", path="ingress", value="tcp/22 from 0.0.0.0/0")]


def test_diff_s2_add_s3_wildcard_to_role():
    result = diff(normalize(load("s2_put_role_policy.json")))

    assert result == [DiffItem(op="+", path="policy", value="s3:* on *")]


def test_diff_s3a_delete_public_access_block():
    result = diff(normalize(load("s3a_delete_public_access_block.json")))

    assert result == [
        DiffItem(op="-", path="public_access_block", value="BlockPublicAccess")
    ]

def test_diff_s3b_public_bucket_policy():
    result = diff(normalize(load("s3b_put_bucket_policy.json")))

    assert result == [
            DiffItem(
                op="+",
                path="bucket_policy",
                value="Principal:* can s3:GetObject on arn:aws:s3:::customer-data/*",
            )
        ]


def test_diff_ignores_failed_call():
    raw = load("s3b_put_bucket_policy.json")
    raw["errorCode"] = "AccessDenied"

    assert diff(normalize(raw)) == []


def test_diff_s3a_variant_event_name():
    raw = load("s3a_delete_public_access_block.json")
    raw["eventName"] = "DeleteBucketPublicAccessBlock"

    result = diff(normalize(raw))

    assert result == [
        DiffItem(op="-", path="public_access_block", value="BlockPublicAccess")
    ]


def test_diff_s2_revert_delete_role_policy():
    raw = load("s2_put_role_policy.json")
    raw["eventName"] = "DeleteRolePolicy"
    raw["requestParameters"] = {"roleName": "AppRole", "policyName": "TooBroad"}

    result = diff(normalize(raw))

    assert result == [DiffItem(op="-", path="policy", value="TooBroad")]