import json
from pathlib import Path

from src.change_intelligence.context import build_context, load_snapshot
from src.change_intelligence.normalizer import normalize

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_context_customer_bucket_is_high_sensitivity():
    snapshot = load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")
    event = normalize(load("s3b_put_bucket_policy.json"))

    context = build_context(event, snapshot)

    assert context.sensitivity == "high"
    assert context.environment == "lab"


def test_context_unknown_bucket_falls_back_to_defaults():
    snapshot = load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")
    raw = load("s3b_put_bucket_policy.json")
    raw["requestParameters"]["bucketName"] = "some-other-bucket"

    context = build_context(normalize(raw), snapshot)

    assert context.sensitivity == "unknown"


def test_context_s1_after_snapshot_is_internet_facing():
    snapshot = load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")
    event = normalize(load("s1_eventbridge_wrapped.json"))

    context = build_context(event, snapshot)

    assert context.internet_facing is True
    assert context.sensitivity == "high"
    assert context.reachable_privilege == 10


def test_context_s1_baseline_snapshot_is_not_internet_facing():
    snapshot = load_snapshot(FIXTURES / "sample-snapshot-baseline.json")
    event = normalize(load("s1_eventbridge_wrapped.json"))

    context = build_context(event, snapshot)

    assert context.internet_facing is False
    assert context.sensitivity == "high"


def test_context_unknown_security_group_falls_back_to_defaults():
    snapshot = load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")
    raw = load("s1_eventbridge_wrapped.json")
    raw["detail"]["requestParameters"]["groupId"] = "sg-does-not-exist"

    context = build_context(normalize(raw), snapshot)

    assert context.internet_facing is False
    assert context.reachable_privilege == 0