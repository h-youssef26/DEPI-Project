import json
from pathlib import Path

from src.change_intelligence.context import load_snapshot
from src.change_intelligence.pipeline import analyze

FIXTURES = Path(__file__).parent / "fixtures"


def test_non_cloudtrail_events_are_skipped():
    snapshot = load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")
    config_event = {"detail-type": "Config Configuration Item Change", "source": "aws.config", "detail": {}}
    s3b = json.loads((FIXTURES / "s3b_put_bucket_policy.json").read_text(encoding="utf-8"))

    incidents = analyze([config_event, s3b], snapshot)

    assert len(incidents) == 1


def test_no_events_means_no_incidents():
    snapshot = load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")

    assert analyze([], snapshot) == []