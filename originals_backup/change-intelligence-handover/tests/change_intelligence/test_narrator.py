import json
from pathlib import Path

from src.change_intelligence.context import load_snapshot
from src.change_intelligence.narrator import format_incident
from src.change_intelligence.pipeline import analyze

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def s3_incident():
    snapshot = load_snapshot(FIXTURES / "sample-snapshot-after-s1.json")
    raw = [load("s3a_delete_public_access_block.json"), load("s3b_put_bucket_policy.json")]
    return analyze(raw, snapshot)[0]


def test_timeline_has_one_line_per_change_in_time_order():
    incident = s3_incident()

    assert len(incident.timeline) == 2
    assert "11:20:05" in incident.timeline[0]
    assert "- BlockPublicAccess" in incident.timeline[0]
    assert "11:21:30" in incident.timeline[1]


def test_fixes_undo_the_newest_change_first():
    fixes = s3_incident().recommended_fix

    assert len(fixes) == 2
    assert "bucket policy" in fixes[0]
    assert "Block Public Access" in fixes[1]


def test_summary_and_report_text():
    incident = s3_incident()
    text = format_incident(incident)

    assert incident.summary.startswith("HIGH risk (70/100)")
    assert "Root cause" in incident.summary
    assert "Timeline:" in text and "Recommended fix:" in text