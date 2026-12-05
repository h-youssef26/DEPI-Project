import json
from pathlib import Path

from .context import load_snapshot
from .correlator import DEFAULT_WINDOW_MINUTES, build_incidents
from .models import Incident
from .narrator import format_incident
from .normalizer import normalize


def analyze(raw_events: list[dict], snapshot: dict, window_minutes: int = DEFAULT_WINDOW_MINUTES, findings: list[dict] | None = None) -> list[Incident]:
    """Raw events (CloudTrail or EventBridge-wrapped) in, incidents out."""
    events = []
    for raw in raw_events:
        try:
            events.append(normalize(raw))
        except ValueError:
            continue  # not a CloudTrail API event (for example an AWS Config event)
    return build_incidents(events, snapshot, window_minutes, findings)


def _demo() -> None:
    fixtures = Path(__file__).resolve().parents[2] / "tests" / "change_intelligence" / "fixtures"

    def load(name: str) -> dict:
        return json.loads((fixtures / name).read_text(encoding="utf-8"))

    s1 = load("s1_eventbridge_wrapped.json")
    s1["detail"]["eventTime"] = "2026-10-24T10:35:12Z"
    s1["detail"]["userIdentity"] = {"type": "IAMUser", "userName": "ahmed"}
    raw_events = [s1, load("s2_put_role_policy.json"), load("s3a_delete_public_access_block.json"), load("s3b_put_bucket_policy.json")]

    snapshot = load_snapshot(fixtures / "sample-snapshot-after-s1.json")
    role = next(r for r in snapshot["resources"]["iam_roles"] if r["role_name"] == "AppRole")
    role["inline_policies"].append(
        {"policy_name": "TooBroad", "document": {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}}
    )

    for incident in analyze(raw_events, snapshot):
        print(format_incident(incident))
        print()


if __name__ == "__main__":
    _demo()