from datetime import timedelta

from .context import build_context, instances_for_event
from .differ import diff
from .models import ChangeEvent, Incident, RiskContext
from .narrator import build_fixes, build_summary, build_timeline
from .risk import score

DEFAULT_WINDOW_MINUTES = 30


def _keys(event: ChangeEvent, snapshot: dict) -> set[str]:
    """Things this change touches. Two changes are related if they share a key."""
    keys = set()
    if event.resource_id != "unknown":
        keys.add(f"{event.resource_type}:{event.resource_id}")
    for instance in instances_for_event(event, snapshot):
        keys.add(f"instance:{instance['instance_id']}")
    return keys


def group_events(events: list[ChangeEvent], snapshot: dict, window_minutes: int = DEFAULT_WINDOW_MINUTES) -> list[list[ChangeEvent]]:
    window = timedelta(minutes=window_minutes)
    groups: list[dict] = []

    for event in sorted(events, key=lambda e: e.timestamp):
        keys = _keys(event, snapshot)
        matched = False
        for group in groups:
            last = group["events"][-1]
            same_actor = group["actor"] == event.actor
            close_in_time = event.timestamp - last.timestamp <= window

            if same_actor and close_in_time and (group["keys"] & keys):
                group["events"].append(event)
                group["keys"] |= keys
                matched = True
                break
        if not matched:
            groups.append({"actor": event.actor, "events": [event], "keys": keys})

    return [group["events"] for group in groups]


def build_incident(events: list[ChangeEvent], snapshot: dict, findings: list[dict] | None = None) -> Incident:
    changes = [(event, diff(event)) for event in events]
    successful = [(event, diffs) for event, diffs in changes if not event.error_code]
    meaningful = [(event, diffs) for event, diffs in successful if diffs]

    scores = [score(event, diffs, build_context(event, snapshot)) for event, diffs in meaningful]
    risk = max(scores, key=lambda s: s.total) if scores else score(events[0], [], RiskContext())

    root, root_diffs = (meaningful or successful or changes)[0]
    resource_ids = {event.resource_id for event in events}
    matched = [f for f in (findings or []) if f.get("resource_id") in resource_ids]

    return Incident(
        incident_id=f"INC-{events[0].timestamp:%Y%m%d-%H%M%S}",
        changes=events,
        diffs=[item for _, diffs in successful for item in diffs],
        risk=risk,
        root_cause=root,
        timeline=build_timeline(changes),
        summary=build_summary(root, root_diffs, risk, len(events)),
        recommended_fix=build_fixes(successful),
        findings=matched,
    )


def build_incidents(events: list[ChangeEvent], snapshot: dict, window_minutes: int = DEFAULT_WINDOW_MINUTES, findings: list[dict] | None = None) -> list[Incident]:
    return [build_incident(group, snapshot, findings) for group in group_events(events, snapshot, window_minutes)]