from datetime import timezone

from .models import ChangeEvent, DiffItem, Incident, RiskScore

Change = tuple[ChangeEvent, list[DiffItem]]


def _when(event: ChangeEvent) -> str:
    return event.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def sentence(event: ChangeEvent, diffs: list[DiffItem]) -> str:
    target = f"{event.resource_type} {event.resource_id}"
    if event.error_code:
        return f"{event.actor} tried {event.event_name} on {target} but it failed ({event.error_code})"
    if not diffs:
        return f"{event.actor} ran {event.event_name} on {target}"
    changes = "; ".join(f"{d.op} {d.value}" for d in diffs)
    return f"{event.actor} changed {target}: {changes}"


def build_timeline(changes: list[Change]) -> list[str]:
    return [f"{_when(event)}  {sentence(event, diffs)}" for event, diffs in changes]


def build_summary(root: ChangeEvent, root_diffs: list[DiffItem], risk: RiskScore, change_count: int) -> str:
    text = f"{risk.severity.value} risk ({risk.total}/100). Root cause: {sentence(root, root_diffs)}."
    if change_count > 1:
        text += f" The incident combines {change_count} related changes."
    return text


def _fix_for(event: ChangeEvent, item: DiffItem) -> str:
    target = event.resource_id
    if item.path == "ingress" and item.op == "+":
        return f"Revoke the inbound rule '{item.value}' on security group {target}"
    if item.path == "policy" and item.op == "+":
        name = event.request_params.get("policyName", "the policy")
        return f"Delete inline policy '{name}' ({item.value}) from role {target}"
    if item.path == "attached_policy" and item.op == "+":
        return f"Detach policy {item.value} from role {target}"
    if item.path == "bucket_policy" and item.op == "+":
        return f"Delete or tighten the bucket policy statement ({item.value}) on bucket {target}"
    if item.path == "public_access_block" and item.op == "-":
        return f"Re-enable S3 Block Public Access on bucket {target}"
    return ""


def build_fixes(changes: list[Change]) -> list[str]:
    """Undo the newest change first. Duplicates are removed."""
    fixes: list[str] = []
    for event, diffs in reversed(changes):
        for item in diffs:
            fix = _fix_for(event, item)
            if fix and fix not in fixes:
                fixes.append(fix)
    return fixes


def format_incident(incident: Incident) -> str:
    lines = [
        f"=== {incident.incident_id} ===",
        incident.summary,
        "",
        "Timeline:",
        *[f"  {line}" for line in incident.timeline],
        "",
        "Risk breakdown:",
        *[f"  - {reason}" for reason in incident.risk.reasons],
        "",
        "Recommended fix:",
        *[f"  {i}. {fix}" for i, fix in enumerate(incident.recommended_fix, 1)],
    ]
    return "\n".join(lines)