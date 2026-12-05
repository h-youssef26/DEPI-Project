"""Correlation rules (design 7.3). Pure functions."""
from ..common import parse_time

FINDING_WINDOW_MIN = 120


def event_node(event):
    """Graph node id of the resource an event touched."""
    r = event.get("resource") or {}
    t, i = (r.get("type") or ""), r.get("id")
    if not i:
        return None
    if t.endswith("SecurityGroup"):
        return f"sg:{i}"
    if t.endswith("Role"):
        return f"role:{i}"
    if t.endswith("Bucket"):
        return f"bucket:{i}"
    if t.endswith("Instance"):
        return f"ec2:{i}"
    return None


def incident_nodes(incident):
    nodes = set()
    for p in incident.get("attack_path_delta", {}).get("new_paths", []):
        nodes.update(n["id"] if isinstance(n, dict) else n for n in p["nodes"])
    nodes.update(incident.get("meta", {}).get("resource_nodes", []))
    return nodes


def change_key(change):
    return f"{change['resource_type']}:{change['resource_id']}"


def match_change(change, incident, window_min=30):
    """Design 7.3 for unified changes: join an ACTIVE incident when (same known actor OR same resource OR resource on its
    attack path) AND within `window_min` minutes of the incident's last change."""
    from ..common import ACTIVE_INCIDENT_STATUSES
    if incident.get("status") not in ACTIVE_INCIDENT_STATUSES:
        return False
    if _minutes(change["event_time"], incident["last_event_time"]) > window_min:
        return False
    actor = (change.get("actor") or {}).get("name")
    known = actor and not str(actor).startswith("unknown")
    meta = incident.get("meta", {})
    node = None
    from .risk import NODE_PREFIX
    if change["resource_type"] in NODE_PREFIX:
        node = f"{NODE_PREFIX[change['resource_type']]}:{change['resource_id']}"
    return bool((known and actor in incident_actors(incident)) or change_key(change) in meta.get("resource_keys", [])
                or (node and node in incident_nodes(incident)))


def incident_actors(incident):
    return set(incident.get("meta", {}).get("actors", []))


def _minutes(a, b):
    return abs((parse_time(a) - parse_time(b)).total_seconds()) / 60.0


def match_event(event, incident, window_min=30):
    """True if `event` belongs to the open `incident`: same actor OR resource on its path/resources, AND within
    `window_min` minutes of the incident's last event."""
    if incident.get("status") != "open":
        return False
    if _minutes(event["event_time"], incident["last_event_time"]) > window_min:
        return False
    actor = (event.get("actor") or {}).get("name")
    known_actor = actor and not str(actor).startswith("unknown")
    return bool((known_actor and actor in incident_actors(incident)) or
                (event_node(event) in incident_nodes(incident)))


def match_finding(finding, incident):
    """GuardDuty finding joins an open incident when its resource is on the incident's path, within 2 hours."""
    from ..common import ACTIVE_INCIDENT_STATUSES
    if incident.get("status") not in ACTIVE_INCIDENT_STATUSES or not finding.get("resource_id"):
        return False
    ids = {n.split(":", 1)[1] for n in incident_nodes(incident) if ":" in n}
    if finding["resource_id"] not in ids:
        return False
    return _minutes(finding["time"], incident["last_event_time"]) <= FINDING_WINDOW_MIN
