"""build_incident: pure function over the incident's CHANGE records (any resource type, any severity)."""
from ..common import max_severity, parse_time, severity_for_score, short_hash
from ..remediation.catalog import plan_fixes
from .correlation import change_key
from .mitre import tags_for_changes
from .risk import NODE_PREFIX, change_nodes, score_changes

SRC = {"sqs": "CloudTrail/SQS", "snapshot_diff": "SnapshotDiff"}


def _fmt(t):
    return parse_time(t).strftime("%Y-%m-%d %H:%M:%S UTC")


def source_label(ch):
    return " + ".join(SRC.get(s, s) for s in ch["detection_sources"])


def aspect_lines(ch):
    out = []
    for a in ch.get("aspects", []):
        k = a["kind"]
        if k in ("sg_rule_added", "sg_rule_removed"):
            port = "all" if a.get("protocol") in ("-1", "all") else (str(a["from_port"]) if a["from_port"] == a["to_port"] else f"{a['from_port']}-{a['to_port']}")
            out.append(f"{'+' if k.endswith('added') else '-'} {a['direction']} {a.get('protocol')}/{port} {'from' if a['direction'] == 'ingress' else 'to'} {a.get('cidr') or 'security group'}")
        elif k == "iam_inline_policy_put":
            out.append(f"+ inline policy {a['policy_name']} on {a['role_name']}")
        elif k == "iam_policy_attached":
            out.append(f"+ managed policy {a.get('policy_arn')} on {a['role_name']}")
        elif k in ("iam_policy_detached", "iam_inline_policy_deleted"):
            out.append(f"- {k.split('_', 1)[1].replace('_', ' ')} {a.get('policy_arn') or a.get('policy_name')} on {a['role_name']}")
        elif k == "s3_pab":
            out.append(f"{'-' if a.get('weakened') else '~'} Block Public Access on {a['bucket']}")
        elif k == "s3_policy_set":
            out.append(f"+ bucket policy on {a['bucket']}" + (" (public principal)" if a.get("public") else ""))
        elif k == "s3_acl":
            out.append(f"{'+' if a.get('public') else '~'} ACL on {a['bucket']}" + (" grants public access" if a.get("public") else ""))
        elif k.endswith(("_created", "_deleted")):
            out.append(f"{'+' if k.endswith('created') else '-'} {ch['resource_type']} {ch['resource_id']}")
        elif k in ("route_added", "route_removed"):
            out.append(f"{'+' if k == 'route_added' else '-'} route {a.get('destination')} -> {a.get('target')} on {a['route_table']}")
        elif "from" in a and "to" in a:
            out.append(f"~ {k.replace('_', ' ')}: {a['from']} -> {a['to']}")
        else:
            out.append(f"~ {k.replace('_', ' ')}")
    return out


def build_incident(changes, before, after, ctx, findings=None):
    """changes: change dicts with `assessment`. ctx: assessment.Context(after, before)."""
    findings = findings or []
    ch = sorted(changes, key=lambda c: parse_time(c["event_time"]))
    nodes = set(change_nodes(ch))
    related_paths = []
    for p in ctx.new_paths + [x for x in ctx.paths if x not in ctx.new_paths]:
        if nodes & set(p["nodes"]) and p["id"] not in {q["id"] for q in related_paths}:
            related_paths.append(p)
    model = score_changes(ch, ctx, related_paths)
    top_score = max(c["assessment"]["risk_score"] for c in ch)
    score = max(top_score, model["score"])
    sev = max_severity(severity_for_score(score), *(c["assessment"]["severity"] for c in ch))
    top = max(ch, key=lambda c: (c["assessment"]["risk_score"], -parse_time(c["event_time"]).timestamp()))
    on_path = [c for c in ch if f"{NODE_PREFIX.get(c['resource_type'], 'x')}:{c['resource_id']}" in {n for p in related_paths for n in p["nodes"]}
               and c["assessment"]["risk_score"] >= 40]
    root = min(on_path or [c for c in ch if c["assessment"]["severity"] == top["assessment"]["severity"]],
               key=lambda c: parse_time(c["event_time"]))
    who = (root.get("actor") or {}).get("name")
    who_txt = f"{who} performed {root['event_name']}" if who and not str(who).startswith("unknown") and root.get("event_name") else \
        f"a change ({root['action']}) was detected by {source_label(root)}"
    reasons = root["assessment"]["reasons"]
    explanation = f"On {_fmt(root['event_time'])}, {who_txt} on {root['resource_type']} {root['resource_id']}: {reasons[0] if reasons else root['summary']}"
    if related_paths:
        explanation += f" This opens an attack path: {related_paths[0]['description']}."
    own = [r for r in reasons if not r.startswith("Attack path:")] or reasons
    title = own[0].split(". ")[0].rstrip(".")[:150] if own else root["summary"]
    fix_events = [{"offending": c["assessment"]["offending"], "change_type": "CHANGE", "applied": True} for c in ch if c["assessment"]["offending"]]
    fixes = plan_fixes(fix_events, after)
    actions = []
    for c in sorted(ch, key=lambda c: -c["assessment"]["risk_score"]):
        actions += [x for x in c["assessment"]["recommended_actions"] if x not in actions]
    actions += [f"Fix available (dry-run first): {f['action']} {f['params']}" for f in fixes if f["automatic"]]
    timeline = [{"time": c["event_time"], "source": source_label(c),
                 "text": f"{c['summary']} [{c['assessment']['severity']}, score {c['assessment']['risk_score']}]"} for c in ch]
    timeline += [{"time": f["time"], "source": "GuardDuty", "text": f"{f.get('type')} on {f.get('resource_id')} (severity {f.get('severity')})"} for f in findings]
    for p in related_paths:
        timeline.append({"time": ch[-1]["event_time"], "source": "SecurityGraph", "text": f"Attack path: {p['description']} (score {p['path_score']})"})
    diff = []
    for c in ch:
        diff += [l for l in aspect_lines(c) if l not in diff]
    affected = []
    for c in ch:
        if {"type": c["resource_type"], "id": c["resource_id"]} not in affected:
            affected.append({"type": c["resource_type"], "id": c["resource_id"]})
    delta = ctx.delta or {}
    return {
        "incident_id": "INC-" + short_hash(root["dedup_key"]), "status": "open",
        "title": title, "description": explanation, "severity": sev, "change_type": root["resource_type"] + ":" + root["action"],
        "root_cause_event_id": root.get("event_id") or root["change_id"],
        "first_event_time": ch[0]["event_time"], "last_event_time": ch[-1]["event_time"], "detected_at": ch[0]["detected_at"],
        "explanation": explanation, "impact": next((c["assessment"]["impact"] for c in [top] if c["assessment"]["impact"]), ""),
        "recommended_actions": actions, "timeline": sorted(timeline, key=lambda x: parse_time(x["time"])), "diff": diff,
        "affected_resources": affected,
        "related_changes": [{"change_id": c["change_id"], "summary": c["summary"], "severity": c["assessment"]["severity"],
                             "risk_score": c["assessment"]["risk_score"]} for c in ch],
        "attack_path_delta": {"before_snapshot": before.get("snapshot_id") if before else None, "after_snapshot": after.get("snapshot_id"),
                              "new_paths": related_paths, "closed_paths": delta.get("removed_attack_paths", []),
                              "exposure_changes": delta.get("exposure_changes", {"added": [], "removed": []}),
                              "access_changes": delta.get("access_changes", [])},
        "findings": findings,
        "risk": {"score": score, "level": severity_for_score(score), "breakdown": model["breakdown"],
                 "reasons": model["reasons"] + [r for c in ch for r in c["assessment"]["reasons"][:2]]},
        "recommended_fix": fixes, "mitre": tags_for_changes(ch), "verification": None,
        "meta": {"change_ids": [c["change_id"] for c in ch], "event_ids": [c["event_id"] for c in ch if c.get("event_id")],
                 "actors": sorted({(c.get("actor") or {}).get("name") for c in ch if (c.get("actor") or {}).get("name")
                                   and not str((c.get("actor") or {}).get("name")).startswith("unknown")}),
                 "resource_keys": sorted({change_key(c) for c in ch}), "resource_nodes": sorted(nodes),
                 "offending": [o for c in ch for o in c["assessment"]["offending"]],
                 "before_snapshot_id": (before or after).get("snapshot_id"), "after_snapshot_id": after.get("snapshot_id"),
                 "data_gaps": after.get("data_gaps", [])},
    }
