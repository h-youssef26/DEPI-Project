#!/usr/bin/env python3
"""
Part 3 entry point: Security Graph & Attack Paths.

  python -m src.analyze --before samples/sample-snapshot-baseline.json \
                        --after  samples/sample-snapshot-after-s1.json \
                        --events samples/events/raw_events_s1_s2_s3.json  [--out report.json]

Inputs : two Part 1 snapshots (schema v1.0) + optional change events (raw EventBridge/SQS
         messages from Part 1: a JSON list or the .jsonl file saved by src/tools/read_events.py).
Output : a text summary on screen and (with --out) a JSON report for Roles 4/5.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .detection.classifier import classify_event
from .detection.normalizer import normalize_many
from .graph.attack_paths import find_attack_paths
from .graph.builder import bucket_node, build_graph, role_node, sg_node
from .graph.diff import SEV_ORDER, diff_graphs

NODE_FOR = {"AWS::EC2::SecurityGroup": sg_node, "AWS::IAM::Role": role_node, "AWS::S3::Bucket": bucket_node}


def _parse_time(t):
    """ISO time -> aware datetime. A time written without timezone is taken as UTC (never crashes on compare)."""
    try:
        dt = datetime.fromisoformat(str(t).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _caused_by(node, kind, path, diff):
    """Is `path` new/changed *because of* a change to `node`?  (avoids crediting an event with another event's path)"""
    nodes = path["nodes"]
    if kind == "sg":        # exposure of this security group was added
        return node in nodes and any(x["node"] == node for x in diff["exposure_changes"]["added"])
    if kind == "role":      # this role's data access was widened towards the path's target
        return len(nodes) >= 2 and nodes[-2] == node and any(
            a["role"] == node and a["bucket"] == nodes[-1] and a["kind"] == "widened" for a in diff["access_changes"])
    if kind == "bucket":    # bucket became public, or access to it was widened
        return nodes[-1] == node and (nodes[1] == node or any(
            a["bucket"] == node and a["kind"] == "widened" for a in diff["access_changes"]))
    return False


def link_event(event, graph, diff, after_taken_at=None):
    """Say what one classified event did to the attack surface."""
    out = {k: event.get(k) for k in ("event_id", "event_time", "event_name", "change_type",
                                     "severity", "reason", "applied")}
    out["actor"] = (event.get("actor") or {}).get("name")
    res = event.get("resource") or {}
    out["resource"] = res
    make = NODE_FOR.get(res.get("type"))
    node = make(res["id"]) if make and res.get("id") else None
    out["graph_node"] = node
    t_ev, t_snap = _parse_time(event.get("event_time")), _parse_time(after_taken_at)
    if event["change_type"] == "BENIGN":
        out["impact"] = "No security-relevant change."
    elif not event.get("applied", True):
        out["impact"] = "The API call failed, so nothing changed in the account."
    elif node is None:
        out["impact"] = f'Resource type {res.get("type")} is not modelled in the graph.'
    elif t_ev and t_snap and t_ev > t_snap:
        out["impact"] = "Event is newer than the 'after' snapshot: take a new snapshot to see its effect."
    elif node not in graph.nodes:
        out["impact"] = f"{node} is not in the 'after' snapshot (deleted?)."
    else:
        kind = node.split(":", 1)[0]
        new = [p for p in diff["new_attack_paths"] if _caused_by(node, kind, p, diff)]
        chg = [c for c in diff["changed_attack_paths"]
               if _caused_by(node, kind, {"nodes": c["id"].split(" > ")}, diff)]
        widened = [a for a in diff["access_changes"] if node in (a["role"], a["bucket"]) and a["kind"] == "widened"]
        out["related_new_paths"] = [p["id"] for p in new]
        if new:
            top = max(new, key=lambda p: SEV_ORDER[p["path_severity"]])
            out["impact"] = (f"Created {len(new)} new attack path(s); worst: {top['path_severity']} "
                             f"({top['path_score']}/100) to {top['target']}.")
        elif chg:
            out["impact"] = f"Increased risk of {len(chg)} existing attack path(s)."
        elif widened:
            out["impact"] = ("Widened data access but no Internet-reachable path uses it yet "
                             "(becomes an attack path if the resource is ever exposed).")
        else:
            out["impact"] = ("No new attack path between these two snapshots "
                             "(already exposed before, or the change is not in the 'after' snapshot).")
    return out


def analyze(before_snap, after_snap, raw_events=None):
    gb, ga = build_graph(before_snap), build_graph(after_snap)
    diff = diff_graphs(gb, ga)
    warnings = [f"before: {w}" for w in gb.warnings] + [f"after: {w}" for w in ga.warnings]

    events = []
    if raw_events:
        normalized, skipped = normalize_many(raw_events)
        if skipped:
            warnings.append(f"{skipped} event(s) skipped (not CloudTrail API calls)")
        events = [link_event(classify_event(e), ga, diff, after_snap.get("taken_at")) for e in normalized]

    new = diff["new_attack_paths"]
    worst = max((p["path_severity"] for p in new), key=lambda s: SEV_ORDER[s], default=None)
    return {
        "before": {"snapshot_id": before_snap.get("snapshot_id"), "taken_at": before_snap.get("taken_at")},
        "after": {"snapshot_id": after_snap.get("snapshot_id"), "taken_at": after_snap.get("taken_at")},
        "summary": {"attack_paths_before": diff["paths_before"], "attack_paths_after": diff["paths_after"],
                    "new": len(new), "removed": len(diff["removed_attack_paths"]),
                    "changed": len(diff["changed_attack_paths"]), "worst_new_path_severity": worst},
        **diff,
        "events": events,
        "current_attack_paths": find_attack_paths(ga),
        "warnings": warnings,
    }


def format_report(r):
    s, L = r["summary"], []
    L.append(f'Attack paths: {s["attack_paths_before"]} before -> {s["attack_paths_after"]} after '
             f'(new {s["new"]}, removed {s["removed"]}, changed {s["changed"]})')
    if r["events"]:
        L.append("\nChange events")
        for e in r["events"]:
            L.append(f'  [{e["severity"]:8}] {e["change_type"]:30} {e["event_name"]} on {e["resource"].get("id") or "-"} '
                     f'by {e["actor"]}\n             {e["impact"]}')
    for title, key in (("NEW attack paths", "new_attack_paths"), ("REMOVED attack paths", "removed_attack_paths")):
        if r[key]:
            L.append(f"\n{title}")
            for p in r[key]:
                L.append(f'  [{p["path_severity"]:8} {p["path_score"]:>3}/100] {p["description"]}\n'
                         f'             exposure: {p["exposure"]}')
                if p["fix_candidates"]:
                    f = p["fix_candidates"][0]
                    detail = {k: v for k, v in f.items() if k not in ("action", "breaks_paths")}
                    L.append(f'             smallest fix: {f["action"]} {detail} (cuts {f["breaks_paths"]} path(s))')
    if r["changed_attack_paths"]:
        L.append("\nCHANGED attack paths")
        for c in r["changed_attack_paths"]:
            b, a = c["before"], c["after"]
            L.append(f'  {c["description"]}\n    {b["path_severity"]} {b["path_score"]} {b["access_levels"]}'
                     f' -> {a["path_severity"]} {a["path_score"]} {a["access_levels"]}')
    if r["exposure_changes"]["added"] or r["exposure_changes"]["removed"]:
        L.append("\nExposure changes")
        for k, sign in (("added", "+"), ("removed", "-")):
            for x in r["exposure_changes"][k]:
                L.append(f'  {sign} {x["node"]}: {x["what"]}')
    if r["access_changes"]:
        L.append("\nData-access changes")
        for a in r["access_changes"]:
            L.append(f'  {a["role"]} -> {a["bucket"]}: {a["before"]} -> {a["after"]} ({a["kind"]}; '
                     f'policies: {a["policies_after"] or a["policies_before"]})')
    for w in r["warnings"]:
        L.append(f"\nwarning: {w}")
    return "\n".join(L)


def load_events(path):
    """Events file: a JSON list, or JSON Lines (one event per line, as written by read_events.py --save)."""
    text = Path(path).read_text()
    try:
        return json.loads(text)
    except ValueError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--before", required=True, help="snapshot JSON before the change")
    ap.add_argument("--after", required=True, help="snapshot JSON after the change (e.g. snapshots/latest.json)")
    ap.add_argument("--events", help="JSON list of raw/normalized change events")
    ap.add_argument("--out", help="write the full JSON report here")
    a = ap.parse_args(argv)
    load = lambda p: json.loads(Path(p).read_text())
    report = analyze(load(a.before), load(a.after), load_events(a.events) if a.events else None)
    print(format_report(report))
    if a.out:
        Path(a.out).write_text(json.dumps(report, indent=2))
        print(f"\nJSON report written: {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
