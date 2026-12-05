"""Before/after comparison of two security graphs."""
from .attack_paths import find_attack_paths

SEV_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _exposures(g):
    """Set of (node, protocol, from_port, to_port, cidr) opened to the Internet, + public buckets."""
    out = set()
    for e in g.edges.values():
        if e["type"] == "ingress_open":
            for r in e["rules"]:
                for c in r["cidrs"]:
                    out.add((e["dst"], r["protocol"], r["from_port"], r["to_port"], c))
        elif e["type"] == "public_access":
            out.add((e["dst"], "public_bucket", None, None, "+".join(e["via"])))
    return out


def _access(g):
    return {(e["src"], e["dst"]): {"levels": set(e["levels"]), "policies": list(e["policies"])}
            for e in g.edges.values() if e["type"] == "can_access"}


def _fmt_exposure(t):
    """Human text (`what`) plus machine fields, so a remediation Lambda never has to parse text."""
    node, proto, lo, hi, cidr = t
    rid = node.split(":", 1)[1]
    if proto == "public_bucket":
        return {"node": node, "what": f"bucket became public ({cidr})", "resource_type": "s3_bucket",
                "resource_id": rid, "bucket_name": rid, "via": cidr.split("+")}
    ports = "all traffic" if proto == "-1" else (f"{proto}/{lo}" if lo == hi else f"{proto}/{lo}-{hi}")
    return {"node": node, "what": f"{ports} open to {cidr}", "resource_type": "security_group",
            "resource_id": rid, "group_id": rid, "protocol": proto, "from_port": lo, "to_port": hi, "cidr": cidr}


def diff_graphs(before, after):
    pb = {p["id"]: p for p in find_attack_paths(before)}
    pa = {p["id"]: p for p in find_attack_paths(after)}

    new = [pa[i] for i in pa if i not in pb]
    removed = [pb[i] for i in pb if i not in pa]
    changed = []
    for i in sorted(pa.keys() & pb.keys()):
        b, a = pb[i], pa[i]
        if (b["path_score"], b["access_levels"]) != (a["path_score"], a["access_levels"]):
            pick = ("path_score", "path_severity", "access_levels", "score_breakdown")
            changed.append({"id": i, "description": a["description"],
                            "before": {k: b[k] for k in pick}, "after": {k: a[k] for k in pick}})

    eb, ea = _exposures(before), _exposures(after)
    ab, aa = _access(before), _access(after)
    access_changes = []
    for key in sorted(ab.keys() | aa.keys()):
        b, a = ab.get(key, {"levels": set(), "policies": []}), aa.get(key, {"levels": set(), "policies": []})
        if b["levels"] != a["levels"]:
            access_changes.append({
                "role": key[0], "bucket": key[1],
                "role_name": key[0].split(":", 1)[1], "bucket_name": key[1].split(":", 1)[1],
                "before": sorted(b["levels"]), "after": sorted(a["levels"]),
                "policies_before": b["policies"], "policies_after": a["policies"],
                "kind": "widened" if a["levels"] - b["levels"] else "narrowed"})
    key = lambda p: (-p["path_score"], p["id"])
    return {
        "new_attack_paths": sorted(new, key=key),
        "removed_attack_paths": sorted(removed, key=key),
        "changed_attack_paths": changed,
        "exposure_changes": {"added": [_fmt_exposure(t) for t in sorted(ea - eb, key=str)],
                             "removed": [_fmt_exposure(t) for t in sorted(eb - ea, key=str)]},
        "access_changes": access_changes,
        "paths_before": len(pb), "paths_after": len(pa),
    }
