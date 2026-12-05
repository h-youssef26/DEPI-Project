"""
Attack-path discovery: every simple path  Internet -> ... -> S3 bucket  in the graph.

Path score uses the PROPOSAL's scale (section 4.1), 0-100:
    Exposure (0-40) + Privilege (0-30) + Data sensitivity (0-20) + Environment (0-10)
    Critical >= 90, High 70-89, Medium 40-69, Low < 40.
The proposal gives the ranges, not the mapping from facts to points. The mapping below is OUR
ASSUMPTION: every number is in the tables right here, and each path reports its `score_breakdown`
and `score_inputs`, so the Risk Engine (Role 4) can reuse the inputs or change the mapping.

  Exposure    admin port (SSH/RDP/all traffic) open to the world, or public bucket .. 40
              any other port open to the world ................................ 25
  Privilege   read = 10, write = 20, +10 if the grant covers every bucket (Resource "*"); cap 30
  Sensitivity bucket tag Sensitivity: high 20, medium 10, low 3, missing 5
  Environment tag Environment on the EC2 / bucket on the path (highest): prod 10, staging 6,
              dev/test/lab 3, missing 5 (neutral)

Each path also lists `fix_candidates`: single changes that cut the path, with
`breaks_paths` = how many CURRENT paths that same change would also cut (the "smallest fix" is the
first one: cuts the most paths, then the least disruptive kind).
"""
from .builder import INTERNET

EXPOSURE_POINTS = {"admin_port": 40, "public_bucket": 40, "other_port": 25}
SENSITIVITY_POINTS = {"high": 20, "medium": 10, "low": 3, "unknown": 5}
ENVIRONMENT_POINTS = {"prod": 10, "production": 10, "staging": 6, "stage": 6,
                      "dev": 3, "development": 3, "test": 3, "lab": 3}
ENVIRONMENT_DEFAULT = 5
FIX_PREFERENCE = {"revoke_sg_ingress": 0, "block_public_access": 1, "remove_role_s3_access": 2}


def severity_for(score):
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _port_text(rule):
    if rule["protocol"] == "-1":
        return "all traffic"
    lo, hi = rule["from_port"], rule["to_port"]
    return f'{rule["protocol"]}/{lo}' if lo == hi else f'{rule["protocol"]}/{lo}-{hi}'


def _fixes_for_edge(e):
    if e["type"] == "ingress_open":
        gid = e["dst"].split(":", 1)[1]
        return [{"action": "revoke_sg_ingress", "group_id": gid, "protocol": r["protocol"],
                 "from_port": r["from_port"], "to_port": r["to_port"], "cidr": c}
                for r in e["rules"] for c in r["cidrs"]]
    if e["type"] == "public_access":
        return [{"action": "block_public_access", "bucket_name": e["dst"].split(":", 1)[1], "via": e["via"]}]
    if e["type"] == "can_access":
        return [{"action": "remove_role_s3_access", "role_name": e["src"].split(":", 1)[1],
                 "bucket_name": e["dst"].split(":", 1)[1], "policies": e["policies"]}]
    return []        # attached / runs_as are structural, not something to "fix"


def _make_path(g, nodes, edges):
    first, last = edges[0], edges[-1]
    bucket = g.nodes[nodes[-1]]
    sens = bucket["sensitivity"]
    if first["type"] == "public_access":
        kind = "public_bucket"
        exposure = f'bucket is public ({"+".join(first["via"])})'
        levels, all_buckets = ["read"], False
    else:
        kind = "admin_port" if first["admin_port"] else "other_port"
        exposure = "; ".join(f'{_port_text(r)} open to {",".join(r["cidrs"])}' for r in first["rules"])
        levels, all_buckets = last.get("levels", []), last.get("all_buckets", False)
    envs = [g.nodes[n].get("environment") for n in nodes if g.nodes[n].get("environment")]
    env_pts = max((ENVIRONMENT_POINTS.get(e, ENVIRONMENT_DEFAULT) for e in envs), default=ENVIRONMENT_DEFAULT)
    privilege = min(30, (20 if "write" in levels else 10) + (10 if all_buckets else 0))
    breakdown = {"exposure": EXPOSURE_POINTS[kind], "privilege": privilege,
                 "data_sensitivity": SENSITIVITY_POINTS.get(sens, SENSITIVITY_POINTS["unknown"]),
                 "environment": env_pts}
    score = sum(breakdown.values())
    labels = [g.nodes[n]["label"] for n in nodes]
    return {
        "id": " > ".join(nodes),
        "nodes": nodes,
        "description": " -> ".join(labels) + f" [{sens} data; {'/'.join(levels)}]",
        "exposure": exposure,
        "target": nodes[-1],
        "sensitivity": sens,
        "access_levels": levels,
        "path_score": score,
        "path_severity": severity_for(score),
        "score_breakdown": breakdown,
        "score_inputs": {"exposure_kind": kind, "access_levels": levels, "grant_covers_all_buckets": all_buckets,
                         "data_sensitivity": sens, "environments": sorted(set(envs))},
        "fix_candidates": [f for e in edges for f in _fixes_for_edge(e)],
    }


def _rank_fixes(paths):
    key = lambda f: tuple(sorted((k, str(v)) for k, v in f.items() if k != "breaks_paths"))
    counts = {}
    for p in paths:
        for k in {key(f) for f in p["fix_candidates"]}:
            counts[k] = counts.get(k, 0) + 1
    for p in paths:
        for f in p["fix_candidates"]:
            f["breaks_paths"] = counts[key(f)]
        p["fix_candidates"].sort(key=lambda f: (-f["breaks_paths"], FIX_PREFERENCE[f["action"]]))


def find_attack_paths(g):
    paths = []

    def dfs(node, nodes, edges):
        for e in g.out_edges(node):
            if e["dst"] in nodes:
                continue
            n2, e2 = nodes + [e["dst"]], edges + [e]
            if g.nodes[e["dst"]]["kind"] == "bucket":
                paths.append(_make_path(g, n2, e2))   # buckets are sinks
            else:
                dfs(e["dst"], n2, e2)

    dfs(INTERNET, [INTERNET], [])
    _rank_fixes(paths)
    return sorted(paths, key=lambda p: (-p["path_score"], p["id"]))
