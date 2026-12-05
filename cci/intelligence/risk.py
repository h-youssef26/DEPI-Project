"""
Risk model (design 7.4), 0-100, every point explained in `reasons`.

  Exposure 0-40   new path internet -> sensitive data 40 | new path to other bucket / resource became
                  internet-facing without a path 25 | dangerous change but only internal 10
  Privilege 0-30  "*" 30 | "s3:*" (any service wildcard) 22 | write 15 | read 10
  Data 0-20       sensitive/high 20 | internal/medium 10 | public/low/unknown 0
  Environment 0-10 prod 10 | staging 5 | dev/other 0
Levels: <40 LOW, 40-69 MEDIUM, 70-89 HIGH, >=90 CRITICAL. GuardDuty findings are listed, not scored.
(Weights are the design's proposal; tune after running the scenarios.)
"""
import fnmatch
import json

from ..common import as_list

DATA_POINTS = {"high": 20, "medium": 10, "low": 0, "unknown": 0}
ENV_POINTS = {"prod": 10, "production": 10, "staging": 5, "stage": 5}
PRIV_TEXT = {30: 'full wildcard "*" permissions', 22: "service-wide wildcard permissions (e.g. s3:*)",
             15: "write/delete access", 10: "read access", 0: "no S3 permissions involved"}


def level_for(score):
    from ..common import severity_for_score
    return severity_for_score(score)


def action_points(action):
    a = str(action).lower()
    if a == "*":
        return 30
    if a.endswith(":*"):
        return 22
    svc, _, name = a.partition(":")
    if svc == "s3" and name.startswith(("put", "delete", "replicate", "restore")):
        return 15
    if svc == "s3" and name.startswith(("get", "list", "head")):
        return 10
    return 0


def _statements(doc):
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except ValueError:
            return []
    st = (doc or {}).get("Statement", [])
    return [st] if isinstance(st, dict) else list(st)


def doc_privilege(doc, bucket=None):
    """Highest privilege points granted by Allow statements (restricted to `bucket` when given)."""
    best = 0
    for st in _statements(doc):
        if st.get("Effect") != "Allow":
            continue
        if bucket is not None:
            res = as_list(st.get("Resource"))
            arns = (f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/object")
            if res and not any(fnmatch.fnmatchcase(a, r) for r in res for a in arns):
                continue
        for act in as_list(st.get("Action")):
            best = max(best, action_points(act))
    return best


def role_privilege(role, bucket=None):
    docs = [p.get("document") for p in role.get("attached_policies", []) + role.get("inline_policies", [])]
    return max([doc_privilege(d, bucket) for d in docs if d] or [0])


def _role(snapshot, name):
    return next((r for r in snapshot["resources"]["iam_roles"] if r["role_name"] == name), None)


def _affected(event, snapshot, graph):
    """-> (instances, roles, buckets) related to the changed resource (used when no new path exists)."""
    res = (event.get("resource") or {}).get("id")
    t = (event.get("resource") or {}).get("type") or ""
    insts, roles, buckets = [], set(), set()
    if t.endswith("SecurityGroup"):
        insts = [i for i in snapshot["resources"]["ec2_instances"] if res in i.get("security_group_ids", [])]
        roles = {i["iam_role"] for i in insts if i.get("iam_role")}
    elif t.endswith("Role"):
        roles = {res}
        insts = [i for i in snapshot["resources"]["ec2_instances"] if i.get("iam_role") == res]
    elif t.endswith("Bucket"):
        buckets = {res}
    for r in roles:
        for e in graph.out_edges(f"role:{r}"):
            if e["type"] == "can_access":
                buckets.add(e["dst"].split(":", 1)[1])
    return insts, roles, buckets


def score_incident(events, delta, snapshot, graph):
    """events: risky, applied events. delta: graph delta (diff_graphs). snapshot/graph: AFTER state."""
    new_paths = delta.get("new_attack_paths", [])
    reasons = []

    # ---- related resources
    insts, roles, buckets = [], set(), set()
    for e in events:
        i, r, b = _affected(e, snapshot, graph)
        insts += i; roles |= r; buckets |= b
    for p in new_paths:
        buckets.add(p["target"].split(":", 1)[1])

    # ---- exposure
    sens_paths = [p for p in new_paths if p["sensitivity"] == "high"]
    if sens_paths:
        exposure = 40
        reasons.append(f"Exposure 40/40: new attack path from the internet to sensitive data "
                       f"({sens_paths[0]['description']}).")
    elif new_paths:
        exposure = 25
        reasons.append(f"Exposure 25/40: new attack path from the internet to a non-sensitive bucket "
                       f"({new_paths[0]['description']}).")
    else:
        routable = [i for i in insts if graph.nodes.get(f"ec2:{i['instance_id']}", {}).get("internet_routable")]
        sg_open = any(e.get("change_type") == "SG_ADMIN_PORT_OPEN" for e in events)
        if sg_open and routable:
            exposure = 25
            reasons.append("Exposure 25/40: server became reachable from the internet, but no path to a bucket was found.")
        elif events:
            exposure = 10
            reasons.append("Exposure 10/40: dangerous change, but nothing is reachable from the internet "
                           "(internal exposure only).")
        else:
            exposure = 0
            reasons.append("Exposure 0/40: no dangerous change.")

    # ---- privilege
    priv, priv_src = 0, ""
    for p in new_paths:
        t = p["target"].split(":", 1)[1]
        rnode = next((n for n in p["nodes"] if n.startswith("role:")), None)
        if rnode:
            role = _role(snapshot, rnode.split(":", 1)[1])
            v = role_privilege(role, t) if role else 0
        else:  # public bucket path: privilege = what the public policy grants
            b = next((x for x in snapshot["resources"]["s3_buckets"] if x.get("bucket_name") == t), {})
            v = max([doc_privilege({"Statement": [s]}) for s in _statements(b.get("policy"))
                     if s.get("Effect") == "Allow" and s.get("Principal") in ("*", {"AWS": "*"})] or [10])
        if v > priv:
            priv, priv_src = v, f"path to bucket {t}"
    for e in events:
        if e.get("change_type") != "IAM_OVERPERMISSIVE":
            continue
        pr = e.get("request_parameters") or {}
        if e["event_name"] == "PutRolePolicy":
            v = doc_privilege(pr.get("policyDocument"))
        elif e["event_name"] == "AttachRolePolicy":
            arn = pr.get("policyArn", "")
            v = 30 if arn.endswith("/AdministratorAccess") else 22
            role = _role(snapshot, pr.get("roleName"))
            att = next((p for p in (role or {}).get("attached_policies", []) if p.get("policy_arn") == arn), None)
            if att and att.get("document"):
                v = max(v, doc_privilege(att["document"]))
        else:
            v = 22
        if v > priv:
            priv, priv_src = v, f"change {e['event_name']}"
    if not priv:
        for r in roles:
            for b in buckets:
                role = _role(snapshot, r)
                v = role_privilege(role, b) if role else 0
                if v > priv:
                    priv, priv_src = v, f"role {r} on bucket {b}"
    reasons.append(f"Privilege {priv}/30: {PRIV_TEXT[priv]}" + (f" ({priv_src})." if priv_src else "."))

    # ---- data sensitivity
    sens, sens_src = "unknown", ""
    rank = {"unknown": 0, "low": 1, "medium": 2, "high": 3}
    for b in buckets:
        s = graph.nodes.get(f"bucket:{b}", {}).get("sensitivity", "unknown")
        if rank[s] > rank[sens]:
            sens, sens_src = s, b
    data = DATA_POINTS[sens]
    reasons.append(f"Data sensitivity {data}/20: " + (f"bucket {sens_src} is tagged sensitivity={sens}." if sens_src
                   else "no bucket is involved or no sensitivity tag was found."))

    # ---- environment
    envs = set()
    for p in new_paths:
        for n in p["nodes"]:
            env = graph.nodes.get(n, {}).get("environment")
            if env:
                envs.add(env)
    for i in insts:
        env = graph.nodes.get(f"ec2:{i['instance_id']}", {}).get("environment")
        if env:
            envs.add(env)
    for b in buckets:
        env = graph.nodes.get(f"bucket:{b}", {}).get("environment")
        if env:
            envs.add(env)
    env_pts = max([ENV_POINTS.get(e, 0) for e in envs] or [0])
    reasons.append(f"Environment {env_pts}/10: " + (f"environment tag(s) {sorted(envs)}." if envs else "no environment tag found."))

    total = exposure + priv + data + env_pts
    return {"score": total, "level": level_for(total),
            "breakdown": {"exposure": exposure, "privilege": priv, "data": data, "environment": env_pts},
            "reasons": reasons}


NODE_PREFIX = {"security_group": "sg", "iam_role": "role", "s3_bucket": "bucket", "ec2_instance": "ec2"}


def change_nodes(changes):
    return sorted({f"{NODE_PREFIX[c['resource_type']]}:{c['resource_id']}" for c in changes if c["resource_type"] in NODE_PREFIX})


def score_changes(changes, ctx, paths):
    """Design 7.4 risk model computed over the incident's changes. paths: attack paths related to the changes."""
    reasons, rank = [], {"unknown": 0, "low": 1, "medium": 2, "high": 3}
    aspects = [a for c in changes for a in c.get("aspects", [])]
    sev = [c["assessment"]["severity"] for c in changes]
    if any(p["sensitivity"] == "high" for p in paths):
        exposure = 40
        reasons.append(f"Exposure 40/40: attack path from the internet to sensitive data ({paths[0]['description']}).")
    elif paths:
        exposure = 25
        reasons.append(f"Exposure 25/40: attack path from the internet to a non-sensitive bucket ({paths[0]['description']}).")
    elif any(c["assessment"].get("exposure") for c in changes):
        exposure = 25
        reasons.append("Exposure 25/40: a resource became reachable from the internet, but no path to a bucket was found.")
    elif any(x not in ("INFORMATIONAL",) for x in sev):
        exposure = 10
        reasons.append("Exposure 10/40: security-relevant change, but nothing is reachable from the internet (internal exposure only).")
    else:
        exposure = 0
        reasons.append("Exposure 0/40: informational change.")
    priv, src = 0, ""
    for a in aspects:
        v = 0
        if a["kind"] in ("iam_inline_policy_put", "iam_policy_version") and a.get("document"):
            v = doc_privilege(a["document"])
        elif a["kind"] == "iam_policy_attached":
            arn = a.get("policy_arn") or ""
            v = 30 if arn.endswith("/AdministratorAccess") else doc_privilege(a["document"]) if a.get("document") else 0
            if not v and a.get("role_name") in ctx.roles:
                role = ctx.roles[a["role_name"]]
                v = max([doc_privilege(p["document"]) for p in role["attached_policies"] if p.get("policy_arn") == arn and p.get("document")] or [0])
        elif a["kind"] == "s3_policy_set" and a.get("public"):
            v = 15 if "s3:Put" in json.dumps(a.get("policy")) or "s3:*" in json.dumps(a.get("policy")) else 10
        elif a["kind"] in ("s3_pab", "s3_acl"):
            v = 10
        if v > priv:
            priv, src = v, a["kind"]
    for p in paths:
        rn = next((n for n in p["nodes"] if n.startswith("role:")), None)
        if rn and rn.split(":", 1)[1] in ctx.roles:
            v = role_privilege(ctx.roles[rn.split(":", 1)[1]], p["target"].split(":", 1)[1])
            if v > priv:
                priv, src = v, f"path via {rn}"
    reasons.append(f"Privilege {priv}/30: {PRIV_TEXT[priv]}" + (f" ({src})." if src else "."))
    buckets = {p["target"].split(":", 1)[1] for p in paths} | {a["bucket"] for a in aspects if a.get("bucket")}
    for c in changes:
        if c["resource_type"] == "iam_role":
            buckets |= set(ctx.role_buckets(c["resource_id"]))
    sens, sb = "unknown", ""
    for b in buckets:
        s_ = ctx.sensitivity(b)
        if rank[s_] > rank[sens]:
            sens, sb = s_, b
    data = DATA_POINTS[sens]
    reasons.append(f"Data sensitivity {data}/20: " + (f"bucket {sb} is tagged sensitivity={sens}." if sb else "no bucket involved or no sensitivity tag."))
    envs = set()
    for b in buckets:
        e = ctx.env(b)
        envs.add(e) if e else None
    nodes = {n for p in paths for n in p["nodes"]} | set(change_nodes(changes))
    for n in nodes:
        e = ctx.graph.nodes.get(n, {}).get("environment")
        envs.add(e) if e else None
    env = max([ENV_POINTS.get(e, 0) for e in envs] or [0])
    reasons.append(f"Environment {env}/10: " + (f"environment tag(s) {sorted(envs)}." if envs else "no environment tag found."))
    total = exposure + priv + data + env
    return {"score": total, "level": level_for(total),
            "breakdown": {"exposure": exposure, "privilege": priv, "data": data, "environment": env}, "reasons": reasons}
