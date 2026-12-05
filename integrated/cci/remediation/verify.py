"""
Verification (design 8.3). An incident is `resolved` (verified) only when BOTH checks pass:
  1. none of the incident's new attack paths exists in the new snapshot's graph
  2. no dangerous configuration remains (SG admin port open, broad policy, Block Public Access not fully on,
     public bucket policy, public ACL)
Otherwise it stays `in_progress` and the residual reasons go to the timeline.
"""
from ..graph.attack_paths import find_attack_paths
from ..graph.builder import build_graph, rule_admin_ports
from ..intelligence.risk import action_points, _statements
from ..common import as_list

PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def is_broad(doc):
    for st in _statements(doc):
        if st.get("Effect") == "Allow" and "*" in as_list(st.get("Resource")) and any(
                action_points(a) >= 22 for a in as_list(st.get("Action"))):
            return True
    return False


def _public_principal(st):
    p = st.get("Principal")
    return p == "*" or (isinstance(p, dict) and "*" in as_list(p.get("AWS")))


def check_configuration(offending, snapshot):
    """-> list of residual-issue strings (empty = clean)."""
    res, out = snapshot["resources"], []
    for off in offending:
        k = off.get("kind")
        if k == "sg_rule":
            g = next((x for x in res["security_groups"] if x["group_id"] == off.get("group_id")), None)
            if g is None:
                continue
            for r in g["rules"]:
                same = (r.get("protocol") == off.get("protocol") and r.get("from_port") == off.get("from_port")
                        and r.get("to_port") == off.get("to_port") and off.get("cidr") in r.get("cidrs", []) + r.get("ipv6_cidrs", []))
                if r["direction"] == "ingress" and r.get("open_to_internet") and (
                        same or rule_admin_ports(r) or r.get("protocol") == "-1"):
                    out.append(f"security group {g['group_id']} still allows {r['protocol']}/{r.get('from_port')}-"
                               f"{r.get('to_port')} from the internet")
        elif k in ("inline_policy", "attached_policy"):
            role = next((x for x in res["iam_roles"] if x["role_name"] == off.get("role_name")), None)
            if role is None:
                continue
            if k == "inline_policy":
                for p in role["inline_policies"]:
                    if p["policy_name"] == off["policy_name"] and is_broad(p.get("document")):
                        out.append(f"role {role['role_name']} still has broad inline policy {p['policy_name']}")
            else:
                if any(p.get("policy_arn") == off["policy_arn"] for p in role["attached_policies"]):
                    out.append(f"role {role['role_name']} still has policy {off['policy_arn']} attached")
        elif k == "bucket":
            b = next((x for x in res["s3_buckets"] if x.get("bucket_name") == off.get("bucket_name")), None)
            if b is None or "error" in b:
                continue
            pab = b.get("public_access_block") or {}
            if not all(pab.get(x) for x in PAB_KEYS):
                out.append(f"bucket {b['bucket_name']}: Block Public Access is not fully enabled")
            if any(s.get("Effect") == "Allow" and _public_principal(s) for s in _statements(b.get("policy"))):
                out.append(f"bucket {b['bucket_name']} still has a public bucket policy statement")
            if b.get("acl_is_public"):
                out.append(f"bucket {b['bucket_name']} still has a public ACL")
        elif k == "manual":
            out.append(f"manual review required for {off.get('event_name')} on {off.get('target')} (cannot be verified automatically)")
    return out


def verify_incident(incident, snapshot):
    g = build_graph(snapshot)
    present = {p["id"] for p in find_attack_paths(g)}
    new_ids = [p["id"] for p in incident.get("attack_path_delta", {}).get("new_paths", [])]
    remaining = [i for i in new_ids if i in present]
    residual = [f"attack path still present: {i}" for i in remaining]
    residual += check_configuration(incident.get("meta", {}).get("offending", []), snapshot)
    return {"ok": not residual, "status": "resolved" if not residual else "in_progress",
            "paths_remaining": remaining, "residual": residual,
            "snapshot_id": snapshot.get("snapshot_id"), "paths_now": len(present)}
