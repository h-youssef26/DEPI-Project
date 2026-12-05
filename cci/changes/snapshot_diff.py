"""
Generic snapshot diff (secondary detection mechanism). Compares two graph snapshots for EVERY collected resource
type and emits one normalized change record per created / modified / deleted resource. Nothing is dropped: whether a
change is dangerous is decided later by the shared assessment step.
"""
import copy
import json

from ..common import OPEN_CIDRS

TYPES = {  # resource_type: (snapshot list key, id field)
    "security_group": ("security_groups", "group_id"), "ec2_instance": ("ec2_instances", "instance_id"),
    "iam_role": ("iam_roles", "role_name"), "iam_policy": ("iam_policies", "arn"),
    "s3_bucket": ("s3_buckets", "bucket_name"), "vpc": ("vpcs", "vpc_id"), "subnet": ("subnets", "subnet_id"),
    "route_table": ("route_tables", "route_table_id"), "network_interface": ("network_interfaces", "network_interface_id"),
}
PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def index(snapshot, rtype):
    key, idf = TYPES[rtype]
    return {r[idf]: r for r in snapshot.get("resources", {}).get(key, []) if idf in r and "error" not in r}


def resource_config(snapshot, rtype, rid):
    return copy.deepcopy(index(snapshot, rtype).get(rid)) if snapshot else None


def _rk(r):
    return (r["direction"], r.get("protocol"), r.get("from_port"), r.get("to_port"), tuple(sorted(r.get("cidrs", []))),
            tuple(sorted(r.get("ipv6_cidrs", []))), tuple(sorted(r.get("source_security_groups", []))))


def _rule_aspects(r, added):
    out = []
    cidrs = (r.get("cidrs", []) + r.get("ipv6_cidrs", [])) or [None]
    for c in cidrs:
        out.append({"kind": "sg_rule_added" if added else "sg_rule_removed", "direction": r["direction"],
                    "protocol": r.get("protocol"), "from_port": r.get("from_port"), "to_port": r.get("to_port"),
                    "cidr": c, "source_groups": r.get("source_security_groups", [])})
    return out


def _pab_full(p):
    return bool(p) and all(p.get(k) for k in PAB_KEYS)


def _docs(x):
    if isinstance(x, str):
        try:
            return json.loads(x)
        except ValueError:
            return {}
    return x


def _aspects_modified(rtype, b, a):
    out = []
    if rtype == "security_group":
        kb, ka = {_rk(r): r for r in b["rules"]}, {_rk(r): r for r in a["rules"]}
        for k, r in ka.items():
            if k not in kb:
                out += _rule_aspects(r, True)
        for k, r in kb.items():
            if k not in ka:
                out += _rule_aspects(r, False)
    elif rtype == "ec2_instance":
        if b.get("state") != a.get("state"):
            out.append({"kind": "instance_state_changed", "from": b.get("state"), "to": a.get("state")})
        if b.get("public_ip") != a.get("public_ip"):
            out.append({"kind": "instance_public_ip_changed", "from": b.get("public_ip"), "to": a.get("public_ip")})
        if sorted(b.get("security_group_ids", [])) != sorted(a.get("security_group_ids", [])):
            out.append({"kind": "instance_sg_changed", "from": b.get("security_group_ids"), "to": a.get("security_group_ids"),
                        "added": sorted(set(a.get("security_group_ids", [])) - set(b.get("security_group_ids", [])))})
        if b.get("iam_role") != a.get("iam_role"):
            out.append({"kind": "instance_role_changed", "from": b.get("iam_role"), "to": a.get("iam_role")})
    elif rtype == "iam_role":
        pb = {p.get("policy_arn"): p for p in b["attached_policies"]}
        pa = {p.get("policy_arn"): p for p in a["attached_policies"]}
        for arn, p in pa.items():
            if arn not in pb:
                out.append({"kind": "iam_policy_attached", "role_name": a["role_name"], "policy_arn": arn, "document": p.get("document")})
        for arn in pb:
            if arn not in pa:
                out.append({"kind": "iam_policy_detached", "role_name": a["role_name"], "policy_arn": arn})
        ib = {p["policy_name"]: p.get("document") for p in b["inline_policies"]}
        ia = {p["policy_name"]: p.get("document") for p in a["inline_policies"]}
        for n, d in ia.items():
            if ib.get(n, "__none__") != d:
                out.append({"kind": "iam_inline_policy_put", "role_name": a["role_name"], "policy_name": n, "document": d,
                            "replaced": n in ib})
        for n in ib:
            if n not in ia:
                out.append({"kind": "iam_inline_policy_deleted", "role_name": a["role_name"], "policy_name": n})
        if b.get("trust_policy") != a.get("trust_policy"):
            out.append({"kind": "iam_trust_changed", "role_name": a["role_name"], "document": a.get("trust_policy")})
    elif rtype == "iam_policy":
        if b.get("document") != a.get("document") or b.get("default_version_id") != a.get("default_version_id"):
            out.append({"kind": "iam_policy_version", "policy_arn": a["arn"], "document": a.get("document")})
    elif rtype == "s3_bucket":
        if b.get("public_access_block") != a.get("public_access_block"):
            out.append({"kind": "s3_pab", "bucket": a["bucket_name"], "before": b.get("public_access_block"),
                        "after": a.get("public_access_block"),
                        "weakened": _pab_full(b.get("public_access_block")) and not _pab_full(a.get("public_access_block"))
                        or (a.get("public_access_block") is None and b.get("public_access_block") is not None)})
        if b.get("policy") != a.get("policy"):
            out.append({"kind": "s3_policy_set" if a.get("policy") else "s3_policy_deleted", "bucket": a["bucket_name"],
                        "policy": a.get("policy"), "public": bool(a.get("policy_is_public"))})
        if b.get("acl_is_public") != a.get("acl_is_public"):
            out.append({"kind": "s3_acl", "bucket": a["bucket_name"], "public": bool(a.get("acl_is_public"))})
        if b.get("tags") != a.get("tags"):
            out.append({"kind": "s3_tags_changed", "bucket": a["bucket_name"], "before": b.get("tags"), "after": a.get("tags")})
    elif rtype == "subnet":
        if b.get("map_public_ip_on_launch") != a.get("map_public_ip_on_launch"):
            out.append({"kind": "subnet_public_ip_default", "from": b.get("map_public_ip_on_launch"), "to": a.get("map_public_ip_on_launch")})
        if b.get("has_internet_route") != a.get("has_internet_route"):
            out.append({"kind": "subnet_internet_route", "from": b.get("has_internet_route"), "to": a.get("has_internet_route")})
    elif rtype == "route_table":
        rb = {(r.get("destination_cidr") or r.get("destination_ipv6"), r.get("gateway_id") or r.get("nat_gateway_id")
               or r.get("network_interface_id")): r for r in b.get("routes", [])}
        ra = {(r.get("destination_cidr") or r.get("destination_ipv6"), r.get("gateway_id") or r.get("nat_gateway_id")
               or r.get("network_interface_id")): r for r in a.get("routes", [])}
        for (dest, tgt) in ra:
            if (dest, tgt) not in rb:
                out.append({"kind": "route_added", "route_table": a["route_table_id"], "destination": dest, "target": tgt})
        for (dest, tgt) in rb:
            if (dest, tgt) not in ra:
                out.append({"kind": "route_removed", "route_table": a["route_table_id"], "destination": dest, "target": tgt})
        if b.get("associations") != a.get("associations"):
            out.append({"kind": "route_table_association_changed", "route_table": a["route_table_id"]})
    elif rtype == "network_interface":
        if b.get("public_ip") != a.get("public_ip"):
            out.append({"kind": "eni_public_ip_changed", "from": b.get("public_ip"), "to": a.get("public_ip")})
        if sorted(b.get("security_groups", [])) != sorted(a.get("security_groups", [])):
            out.append({"kind": "eni_sg_changed", "from": b.get("security_groups"), "to": a.get("security_groups")})
    if not out:  # something changed that has no dedicated aspect: still reported, never dropped
        keys = sorted(k for k in set(b) | set(a) if b.get(k) != a.get(k))
        out.append({"kind": "attributes_changed", "fields": keys})
    return out


def _summary(rtype, rid, action, aspects):
    kinds = ", ".join(sorted({x["kind"] for x in aspects}))
    return f"{rtype} {rid} {action}" + (f" ({kinds})" if action == "modified" else "")


def diff_snapshots(before, after):
    """-> list of change records (dicts). `before` None -> []."""
    if not before:
        return []
    window = {"window_start": before.get("taken_at"), "window_end": after.get("taken_at")}
    out = []
    for rtype in TYPES:
        b, a = index(before, rtype), index(after, rtype)
        for rid in sorted(set(b) | set(a)):
            if rid in a and rid not in b:
                action, aspects = "created", [{"kind": rtype + "_created"}]
            elif rid in b and rid not in a:
                action, aspects = "deleted", [{"kind": rtype + "_deleted"}]
            elif b[rid] != a[rid]:
                action, aspects = "modified", _aspects_modified(rtype, b[rid], a[rid])
            else:
                continue
            if action == "created" and rtype == "security_group":
                aspects += [x for r in a[rid]["rules"] if r["direction"] == "ingress" for x in _rule_aspects(r, True)]
            if action == "created" and rtype == "iam_role":
                aspects += [{"kind": "iam_inline_policy_put", "role_name": rid, "policy_name": p["policy_name"],
                             "document": p.get("document"), "replaced": False} for p in a[rid]["inline_policies"]]
                aspects += [{"kind": "iam_policy_attached", "role_name": rid, "policy_arn": p.get("policy_arn"),
                             "document": p.get("document")} for p in a[rid]["attached_policies"]]
            if action == "created" and rtype == "s3_bucket":
                bk = a[rid]
                aspects += ([{"kind": "s3_pab", "bucket": rid, "before": None, "after": bk.get("public_access_block"),
                              "weakened": not _pab_full(bk.get("public_access_block"))}]
                            + ([{"kind": "s3_policy_set", "bucket": rid, "policy": bk["policy"], "public": bool(bk.get("policy_is_public"))}]
                               if bk.get("policy") else []))
            out.append({"resource_type": rtype, "resource_id": rid, "action": action,
                        "summary": _summary(rtype, rid, action, aspects), "previous": b.get(rid), "new": a.get(rid),
                        "aspects": aspects, "event_name": None, "event_id": None, "actor": None, "source_ip": None,
                        "event_source": "snapshot-diff", "event_time": after.get("taken_at"),
                        "account_id": after.get("account_id"), "region": after.get("region"),
                        "detection_source": "snapshot_diff", "detection_method": "snapshot-diff",
                        "dedup_key": f"diff:{after.get('snapshot_id')}:{rtype}:{rid}", **window})
    return out
