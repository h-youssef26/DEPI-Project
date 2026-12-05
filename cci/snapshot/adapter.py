"""
Part 1 snapshot (AWS-CONF/src/discovery/aws_collector.py output)  ->  graph snapshot (v1.0).

Part 1 is intentionally left untouched, so this adapter is the integration point. It converts
what Part 1 collects and merges in the extra read-only details Part 1 does not collect
(see enrich.py): S3 tags/policy/ACL/Public Access Block, inline role policies, AWS-managed policy
documents and instance-profile -> role mapping.

Anything that could not be read is listed in snapshot["data_gaps"] (never silently dropped).
"""
from ..common import OPEN_CIDRS, as_list

SCHEMA_VERSION = "1.0"
SERVICE_LINKED_PREFIX = "/aws-service-role/"


def _internet_subnets(route_tables, subnets):
    igw_subnets, main_igw_vpcs, explicit = set(), set(), set()
    for rt in route_tables:
        has_igw = any((r.get("gateway_id") or "").startswith("igw-")
                      and r.get("destination_cidr") == "0.0.0.0/0"
                      and r.get("state", "active") == "active" for r in rt.get("routes", []))
        for a in rt.get("associations", []):
            if a.get("subnet_id"):
                explicit.add(a["subnet_id"])
                if has_igw:
                    igw_subnets.add(a["subnet_id"])
            if a.get("main") and has_igw:
                main_igw_vpcs.add(rt.get("vpc_id"))
    return {s["subnet_id"]: (s["subnet_id"] in igw_subnets
                             or (s["subnet_id"] not in explicit and s.get("vpc_id") in main_igw_vpcs))
            for s in subnets}


def _sg_rules(group):
    rules = []
    for direction, key in (("ingress", "ingress_rules"), ("egress", "egress_rules")):
        for r in group.get(key, []):
            cidr = r.get("cidr")
            v4 = [cidr] if cidr and ":" not in cidr else []
            v6 = [cidr] if cidr and ":" in cidr else []
            rules.append({
                "direction": direction, "protocol": r.get("protocol"),
                "from_port": r.get("from_port"), "to_port": r.get("to_port"),
                "cidrs": v4, "ipv6_cidrs": v6,
                "source_security_groups": [r["source_group_id"]] if r.get("source_group_id") else [],
                "open_to_internet": cidr in OPEN_CIDRS})
    return rules


def adapt_part1_snapshot(p1, enrichment=None):
    """p1: dict loaded from a Part 1 snapshot file. enrichment: dict from enrich.collect_enrichment()."""
    enr = enrichment or {}
    res = p1.get("resources", {})
    gaps = list(enr.get("errors", []))
    subnets_in = res.get("subnets", [])
    inet = _internet_subnets(res.get("route_tables", []), subnets_in)

    subnets = [{"subnet_id": s["subnet_id"], "vpc_id": s.get("vpc_id"), "cidr": s.get("cidr_block"),
                "map_public_ip_on_launch": s.get("map_public_ip_on_launch"), "tags": s.get("tags", {}),
                "has_internet_route": inet.get(s["subnet_id"], False)} for s in subnets_in]
    vpcs = [{"vpc_id": v["vpc_id"], "cidr": v.get("cidr_block"), "tags": v.get("tags", {})}
            for v in res.get("vpcs", [])]
    sgs = [{"group_id": g["group_id"], "name": g.get("group_name"), "vpc_id": g.get("vpc_id"),
            "tags": g.get("tags", {}), "rules": _sg_rules(g)} for g in res.get("security_groups", [])]

    profile_roles = enr.get("instance_profile_roles", {})
    instances = []
    for i in res.get("ec2_instances", []):
        if i.get("state") in ("terminated", "shutting-down"):
            continue
        arn = i.get("iam_instance_profile")
        role = profile_roles.get(arn) if arn else None
        if arn and role is None:
            gaps.append(f"instance {i.get('instance_id')}: instance profile {arn} -> role not resolved "
                        "(needs iam:GetInstanceProfile); instance->role edge missing")
        tags = i.get("tags", {})
        instances.append({"instance_id": i["instance_id"], "name": tags.get("Name"), "state": i.get("state"),
                          "public_ip": i.get("public_ip"), "private_ip": i.get("private_ip"),
                          "subnet_id": i.get("subnet_id"), "vpc_id": i.get("vpc_id"),
                          "security_group_ids": list(i.get("security_groups", [])),
                          "iam_role": role, "tags": tags, "launch_time": i.get("launch_time")})

    # roles: Part 1 gives role + attached policy ARNs; customer-managed documents come from Part 1's
    # iam_policies, everything else from enrichment.
    docs = {p["arn"]: p.get("document") for p in res.get("iam_policies", []) if p.get("arn")}
    docs.update(enr.get("managed_policy_documents", {}))
    attached = {}
    for rp in res.get("iam_role_policies", []):
        arn = rp.get("policy_arn")
        attached.setdefault(rp["role_name"], []).append({
            "policy_name": rp.get("policy_name"), "policy_arn": arn,
            "aws_managed": bool(arn and arn.startswith("arn:aws:iam::aws:")), "document": docs.get(arn)})
        if docs.get(arn) is None and "service-role" not in (arn or ""):
            gaps.append(f"policy document for {arn} (role {rp['role_name']}) not available "
                        "(needs iam:GetPolicy/iam:GetPolicyVersion)")
    inline = enr.get("inline_role_policies", {})
    roles = []
    for r in res.get("iam_roles", []):
        if (r.get("path") or "").startswith(SERVICE_LINKED_PREFIX):
            continue  # service-linked roles: noise, cannot be attached to instances
        roles.append({"role_name": r["role_name"], "role_arn": r.get("arn"),
                      "trust_policy": r.get("assume_role_policy_document"),
                      "attached_policies": attached.get(r["role_name"], []),
                      "inline_policies": inline.get(r["role_name"], [])})

    s3 = enr.get("s3_buckets")
    buckets = []
    if s3 is None and res.get("s3_buckets"):
        gaps.append("S3 details not collected (enrichment disabled): bucket tags/policy/ACL/Public "
                    "Access Block unknown, so public-bucket paths cannot be evaluated")
    for b in res.get("s3_buckets", []):
        d = (s3 or {}).get(b["bucket_name"])
        buckets.append(d if d else {"bucket_name": b["bucket_name"], "error": "NotEnriched"})

    route_tables = [{"route_table_id": t["route_table_id"], "vpc_id": t.get("vpc_id"), "routes": t.get("routes", []),
                     "associations": t.get("associations", []), "tags": t.get("tags", {})}
                    for t in res.get("route_tables", [])]
    enis = [dict(e) for e in res.get("network_interfaces", [])]
    policies = [{"policy_name": p.get("policy_name"), "arn": p.get("arn"), "default_version_id": p.get("default_version_id"),
                 "document": p.get("document")} for p in res.get("iam_policies", [])]
    return {"schema_version": SCHEMA_VERSION, "snapshot_id": p1["snapshot_id"],
            "taken_at": p1.get("captured_at") or p1.get("taken_at"), "account_id": p1.get("account_id"),
            "region": p1.get("region"), "source": "part1-collector+enrichment",
            "resources": {"vpcs": vpcs, "subnets": subnets, "route_tables": route_tables,
                          "network_interfaces": enis, "iam_policies": policies, "security_groups": sgs,
                          "ec2_instances": instances, "iam_roles": roles, "s3_buckets": buckets},
            "data_gaps": gaps}
