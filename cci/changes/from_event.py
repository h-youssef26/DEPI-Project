"""
Event -> change records (SQS / EventBridge path). Covers every supported EC2, VPC, IAM and S3 configuration API.
Read-only calls and unsupported sources return no change AND a reason, so the caller can log why (never silent).
"""
import json

from ..detection.classifier import _find_group_id, _sg_permissions
from .snapshot_diff import resource_config

MUTATING = ("Create", "Delete", "Put", "Modify", "Attach", "Detach", "Authorize", "Revoke", "Associate", "Disassociate",
            "Update", "Replace", "Run", "Terminate", "Start", "Stop", "Set", "Enable", "Disable", "Register", "Deregister")
SOURCES = ("ec2.amazonaws.com", "iam.amazonaws.com", "s3.amazonaws.com", "ec2", "iam", "s3", "aws.ec2", "aws.iam", "aws.s3")
ALL_USERS = ("AllUsers", "AuthenticatedUsers")


def pget(obj, *names):
    """Case-insensitive recursive lookup of the first matching key."""
    names = {n.lower() for n in names}
    stack = [obj]
    while stack:
        cur = stack.pop(0)
        if isinstance(cur, dict):
            for k, v in cur.items():
                if str(k).lower() in names and v not in (None, ""):
                    return v
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def _doc(x):
    if isinstance(x, str):
        try:
            return json.loads(x)
        except ValueError:
            try:
                from urllib.parse import unquote
                return json.loads(unquote(x))
            except ValueError:
                return None
    return x


def _items(x):
    return x.get("items", []) if isinstance(x, dict) else (x or [])


def _public_policy(doc):
    st = (doc or {}).get("Statement", [])
    st = [st] if isinstance(st, dict) else st
    for s in st:
        p = s.get("Principal")
        if s.get("Effect") == "Allow" and (p == "*" or (isinstance(p, dict) and "*" in ([p.get("AWS")] if isinstance(p.get("AWS"), str) else p.get("AWS", [])))):
            return True
    return False


def _sg_aspects(ev, added, direction):
    p = ev["request_parameters"]
    out = []
    for proto, lo, hi, cidrs in _sg_permissions(p):
        for c in (cidrs or [None]):
            out.append({"kind": "sg_rule_added" if added else "sg_rule_removed", "direction": direction,
                        "protocol": proto, "from_port": lo, "to_port": hi, "cidr": c, "source_groups": []})
    return out or [{"kind": "attributes_changed", "fields": ["rules"]}]


def _inst_ids(p):
    ids = [i.get("instanceId") for i in _items(p.get("instancesSet"))]
    return [i for i in ids if i] or ([p["instanceId"]] if p.get("instanceId") else [])


def _build(ev):
    """-> list of (rtype, rid, action, aspects) or None when the event is not a supported configuration change."""
    n, p, resp = ev["event_name"], ev.get("request_parameters") or {}, ev.get("response_elements") or {}
    mk = lambda rt, rid, act, *asp: [(rt, rid, act, list(asp))]
    # ---- security groups
    if n in ("AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress"):
        return [("security_group", _find_group_id(p), "modified",
                 _sg_aspects(ev, n.startswith("Authorize"), "ingress" if n.endswith("Ingress") else "egress"))]
    if n == "ModifySecurityGroupRules":
        return [("security_group", _find_group_id(p), "modified", _sg_aspects(ev, True, "ingress"))]
    if n.startswith("UpdateSecurityGroupRuleDescriptions"):
        return mk("security_group", _find_group_id(p), "modified", {"kind": "attributes_changed", "fields": ["rule description"]})
    if n == "CreateSecurityGroup":
        return mk("security_group", resp.get("groupId") or p.get("groupName"), "created", {"kind": "security_group_created"})
    if n == "DeleteSecurityGroup":
        return mk("security_group", p.get("groupId") or p.get("groupName"), "deleted", {"kind": "security_group_deleted"})
    # ---- instances
    if n == "RunInstances":
        ids = [i.get("instanceId") for i in _items(resp.get("instancesSet"))] or [None]
        return [("ec2_instance", i, "created", [{"kind": "ec2_instance_created"}]) for i in ids]
    if n in ("TerminateInstances", "StopInstances", "StartInstances", "RebootInstances"):
        to = {"TerminateInstances": "terminated", "StopInstances": "stopped", "StartInstances": "running", "RebootInstances": "running"}[n]
        act = "deleted" if n == "TerminateInstances" else "modified"
        asp = [{"kind": "ec2_instance_deleted"}] if act == "deleted" else [{"kind": "instance_state_changed", "from": None, "to": to}]
        return [("ec2_instance", i, act, asp) for i in _inst_ids(p)]
    if n == "ModifyInstanceAttribute":
        asp = [{"kind": "instance_sg_changed", "added": [g.get("groupId") for g in _items(p.get("groupSet"))], "from": None,
                "to": [g.get("groupId") for g in _items(p.get("groupSet"))]}] if p.get("groupSet") else \
              [{"kind": "attributes_changed", "fields": [k for k in p if k != "instanceId"]}]
        return mk("ec2_instance", p.get("instanceId"), "modified", *asp)
    if n in ("AssociateIamInstanceProfile", "ReplaceIamInstanceProfileAssociation"):
        prof = (p.get("iamInstanceProfile") or {})
        return mk("ec2_instance", p.get("instanceId"), "modified", {"kind": "instance_role_changed", "from": None,
                  "to": prof.get("name") or prof.get("arn")})
    if n in ("AssociateAddress", "DisassociateAddress"):
        return mk("ec2_instance", p.get("instanceId"), "modified", {"kind": "instance_public_ip_changed", "from": None,
                  "to": p.get("publicIp") or "elastic-ip" if n == "AssociateAddress" else None})
    # ---- network interfaces
    if n == "ModifyNetworkInterfaceAttribute":
        asp = [{"kind": "eni_sg_changed", "from": None, "to": [g if isinstance(g, str) else g.get("groupId") for g in _items(p.get("groupSet"))]}] \
            if p.get("groupSet") else [{"kind": "attributes_changed", "fields": [k for k in p if k != "networkInterfaceId"]}]
        return mk("network_interface", p.get("networkInterfaceId"), "modified", *asp)
    if n == "CreateNetworkInterface":
        return mk("network_interface", (resp.get("networkInterface") or {}).get("networkInterfaceId"), "created", {"kind": "network_interface_created"})
    if n == "DeleteNetworkInterface":
        return mk("network_interface", p.get("networkInterfaceId"), "deleted", {"kind": "network_interface_deleted"})
    # ---- VPC / subnet / routes
    if n == "CreateVpc":
        return mk("vpc", (resp.get("vpc") or {}).get("vpcId"), "created", {"kind": "vpc_created"})
    if n == "DeleteVpc":
        return mk("vpc", p.get("vpcId"), "deleted", {"kind": "vpc_deleted"})
    if n in ("CreateInternetGateway", "AttachInternetGateway", "DetachInternetGateway", "DeleteInternetGateway"):
        return mk("vpc", p.get("vpcId") or (resp.get("internetGateway") or {}).get("internetGatewayId") or p.get("internetGatewayId"),
                  "modified", {"kind": "internet_gateway_" + n.split("InternetGateway")[0].lower(), "gateway": p.get("internetGatewayId")})
    if n == "CreateSubnet":
        return mk("subnet", (resp.get("subnet") or {}).get("subnetId"), "created", {"kind": "subnet_created"})
    if n == "DeleteSubnet":
        return mk("subnet", p.get("subnetId"), "deleted", {"kind": "subnet_deleted"})
    if n == "ModifySubnetAttribute":
        v = pget(p, "mapPublicIpOnLaunch")
        v = v.get("value") if isinstance(v, dict) else v
        return mk("subnet", p.get("subnetId"), "modified", {"kind": "subnet_public_ip_default", "from": None, "to": v})
    if n in ("CreateRoute", "ReplaceRoute", "DeleteRoute"):
        tgt = p.get("gatewayId") or p.get("natGatewayId") or p.get("networkInterfaceId") or p.get("instanceId")
        return mk("route_table", p.get("routeTableId"), "modified", {"kind": "route_removed" if n == "DeleteRoute" else "route_added",
                  "route_table": p.get("routeTableId"), "destination": p.get("destinationCidrBlock") or p.get("destinationIpv6CidrBlock"), "target": tgt})
    if n == "CreateRouteTable":
        return mk("route_table", (resp.get("routeTable") or {}).get("routeTableId"), "created", {"kind": "route_table_created"})
    if n == "DeleteRouteTable":
        return mk("route_table", p.get("routeTableId"), "deleted", {"kind": "route_table_deleted"})
    if n in ("AssociateRouteTable", "DisassociateRouteTable", "ReplaceRouteTableAssociation"):
        return mk("route_table", p.get("routeTableId"), "modified", {"kind": "route_table_association_changed", "route_table": p.get("routeTableId")})
    # ---- IAM
    if n == "PutRolePolicy":
        return mk("iam_role", p.get("roleName"), "modified", {"kind": "iam_inline_policy_put", "role_name": p.get("roleName"),
                  "policy_name": p.get("policyName"), "document": _doc(p.get("policyDocument")), "replaced": None})
    if n == "DeleteRolePolicy":
        return mk("iam_role", p.get("roleName"), "modified", {"kind": "iam_inline_policy_deleted", "role_name": p.get("roleName"), "policy_name": p.get("policyName")})
    if n in ("AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy"):
        who = p.get("roleName") or p.get("userName") or p.get("groupName")
        return mk("iam_role" if p.get("roleName") else "iam_principal", who, "modified", {"kind": "iam_policy_attached",
                  "role_name": who, "policy_arn": p.get("policyArn"), "document": None})
    if n in ("DetachRolePolicy", "DetachUserPolicy", "DetachGroupPolicy"):
        who = p.get("roleName") or p.get("userName") or p.get("groupName")
        return mk("iam_role" if p.get("roleName") else "iam_principal", who, "modified", {"kind": "iam_policy_detached", "role_name": who, "policy_arn": p.get("policyArn")})
    if n in ("PutUserPolicy", "PutGroupPolicy"):
        who = p.get("userName") or p.get("groupName")
        return mk("iam_principal", who, "modified", {"kind": "iam_inline_policy_put", "role_name": who, "policy_name": p.get("policyName"),
                  "document": _doc(p.get("policyDocument")), "replaced": None})
    if n == "CreateRole":
        return mk("iam_role", p.get("roleName"), "created", {"kind": "iam_role_created"},
                  {"kind": "iam_trust_changed", "role_name": p.get("roleName"), "document": _doc(p.get("assumeRolePolicyDocument"))})
    if n == "DeleteRole":
        return mk("iam_role", p.get("roleName"), "deleted", {"kind": "iam_role_deleted"})
    if n == "UpdateAssumeRolePolicy":
        return mk("iam_role", p.get("roleName"), "modified", {"kind": "iam_trust_changed", "role_name": p.get("roleName"), "document": _doc(p.get("policyDocument"))})
    if n == "CreatePolicy":
        arn = (resp.get("policy") or {}).get("arn") or p.get("policyName")
        return mk("iam_policy", arn, "created", {"kind": "iam_policy_created"}, {"kind": "iam_policy_version", "policy_arn": arn, "document": _doc(p.get("policyDocument"))})
    if n == "CreatePolicyVersion":
        return mk("iam_policy", p.get("policyArn"), "modified", {"kind": "iam_policy_version", "policy_arn": p.get("policyArn"),
                  "document": _doc(p.get("policyDocument")), "set_default": p.get("setAsDefault")})
    if n == "SetDefaultPolicyVersion":
        return mk("iam_policy", p.get("policyArn"), "modified", {"kind": "iam_policy_version", "policy_arn": p.get("policyArn"), "document": None})
    if n == "DeletePolicy":
        return mk("iam_policy", p.get("policyArn"), "deleted", {"kind": "iam_policy_deleted"})
    # ---- S3
    b = p.get("bucketName")
    if n == "CreateBucket":
        return mk("s3_bucket", b, "created", {"kind": "s3_bucket_created"})
    if n == "DeleteBucket":
        return mk("s3_bucket", b, "deleted", {"kind": "s3_bucket_deleted"})
    if n == "PutBucketPolicy":
        doc = _doc(p.get("bucketPolicy") or p.get("policy"))
        return mk("s3_bucket", b, "modified", {"kind": "s3_policy_set", "bucket": b, "policy": doc, "public": _public_policy(doc)})
    if n == "DeleteBucketPolicy":
        return mk("s3_bucket", b, "modified", {"kind": "s3_policy_deleted", "bucket": b, "policy": None, "public": False})
    if n == "PutBucketAcl":
        txt = json.dumps(p)
        pub = any(u in txt for u in ALL_USERS) or str(p.get("x-amz-acl", "")).startswith("public")
        return mk("s3_bucket", b, "modified", {"kind": "s3_acl", "bucket": b, "public": pub})
    if n in ("DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock"):
        return mk("s3_bucket", b, "modified", {"kind": "s3_pab", "bucket": b, "before": None, "after": None, "weakened": True})
    if n in ("PutBucketPublicAccessBlock", "PutPublicAccessBlock"):
        cfg = {k.lower(): v for k, v in (p.get("PublicAccessBlockConfiguration") or {}).items()}
        return mk("s3_bucket", b, "modified", {"kind": "s3_pab", "bucket": b, "before": None, "after": cfg,
                  "weakened": any(v is False for v in cfg.values())})
    if n in ("PutBucketTagging", "DeleteBucketTagging"):
        return mk("s3_bucket", b, "modified", {"kind": "s3_tags_changed", "bucket": b, "before": None, "after": None if n.startswith("Delete") else p.get("Tagging")})
    if n in ("PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock"):
        return mk("s3_account", "account-public-access-block", "modified", {"kind": "s3_account_pab", "weakened": n.startswith("Delete") or True})
    if (ev.get("event_source") or "").split(".")[0] in ("s3", "aws") and n.startswith(("Put", "Delete")) and b:
        return mk("s3_bucket", b, "modified", {"kind": "s3_other", "event_name": n})
    # ---- generic fallback for any other mutating call on a supported service
    if n.startswith(MUTATING):
        rid = next((v for k, v in p.items() if str(k).lower().endswith(("id", "name", "arn")) and isinstance(v, str)), None)
        return mk("unknown", rid, "modified", {"kind": "generic_api_call", "event_name": n})
    return None


def event_to_changes(ev, before_snapshot=None, after_snapshot=None):
    """-> (list of change dicts, reason). Empty list always comes with a human-readable reason."""
    n = ev.get("event_name") or ""
    src = (ev.get("event_source") or "").lower()
    if src and not any(src.startswith(x) or src == x for x in SOURCES):
        return [], f"unsupported event source {src}"
    if ev.get("error_code"):
        return [], f"API call failed ({ev['error_code']}): nothing changed"
    if n.startswith(("Describe", "Get", "List", "Head", "Lookup", "Search")):
        return [], f"read-only API call {n}"
    built = _build(ev)
    if built is None:
        return [], f"{n} is not a configuration-changing API"
    out = []
    for rtype, rid, action, aspects in built:
        out.append({
            "resource_type": rtype, "resource_id": rid or "unknown", "action": action,
            "summary": f"{ev.get('actor', {}).get('name')} called {n} on {rtype} {rid or 'unknown'}",
            "previous": resource_config(before_snapshot, rtype, rid) if before_snapshot and rtype != "unknown" else None,
            "new": resource_config(after_snapshot, rtype, rid) if after_snapshot and rtype != "unknown" else None,
            "request": ev.get("request_parameters"), "aspects": aspects, "event_name": n, "event_id": ev["event_id"],
            "actor": ev.get("actor"), "source_ip": ev.get("source_ip"), "event_source": ev.get("event_source"),
            "event_time": ev["event_time"], "account_id": ev.get("account_id"), "region": ev.get("region"),
            "detection_source": "sqs", "detection_method": "cloudtrail-eventbridge-sqs",
            "dedup_key": f"evt:{ev['event_id']}:{rtype}:{rid}"})
    return out, None
