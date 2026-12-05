"""
Fix catalog (design 8.2): maps each risky change to the SMALLEST fix, with condition, expected effect and
how to revert. Pure functions; nothing here touches AWS.
"""
from ..graph.builder import effective_public_via

PERMS = {
    "revoke_sg_ingress": ["ec2:RevokeSecurityGroupIngress", "ec2:DescribeSecurityGroups (verify)"],
    "authorize_sg_ingress": ["ec2:AuthorizeSecurityGroupIngress (rollback only)"],
    "delete_role_policy": ["iam:DeleteRolePolicy", "iam:GetRolePolicy (before-state)"],
    "detach_role_policy": ["iam:DetachRolePolicy"],
    "block_public_access": ["s3:PutBucketPublicAccessBlock", "s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicy",
                            "s3:PutBucketPolicy/DeleteBucketPolicy (only if the policy has public statements)",
                            "s3:GetBucketAcl/PutBucketAcl (only if the ACL is public)"],
}
COST = "No AWS charge for these API calls."


def _sg_in_snapshot(snapshot, off):
    for g in snapshot["resources"]["security_groups"]:
        if g["group_id"] != off["group_id"]:
            continue
        for r in g["rules"]:
            if (r["direction"] == "ingress" and r.get("open_to_internet") and r.get("protocol") == off["protocol"]
                    and r.get("from_port") == off["from_port"] and r.get("to_port") == off["to_port"]
                    and off["cidr"] in r.get("cidrs", []) + r.get("ipv6_cidrs", [])):
                return True
    return False


def _fix(action, params, resource, condition, effect, rollback, automatic=True, why=None):
    return {"action": action, "params": params, "resource": resource, "condition": condition,
            "expected_effect": effect, "rollback": rollback, "automatic": automatic,
            "required_permissions": PERMS.get(action, []), "cost": COST, "manual_reason": why}


def plan_fix(event, snapshot):
    """-> list of fix dicts for one classified, applied event (only fixes whose condition still holds)."""
    fixes = []
    for off in event.get("offending") or []:
        k = off.get("kind")
        if k == "sg_rule":
            if not off.get("group_id") or not _sg_in_snapshot(snapshot, off):
                continue                                           # already gone: nothing to fix
            fixes.append(_fix(
                "revoke_sg_ingress", {k2: off[k2] for k2 in ("group_id", "protocol", "from_port", "to_port", "cidr")},
                off["group_id"], "Rule is still present in the security group",
                "internet->EC2 edge disappears for this rule", "authorize_sg_ingress with the same parameters"))
        elif k == "inline_policy":
            role = next((r for r in snapshot["resources"]["iam_roles"] if r["role_name"] == off["role_name"]), None)
            if role and any(p["policy_name"] == off["policy_name"] for p in role["inline_policies"]):
                fixes.append(_fix("delete_role_policy", {"role_name": off["role_name"], "policy_name": off["policy_name"]},
                                  off["role_name"], "Inline policy still attached to the role",
                                  "role->bucket edge disappears", "put_role_policy with the saved document"))
        elif k == "attached_policy":
            role = next((r for r in snapshot["resources"]["iam_roles"] if r["role_name"] == off["role_name"]), None)
            if role and any(p.get("policy_arn") == off["policy_arn"] for p in role["attached_policies"]):
                fixes.append(_fix("detach_role_policy", {"role_name": off["role_name"], "policy_arn": off["policy_arn"]},
                                  off["role_name"], "Managed policy still attached", "role loses the broad permissions",
                                  "attach_role_policy with the same ARN"))
        elif k == "manual":
            fixes.append(_fix("manual_review", {"event_name": off.get("event_name"), "target": off.get("target")},
                              off.get("target") or "iam", "A human must choose the previous policy version / principal",
                              "none automatic", "n/a", automatic=False,
                              why=f"{off.get('event_name')} cannot be undone automatically"))
        elif k == "bucket":
            b = next((x for x in snapshot["resources"]["s3_buckets"] if x.get("bucket_name") == off["bucket_name"]), None)
            if b and "error" not in b:
                pab = b.get("public_access_block") or {}
                weak = not all(pab.get(x) for x in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
                if weak or b.get("policy_is_public") or b.get("acl_is_public"):
                    fixes.append(_fix("block_public_access", {
                        "bucket_name": off["bucket_name"], "remove_public_statements": bool(b.get("policy_is_public")),
                        "reset_acl": bool(b.get("acl_is_public"))}, off["bucket_name"],
                        "Bucket is not meant to be public",
                        "internet->bucket edge disappears (all four Block Public Access flags on, public statements removed)",
                        "restore_bucket_state with the saved Public Access Block, policy and ACL"))
    return fixes


def dedupe_fixes(fixes):
    seen, out = set(), []
    for f in fixes:
        key = (f["action"], tuple(sorted((k, str(v)) for k, v in f["params"].items())))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def plan_fixes(events, snapshot):
    """Newest change undone first (design 8.4), duplicates removed."""
    out = []
    for e in reversed(events):
        if e.get("applied", True) and e.get("change_type"):
            out += plan_fix(e, snapshot)
    return dedupe_fixes(out)
