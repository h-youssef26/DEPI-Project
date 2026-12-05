"""
Classifier (Part 2, integrated: design-document change-type names, structured `offending` output).

Public API is unchanged: classify_event(event) -> same dict with
change_type / severity / reason filled in. New: event["applied"] (False when the API call
failed, e.g. AccessDenied: the attempt is classified but nothing changed in the account).

Change types (same three as the proposal):
  SG_ADMIN_PORT_OPEN            HIGH      0.0.0.0/0 or ::/0 on SSH(22)/RDP(3389), or all traffic
  IAM_OVERPERMISSIVE            CRITICAL  AdministratorAccess or Action "*" on Resource "*"
                                HIGH      service-wide wildcard on "*" (e.g. s3:* on *) = scenario S2
  S3_PUBLIC       HIGH      public access block removed/relaxed, public ACL, public policy
"""
import json
import os
import re

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
# AWS-managed policies that give (near-)administrator power. Matched on the AWS-managed ARN only,
# so a customer-managed policy that merely has the same name is NOT flagged. Severities: team decision.
RISKY_MANAGED = {"AdministratorAccess": "CRITICAL", "PowerUserAccess": "HIGH",
                 "IAMFullAccess": "HIGH", "AmazonS3FullAccess": "HIGH"}
AWS_MANAGED_ARN = re.compile(r"^arn:aws[a-z-]*:iam::aws:policy/")
OPEN_V4, OPEN_V6 = "0.0.0.0/0", "::/0"

SG_EVENTS = {"AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"}
IAM_ATTACH_EVENTS = {"AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy"}
IAM_DOC_EVENTS = {"PutRolePolicy", "PutUserPolicy", "PutGroupPolicy", "CreatePolicyVersion"}
S3_PAB_DELETE = {"DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock"}  # real name is the first
S3_PAB_PUT = {"PutBucketPublicAccessBlock", "PutPublicAccessBlock"}
PUBLIC_CANNED_ACLS = {"public-read", "public-read-write", "authenticated-read"}


# ---------------------------------------------------------------- helpers
def _lower_keys(obj):
    if isinstance(obj, dict):
        return {str(k).lower(): _lower_keys(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_lower_keys(v) for v in obj]
    return obj


def _as_list(x):
    """CloudTrail wraps lists as {"items": [...]} and uses {} for 'empty'; accept both shapes."""
    if x is None:
        return []
    if isinstance(x, list):
        return x
    if isinstance(x, dict):
        if "items" in x:
            return _as_list(x["items"])
        return [x] if x else []
    return [x]


def _to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _json_or_obj(v):
    """CloudTrail gives IAM/S3 policy documents as JSON strings; tests may give dicts."""
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return None
    return v


def _statements(doc):
    doc = _json_or_obj(doc)
    if not isinstance(doc, dict):
        return []
    st = doc.get("Statement", doc.get("statement", []))
    return [st] if isinstance(st, dict) else list(st or [])


def _str_list(v):
    return [] if v is None else ([v] if isinstance(v, str) else list(v))


# ---------------------------------------------------------------- Security groups
def _find_group_id(params):
    """groupId may be top-level (AuthorizeSecurityGroupIngress) or nested (ModifySecurityGroupRules)."""
    stack = [params]
    while stack:
        cur = stack.pop(0)
        if isinstance(cur, dict):
            for k, v in cur.items():
                if str(k).lower() == "groupid" and isinstance(v, str):
                    return v
            stack.extend(cur.values())
    return None


def _sg_permissions(params):
    """Yield (protocol, from_port, to_port, [cidrs]) for AuthorizeSecurityGroupIngress / ModifySecurityGroupRules."""
    p = _lower_keys(params)
    for perm in _as_list(p.get("sgpermissions") or p.get("ippermissions")):
        cidrs = [r.get("cidrip") for r in _as_list(perm.get("ipranges")) if isinstance(r, dict)]
        cidrs += [r.get("cidripv6") for r in _as_list(perm.get("ipv6ranges")) if isinstance(r, dict)]
        yield (str(perm.get("ipprotocol", "")), _to_int(perm.get("fromport")),
               _to_int(perm.get("toport")), [c for c in cidrs if c])
    # ModifySecurityGroupRules (best effort: shape not verified against real logs yet)
    req = p.get("modifysecuritygrouprulesrequest") or {}
    for item in _as_list(req.get("securitygrouprule")):
        r = item.get("securitygrouprule", item)
        cidrs = [r.get("cidripv4"), r.get("cidripv6")]
        yield (str(r.get("ipprotocol", "")), _to_int(r.get("fromport")),
               _to_int(r.get("toport")), [c for c in cidrs if c])


def _classify_sg(params, offending=None):
    """-> (admin_hits, other_open): admin ports/all traffic open to the world, and other ports open to the world.
    `offending` (optional list) receives one structured record per offending world-open rule."""
    hits, other = [], []
    gid = _find_group_id(params)

    def _off(proto, lo, hi, cidr):
        if offending is not None:
            offending.append({"kind": "sg_rule", "group_id": gid, "protocol": proto, "from_port": lo,
                              "to_port": hi, "cidr": cidr})

    for proto, lo, hi, cidrs in _sg_permissions(params):
        open_cidrs = [c for c in cidrs if c in (OPEN_V4, OPEN_V6)]
        if not open_cidrs:
            continue
        if proto in ("-1", "all"):
            hits.append(f"ALL traffic from {open_cidrs[0]}")
            for c in open_cidrs:
                _off("-1", None, None, c)
            continue
        if proto.lower() in ("tcp", "6") and lo is not None and hi is not None:
            found = False
            for port, label in ADMIN_PORTS.items():
                if lo <= port <= hi:
                    hits.append(f"{label} (tcp/{port}) from {open_cidrs[0]}")
                    found = True
                    for c in open_cidrs:
                        _off("tcp", lo, hi, c)
            if not found:
                other.append(f"{proto.lower()}/{lo}" if lo == hi else f"{proto.lower()}/{lo}-{hi}")
        elif proto.lower() == "udp" and lo is not None and hi is not None:
            other.append(f"udp/{lo}" if lo == hi else f"udp/{lo}-{hi}")
    return hits, other


# ---------------------------------------------------------------- IAM
def _iam_offending(event_name, params):
    """Structured description of what to undo. Only roles are auto-fixable; everything else is manual_review."""
    if event_name == "PutRolePolicy":
        return [{"kind": "inline_policy", "role_name": params.get("roleName"), "policy_name": params.get("policyName")}]
    if event_name == "AttachRolePolicy":
        return [{"kind": "attached_policy", "role_name": params.get("roleName"), "policy_arn": params.get("policyArn")}]
    return [{"kind": "manual", "event_name": event_name, "target": params.get("roleName") or params.get("userName")
             or params.get("groupName") or params.get("policyArn")}]


def _classify_iam(event_name, params):
    """Return ('CRITICAL'|'HIGH', reason) or None."""
    arn = params.get("policyArn", "") or ""
    if event_name in IAM_ATTACH_EVENTS and AWS_MANAGED_ARN.match(arn):
        name = arn.rsplit("/", 1)[-1]
        if name in RISKY_MANAGED:
            return RISKY_MANAGED[name], f"{name} AWS-managed policy attached."
    if event_name in IAM_DOC_EVENTS:
        for st in _statements(params.get("policyDocument")):
            if st.get("Effect") != "Allow":
                continue
            actions, resources = _str_list(st.get("Action")), _str_list(st.get("Resource"))
            if "*" in actions and "*" in resources:
                return "CRITICAL", 'Policy allows Action "*" on Resource "*" (full administrator).'
            wild = [a for a in actions if a == "*" or a.endswith(":*")]
            if wild and "*" in resources:
                return "HIGH", f'Policy allows wildcard action {wild[0]} on every resource ("*").'
    return None


# ---------------------------------------------------------------- S3
def _principal_is_public(st):
    pr = st.get("Principal")
    if pr == "*":
        return True
    return isinstance(pr, dict) and "*" in _str_list(pr.get("AWS"))


def _classify_s3(event_name, params):
    if event_name in S3_PAB_DELETE:
        return "Bucket Public Access Block was deleted."
    if event_name in S3_PAB_PUT:
        cfg = _lower_keys(params).get("publicaccessblockconfiguration") or {}
        off = [k for k in ("blockpublicacls", "ignorepublicacls", "blockpublicpolicy", "restrictpublicbuckets")
               if cfg.get(k) is False]
        if off:
            return f"Bucket Public Access Block relaxed ({', '.join(off)} = false)."
    if event_name == "PutBucketAcl":
        acl = json.dumps(params)
        canned = str(params.get("x-amz-acl", params.get("xAmzAcl", ""))).lower()
        if "AllUsers" in acl or "AuthenticatedUsers" in acl or canned in PUBLIC_CANNED_ACLS:
            return "Bucket ACL grants access to everyone (AllUsers / AuthenticatedUsers)."
    if event_name == "PutBucketPolicy":
        for st in _statements(params.get("bucketPolicy")):
            if st.get("Effect") == "Allow" and _principal_is_public(st):
                return 'Bucket policy allows Principal "*" (public).'
    return None


# ---------------------------------------------------------------- main entry
def classify_event(event):
    """Classify one normalized CloudTrail event and detect security risks."""
    name = event.get("event_name", "")
    params = event.get("request_parameters") or {}

    offending = []
    change_type, severity = "BENIGN", "LOW"
    reason = "Normal activity or no major security risk detected."

    if name in SG_EVENTS:
        hits, other = _classify_sg(params, offending)
        sg = (event.get("resource") or {}).get("id") or "security group"
        if hits:
            change_type, severity = "SG_ADMIN_PORT_OPEN", "HIGH"
            reason = f"{sg} now allows public access: " + "; ".join(hits) + "."
        elif other:
            reason = (f"{sg} opens {', '.join(other)} to the Internet: normal public-service exposure, not an "
                      "administrative port. Not flagged here; the attack-path graph shows whether it matters.")
    elif name in IAM_ATTACH_EVENTS | IAM_DOC_EVENTS:
        res = _classify_iam(name, params)
        if res:
            change_type, (severity, reason) = "IAM_OVERPERMISSIVE", res
            offending = _iam_offending(name, params)
    elif name in S3_PAB_DELETE | S3_PAB_PUT | {"PutBucketAcl", "PutBucketPolicy"}:
        res = _classify_s3(name, params)
        if res:
            change_type, severity, reason = "S3_PUBLIC", "HIGH", res
            offending = [{"kind": "bucket", "bucket_name": (event.get("resource") or {}).get("id")
                          or params.get("bucketName"), "event_name": name}]

    event["offending"] = offending
    event["applied"] = not event.get("error_code")
    if not event["applied"]:
        reason += f" (call FAILED with {event['error_code']}: the change was not applied)"
    event["change_type"], event["severity"], event["reason"] = change_type, severity, reason
    return event


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "sample_events.json")
    if not os.path.exists(path):
        path = os.path.join(os.path.abspath(os.path.join(here, "../../")), "sample_events.json")
    with open(path, "r") as f:
        events = json.load(f)
    for ev in events:
        print(json.dumps(classify_event(ev), indent=4, ensure_ascii=False))
