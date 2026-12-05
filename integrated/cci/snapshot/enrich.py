"""
Read-only enrichment of a Part 1 snapshot (uses the same read-only `cci-collector` profile).

Why: Part 1 records only bucket NAMES and attached-policy ARNs. The security graph also needs S3 tags /
policy / ACL / Public Access Block, inline role policies, AWS-managed policy documents and the
instance-profile -> role mapping. Every call here is a Get*/List* call. Missing permission is recorded
in `errors` (not hidden) and the pipeline keeps going.

IAM permissions used (all covered by the AWS-managed SecurityAudit / ReadOnlyAccess policies):
  iam:GetInstanceProfile, iam:ListRolePolicies, iam:GetRolePolicy, iam:GetPolicy, iam:GetPolicyVersion
  s3:GetBucketTagging, s3:GetBucketPublicAccessBlock, s3:GetBucketPolicy, s3:GetBucketPolicyStatus,
  s3:GetBucketAcl
"""
import json

SERVICE_LINKED_PREFIX = "/aws-service-role/"


def _tags(ts):
    return {t["Key"]: t["Value"] for t in (ts or [])}


def _code(e):
    r = getattr(e, "response", None) or {}
    return r.get("Error", {}).get("Code", type(e).__name__)


def _try(fn, ignore=(), default=None, errors=None, what="", **kw):
    try:
        return fn(**kw)
    except Exception as e:  # botocore ClientError and friends
        c = _code(e)
        if c in ignore:
            return default
        if errors is not None:
            errors.append(f"{what}: {c}")
        return default


def bucket_detail(s3, name, errors):
    tags = _try(s3.get_bucket_tagging, ("NoSuchTagSet",), None, errors, f"s3:GetBucketTagging {name}", Bucket=name)
    pab = _try(s3.get_public_access_block, ("NoSuchPublicAccessBlockConfiguration",), None, errors,
               f"s3:GetBucketPublicAccessBlock {name}", Bucket=name)
    pol = _try(s3.get_bucket_policy, ("NoSuchBucketPolicy",), None, errors, f"s3:GetBucketPolicy {name}", Bucket=name)
    st = _try(s3.get_bucket_policy_status, ("NoSuchBucketPolicy",), None, errors,
              f"s3:GetBucketPolicyStatus {name}", Bucket=name)
    acl = _try(s3.get_bucket_acl, (), None, errors, f"s3:GetBucketAcl {name}", Bucket=name)
    acl_public = any(g.get("Grantee", {}).get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers"))
                     for g in (acl or {}).get("Grants", []))
    policy = json.loads(pol["Policy"]) if pol else None
    policy_public = bool(st and st["PolicyStatus"]["IsPublic"])
    return {"bucket_name": name, "tags": _tags((tags or {}).get("TagSet")),
            "public_access_block": (pab or {}).get("PublicAccessBlockConfiguration"),
            "policy": policy, "policy_is_public": policy_public, "acl_is_public": acl_public,
            "is_public": policy_public or acl_public}


def collect_enrichment(session, p1):
    """session: boto3.Session using the read-only profile. p1: Part 1 snapshot dict."""
    errors = []
    iam, s3 = session.client("iam"), session.client("s3")
    res = p1.get("resources", {})
    out = {"errors": errors, "instance_profile_roles": {}, "inline_role_policies": {},
           "managed_policy_documents": {}, "s3_buckets": {}}

    for arn in {i.get("iam_instance_profile") for i in res.get("ec2_instances", []) if i.get("iam_instance_profile")}:
        prof = _try(iam.get_instance_profile, ("NoSuchEntity",), None, errors,
                    f"iam:GetInstanceProfile {arn}", InstanceProfileName=arn.split("/")[-1])
        if prof and prof["InstanceProfile"].get("Roles"):
            out["instance_profile_roles"][arn] = prof["InstanceProfile"]["Roles"][0]["RoleName"]

    have = {p["arn"] for p in res.get("iam_policies", []) if p.get("document")}
    for rp in res.get("iam_role_policies", []):
        arn = rp.get("policy_arn")
        if not arn or arn in have or arn in out["managed_policy_documents"] or "/aws-service-role/" in arn:
            continue
        pol = _try(iam.get_policy, ("NoSuchEntity",), None, errors, f"iam:GetPolicy {arn}", PolicyArn=arn)
        if pol:
            ver = _try(iam.get_policy_version, (), None, errors, f"iam:GetPolicyVersion {arn}", PolicyArn=arn,
                       VersionId=pol["Policy"]["DefaultVersionId"])
            if ver:
                out["managed_policy_documents"][arn] = ver["PolicyVersion"]["Document"]

    for r in res.get("iam_roles", []):
        if (r.get("path") or "").startswith(SERVICE_LINKED_PREFIX):
            continue
        name, items = r["role_name"], []
        names = _try(iam.list_role_policies, (), None, errors, f"iam:ListRolePolicies {name}", RoleName=name)
        for pn in (names or {}).get("PolicyNames", []):
            d = _try(iam.get_role_policy, (), None, errors, f"iam:GetRolePolicy {name}/{pn}", RoleName=name, PolicyName=pn)
            if d:
                items.append({"policy_name": pn, "document": d["PolicyDocument"]})
        out["inline_role_policies"][name] = items

    for b in res.get("s3_buckets", []):
        out["s3_buckets"][b["bucket_name"]] = bucket_detail(s3, b["bucket_name"], errors)
    return out
