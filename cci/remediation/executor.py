"""
Remediators (interface per design 7.1). Every execute() returns:
  {ok, dry_run, result, before_state, rollback:{action,params}|None, error}

  DryRunRemediator  default. Records what WOULD be done. Calls nothing.
  Boto3Remediator   LIVE. Uses a SEPARATE write identity (REMEDIATION_AWS_PROFILE, not cci-collector),
                    allow-lists (ALLOWED_SECURITY_GROUPS / ALLOWED_ROLES / ALLOWED_BUCKETS) checked before any
                    call, refuses to attach AdministratorAccess, saves before_state + executable rollback.
  MockRemediator    mutates the in-memory mock world (tests / demo only).
"""
import copy
import json

PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
ROLLBACK_ACTIONS = {"authorize_sg_ingress", "put_role_policy", "attach_role_policy", "restore_bucket_state"}


class ScopeError(Exception):
    pass


def check_scope(action, params, settings):
    """Allow-list check (design 8.5). An EMPTY allow-list means nothing is allowed for that resource type."""
    if action in ("revoke_sg_ingress", "authorize_sg_ingress"):
        if params["group_id"] not in settings.allowed_sgs:
            raise ScopeError(f"security group {params['group_id']} is not in ALLOWED_SECURITY_GROUPS")
    elif action in ("delete_role_policy", "detach_role_policy", "put_role_policy", "attach_role_policy"):
        if params["role_name"] not in settings.allowed_roles:
            raise ScopeError(f"role {params['role_name']} is not in ALLOWED_ROLES")
        arn = params.get("policy_arn") or ""
        if action == "attach_role_policy" and arn.rsplit("/", 1)[-1] == "AdministratorAccess":
            raise ScopeError("attaching AdministratorAccess is never allowed")
    elif action in ("block_public_access", "restore_bucket_state"):
        if params["bucket_name"] not in settings.allowed_buckets:
            raise ScopeError(f"bucket {params['bucket_name']} is not in ALLOWED_BUCKETS")
    else:
        raise ScopeError(f"action {action} is not supported by the executor")


def sg_permission(p):
    perm = {"IpProtocol": p["protocol"]}
    if p["protocol"] != "-1":
        perm["FromPort"], perm["ToPort"] = p["from_port"], p["to_port"]
    if ":" in p["cidr"]:
        perm["Ipv6Ranges"] = [{"CidrIpv6": p["cidr"]}]
    else:
        perm["IpRanges"] = [{"CidrIp": p["cidr"]}]
    return perm


def _code(e):
    return (getattr(e, "response", None) or {}).get("Error", {}).get("Code", type(e).__name__)


def _public_stmt(st):
    p = st.get("Principal")
    return st.get("Effect") == "Allow" and (p == "*" or (isinstance(p, dict) and (
        p.get("AWS") == "*" or (isinstance(p.get("AWS"), list) and "*" in p["AWS"]))))


class DryRunRemediator:
    mode = "dry_run"

    def __init__(self, settings=None):
        self.settings = settings

    def execute(self, action, params, incident_id=None, requested_by=None):
        return {"ok": True, "dry_run": True, "before_state": None, "rollback": None, "error": None,
                "result": {"would_run": action, "params": params,
                           "note": "REMEDIATION_MODE=dry_run: nothing was changed in AWS"}}


class Boto3Remediator:
    mode = "boto3"

    def __init__(self, settings, client_factory=None):
        self.s = settings
        self._factory = client_factory
        self._session = None

    def _client(self, service):
        if self._factory:
            return self._factory(service)
        if self._session is None:
            import boto3
            self._session = boto3.Session(profile_name=self.s.remediation_profile, region_name=self.s.region)
        return self._session.client(service)

    def execute(self, action, params, incident_id=None, requested_by=None):
        try:
            check_scope(action, params, self.s)
            fn = getattr(self, "_" + action)
            before, result, rollback = fn(**params)
            return {"ok": True, "dry_run": False, "result": result, "before_state": before,
                    "rollback": rollback, "error": None}
        except ScopeError as e:
            return {"ok": False, "dry_run": False, "result": None, "before_state": None, "rollback": None,
                    "error": f"blocked by allow-list: {e}"}
        except Exception as e:  # ClientError, validation errors, ...
            return {"ok": False, "dry_run": False, "result": None, "before_state": getattr(e, "before_state", None),
                    "rollback": None, "error": f"{_code(e)}: {e}"}

    # ---------------- security groups
    def _revoke_sg_ingress(self, group_id, protocol, from_port, to_port, cidr):
        ec2 = self._client("ec2")
        p = {"group_id": group_id, "protocol": protocol, "from_port": from_port, "to_port": to_port, "cidr": cidr}
        g = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
        present = any(cidr in [r.get("CidrIp") for r in perm.get("IpRanges", [])] + [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
                      and perm.get("IpProtocol") == protocol and perm.get("FromPort") == from_port and perm.get("ToPort") == to_port
                      for perm in g["IpPermissions"])
        if not present:
            raise RuntimeError("rule is no longer present in the security group (nothing to revoke)")
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[sg_permission(p)])
        return ({"rule": p}, {"revoked": p}, {"action": "authorize_sg_ingress", "params": p})

    def _authorize_sg_ingress(self, group_id, protocol, from_port, to_port, cidr):
        p = {"group_id": group_id, "protocol": protocol, "from_port": from_port, "to_port": to_port, "cidr": cidr}
        self._client("ec2").authorize_security_group_ingress(GroupId=group_id, IpPermissions=[sg_permission(p)])
        return ({"rule_absent": p}, {"authorized": p}, None)

    # ---------------- IAM roles
    def _delete_role_policy(self, role_name, policy_name):
        iam = self._client("iam")
        doc = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)["PolicyDocument"]
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
        return ({"role_name": role_name, "policy_name": policy_name, "document": doc},
                {"deleted_inline_policy": policy_name},
                {"action": "put_role_policy", "params": {"role_name": role_name, "policy_name": policy_name, "document": doc}})

    def _put_role_policy(self, role_name, policy_name, document):
        self._client("iam").put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(document))
        return ({"policy_absent": policy_name}, {"restored_inline_policy": policy_name}, None)

    def _detach_role_policy(self, role_name, policy_arn):
        self._client("iam").detach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
        return ({"role_name": role_name, "policy_arn": policy_arn}, {"detached": policy_arn},
                {"action": "attach_role_policy", "params": {"role_name": role_name, "policy_arn": policy_arn}})

    def _attach_role_policy(self, role_name, policy_arn):
        self._client("iam").attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
        return ({"policy_absent": policy_arn}, {"attached": policy_arn}, None)

    # ---------------- S3
    def _read_bucket_state(self, s3, bucket, with_acl):
        def get(fn, *ok, **kw):
            try:
                return fn(**kw)
            except Exception as e:
                if _code(e) in ok:
                    return None
                raise
        pab = get(s3.get_public_access_block, "NoSuchPublicAccessBlockConfiguration", Bucket=bucket)
        pol = get(s3.get_bucket_policy, "NoSuchBucketPolicy", Bucket=bucket)
        state = {"bucket_name": bucket,
                 "public_access_block": (pab or {}).get("PublicAccessBlockConfiguration"),
                 "policy": pol["Policy"] if pol else None, "acl": None}
        if with_acl:
            acl = s3.get_bucket_acl(Bucket=bucket)
            state["acl"] = {"Owner": acl["Owner"], "Grants": acl["Grants"]}
        return state

    def _block_public_access(self, bucket_name, remove_public_statements=True, reset_acl=False):
        s3 = self._client("s3")
        before = self._read_bucket_state(s3, bucket_name, with_acl=reset_acl)
        try:
            if remove_public_statements and before["policy"]:
                doc = json.loads(before["policy"])
                st = doc.get("Statement", [])
                st = [st] if isinstance(st, dict) else st
                keep = [x for x in st if not _public_stmt(x)]
                if len(keep) != len(st):
                    if keep:
                        doc["Statement"] = keep
                        s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(doc))
                    else:
                        s3.delete_bucket_policy(Bucket=bucket_name)
            if reset_acl:
                s3.put_bucket_acl(Bucket=bucket_name, ACL="private")
            s3.put_public_access_block(Bucket=bucket_name, PublicAccessBlockConfiguration={k: True for k in PAB_KEYS})
        except Exception as e:  # partial change: put the bucket back exactly as it was, then report
            try:
                self._restore_bucket_state(**before)
            except Exception:
                e.before_state = before
                raise
            raise
        rollback = {"action": "restore_bucket_state", "params": before}
        return (before, {"public_access_block": "all four flags enabled", "removed_public_statements": bool(remove_public_statements),
                         "acl_reset": bool(reset_acl)}, rollback)

    def _restore_bucket_state(self, bucket_name, public_access_block=None, policy=None, acl=None):
        s3 = self._client("s3")
        if policy:
            s3.put_bucket_policy(Bucket=bucket_name, Policy=policy)
        else:
            try:
                s3.delete_bucket_policy(Bucket=bucket_name)
            except Exception as e:
                if _code(e) != "NoSuchBucketPolicy":
                    raise
        if acl:
            s3.put_bucket_acl(Bucket=bucket_name, AccessControlPolicy={"Owner": acl["Owner"], "Grants": acl["Grants"]})
        if public_access_block:
            s3.put_public_access_block(Bucket=bucket_name, PublicAccessBlockConfiguration=public_access_block)
        else:
            s3.delete_public_access_block(Bucket=bucket_name)
        return ({"bucket_name": bucket_name}, {"restored": bucket_name}, None)


class MockRemediator:
    """Applies fixes to the in-memory mock world (MOCK ONLY)."""
    mode = "mock"

    def __init__(self, provider):
        self.p = provider

    def execute(self, action, params, incident_id=None, requested_by=None):
        w, res = self.p.world, self.p.world["resources"]
        try:
            if action in ("revoke_sg_ingress", "authorize_sg_ingress"):
                g = next(x for x in res["security_groups"] if x["group_id"] == params["group_id"])
                match = lambda r: (r["direction"] == "ingress" and r["protocol"] == params["protocol"]
                                   and r["from_port"] == params["from_port"] and r["to_port"] == params["to_port"]
                                   and params["cidr"] in r["cidrs"] + r["ipv6_cidrs"])
                if action == "revoke_sg_ingress":
                    if not any(match(r) for r in g["rules"]):
                        raise RuntimeError("rule not present")
                    g["rules"] = [r for r in g["rules"] if not match(r)]
                    rb = {"action": "authorize_sg_ingress", "params": dict(params)}
                else:
                    g["rules"].append({"direction": "ingress", "protocol": params["protocol"], "from_port": params["from_port"],
                                       "to_port": params["to_port"], "cidrs": [params["cidr"]] if ":" not in params["cidr"] else [],
                                       "ipv6_cidrs": [params["cidr"]] if ":" in params["cidr"] else [],
                                       "source_security_groups": [], "open_to_internet": params["cidr"] in ("0.0.0.0/0", "::/0")})
                    rb = None
                return {"ok": True, "dry_run": False, "result": {"mock": action}, "before_state": dict(params), "rollback": rb, "error": None}
            if action in ("delete_role_policy", "put_role_policy"):
                r = next(x for x in res["iam_roles"] if x["role_name"] == params["role_name"])
                if action == "delete_role_policy":
                    pol = next(p for p in r["inline_policies"] if p["policy_name"] == params["policy_name"])
                    r["inline_policies"].remove(pol)
                    rb = {"action": "put_role_policy", "params": {**params, "document": copy.deepcopy(pol["document"])}}
                else:
                    r["inline_policies"].append({"policy_name": params["policy_name"], "document": copy.deepcopy(params["document"])})
                    rb = None
                return {"ok": True, "dry_run": False, "result": {"mock": action}, "before_state": dict(params), "rollback": rb, "error": None}
            if action in ("detach_role_policy", "attach_role_policy"):
                r = next(x for x in res["iam_roles"] if x["role_name"] == params["role_name"])
                if action == "detach_role_policy":
                    r["attached_policies"] = [p for p in r["attached_policies"] if p.get("policy_arn") != params["policy_arn"]]
                    rb = {"action": "attach_role_policy", "params": dict(params)}
                else:
                    r["attached_policies"].append({"policy_name": params["policy_arn"].split("/")[-1],
                                                   "policy_arn": params["policy_arn"], "document": None})
                    rb = None
                return {"ok": True, "dry_run": False, "result": {"mock": action}, "before_state": dict(params), "rollback": rb, "error": None}
            if action in ("block_public_access", "restore_bucket_state"):
                b = next(x for x in res["s3_buckets"] if x["bucket_name"] == params["bucket_name"])
                if action == "block_public_access":
                    before = {"bucket_name": b["bucket_name"], "public_access_block": copy.deepcopy(b.get("public_access_block")),
                              "policy": copy.deepcopy(b.get("policy")), "acl_is_public": b.get("acl_is_public")}
                    b["public_access_block"] = {k: True for k in PAB_KEYS}
                    if params.get("remove_public_statements") and b.get("policy"):
                        keep = [s for s in b["policy"]["Statement"] if not _public_stmt(s)]
                        b["policy"] = {**b["policy"], "Statement": keep} if keep else None
                        b["policy_is_public"] = False
                    if params.get("reset_acl"):
                        b["acl_is_public"] = False
                    b["is_public"] = bool(b.get("policy_is_public") or b.get("acl_is_public"))
                    return {"ok": True, "dry_run": False, "result": {"mock": action}, "before_state": before,
                            "rollback": {"action": "restore_bucket_state", "params": before}, "error": None}
                b["public_access_block"] = copy.deepcopy(params.get("public_access_block"))
                b["policy"] = copy.deepcopy(params.get("policy"))
                b["policy_is_public"] = bool(b["policy"] and any(_public_stmt(s) for s in b["policy"]["Statement"]))
                b["acl_is_public"] = bool(params.get("acl_is_public"))
                b["is_public"] = b["policy_is_public"] or b["acl_is_public"]
                return {"ok": True, "dry_run": False, "result": {"mock": action}, "before_state": None, "rollback": None, "error": None}
            raise ValueError(f"unsupported action {action}")
        except Exception as e:
            return {"ok": False, "dry_run": False, "result": None, "before_state": None, "rollback": None,
                    "error": f"{type(e).__name__}: {e}"}
