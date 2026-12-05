"""Boto3Remediator against FAKE clients (no AWS call). Real-AWS behaviour is NOT proven by these tests."""
import json

import pytest

from cci.remediation.executor import Boto3Remediator
from tests.conftest import make_settings


class ClientError(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}
        super().__init__(code)


class Ec2:
    def __init__(self):
        self.perms = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}]
        self.calls = []
    def describe_security_groups(self, GroupIds): return {"SecurityGroups": [{"IpPermissions": self.perms}]}
    def revoke_security_group_ingress(self, GroupId, IpPermissions): self.calls.append(("revoke", GroupId, IpPermissions)); self.perms = []
    def authorize_security_group_ingress(self, GroupId, IpPermissions): self.calls.append(("authorize", GroupId, IpPermissions))


class Iam:
    def __init__(self): self.calls = []
    def get_role_policy(self, RoleName, PolicyName): return {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}}
    def delete_role_policy(self, **kw): self.calls.append(("delete", kw))
    def put_role_policy(self, **kw): self.calls.append(("put", kw))
    def attach_role_policy(self, **kw): self.calls.append(("attach", kw))


class S3:
    def __init__(self, fail_at=None):
        self.calls, self.fail_at = [], fail_at
        self.policy = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "x/*"},
                                                {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"}, "Action": "s3:*", "Resource": "*"}]})
    def get_public_access_block(self, Bucket): raise ClientError("NoSuchPublicAccessBlockConfiguration")
    def get_bucket_policy(self, Bucket): return {"Policy": self.policy}
    def put_bucket_policy(self, **kw): self.calls.append(("put_policy", kw))
    def delete_bucket_policy(self, **kw): self.calls.append(("del_policy", kw))
    def put_public_access_block(self, **kw):
        if self.fail_at == "pab": raise ClientError("AccessDenied")
        self.calls.append(("put_pab", kw))
    def delete_public_access_block(self, **kw): self.calls.append(("del_pab", kw))


def rem(**clients):
    return Boto3Remediator(make_settings(), client_factory=lambda n: clients[n])


SG = dict(group_id="sg-web", protocol="tcp", from_port=22, to_port=22, cidr="0.0.0.0/0")


def test_revoke_sg_saves_rollback_and_calls_exact_rule():
    ec2 = Ec2(); r = rem(ec2=ec2).execute("revoke_sg_ingress", SG)
    assert r["ok"] and r["rollback"] == {"action": "authorize_sg_ingress", "params": SG}
    assert ec2.calls[0][2] == [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    assert rem(ec2=ec2).execute(r["rollback"]["action"], r["rollback"]["params"])["ok"] and ec2.calls[-1][0] == "authorize"
    assert rem(ec2=ec2).execute("revoke_sg_ingress", SG)["ok"] is False            # rule already gone -> refuses


def test_allow_list_blocks_everything_else():
    ec2 = Ec2()
    r = rem(ec2=ec2).execute("revoke_sg_ingress", {**SG, "group_id": "sg-prod"})
    assert not r["ok"] and "ALLOWED_SECURITY_GROUPS" in r["error"] and ec2.calls == []
    assert "ALLOWED_ROLES" in rem(iam=Iam()).execute("delete_role_policy", {"role_name": "Other", "policy_name": "p"})["error"]
    assert "ALLOWED_BUCKETS" in rem(s3=S3()).execute("block_public_access", {"bucket_name": "other"})["error"]
    r = Boto3Remediator(make_settings(allowed_sgs=[]), client_factory=lambda n: ec2).execute("revoke_sg_ingress", SG)
    assert not r["ok"]                                                              # empty list = nothing allowed


def test_never_attaches_administrator_access():
    iam = Iam()
    r = rem(iam=iam).execute("attach_role_policy", {"role_name": "AppRole", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"})
    assert not r["ok"] and "never allowed" in r["error"] and iam.calls == []


def test_inline_policy_delete_and_restore():
    iam = Iam(); r = rem(iam=iam).execute("delete_role_policy", {"role_name": "AppRole", "policy_name": "TooBroad"})
    assert r["ok"] and r["rollback"]["action"] == "put_role_policy" and r["rollback"]["params"]["document"]["Statement"]
    assert rem(iam=iam).execute(r["rollback"]["action"], r["rollback"]["params"])["ok"] and iam.calls[-1][0] == "put"


def test_bucket_fix_removes_only_public_statements_and_can_restore():
    s3 = S3(); r = rem(s3=s3).execute("block_public_access", {"bucket_name": "customer-data", "remove_public_statements": True})
    assert r["ok"]
    kept = json.loads(s3.calls[0][1]["Policy"])["Statement"]
    assert len(kept) == 1 and kept[0]["Principal"] != "*"
    assert s3.calls[-1][1]["PublicAccessBlockConfiguration"] == {k: True for k in (
        "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    s3b = S3(); rb = r["rollback"]
    assert rem(s3=s3b).execute(rb["action"], rb["params"])["ok"]
    assert [c[0] for c in s3b.calls] == ["put_policy", "del_pab"]                  # original policy back, PAB was absent


def test_partial_bucket_failure_restores_original_state():
    s3 = S3(fail_at="pab"); r = rem(s3=s3).execute("block_public_access", {"bucket_name": "customer-data"})
    assert not r["ok"] and "AccessDenied" in r["error"]
    assert s3.calls[-1][0] == "del_pab" and json.loads(s3.calls[-2][1]["Policy"]) == json.loads(S3().policy)
