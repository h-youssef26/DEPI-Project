import copy

import pytest

from cci.changes.assessment import Context, assess_change
from cci.changes.from_event import event_to_changes
from cci.changes.snapshot_diff import diff_snapshots
from cci.detection.normalizer import normalize
from cci.mock import *


def changes_of(raw, before=None, after=None):
    return event_to_changes(normalize(raw), before, after)


# ------------------------------------------------------------------ event -> change mapping
def test_read_only_failed_unsupported_and_unmapped_events_have_reasons():
    assert changes_of(eventbridge("DescribeInstances", {}, source="aws.ec2")) == ([], "read-only API call DescribeInstances")
    ch, why = changes_of(event_s1(error_code="UnauthorizedOperation"))
    assert ch == [] and "failed" in why
    ch, why = changes_of(eventbridge("PutObject", {"bucketName": "b"}, source="aws.lambda"))
    assert ch == [] and "unsupported event source" in why
    ch, why = changes_of(eventbridge("TagResource", {"x": "y"}, source="aws.ec2"))
    assert ch == [] and "not a configuration-changing API" in why


@pytest.mark.parametrize("name,params,resp,rtype,rid,action", [
    ("AuthorizeSecurityGroupEgress", {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}, {}, "security_group", "sg-1", "modified"),
    ("CreateSecurityGroup", {"groupName": "g"}, {"groupId": "sg-9"}, "security_group", "sg-9", "created"),
    ("DeleteSecurityGroup", {"groupId": "sg-9"}, {}, "security_group", "sg-9", "deleted"),
    ("RunInstances", {}, {"instancesSet": {"items": [{"instanceId": "i-1"}, {"instanceId": "i-2"}]}}, "ec2_instance", "i-1", "created"),
    ("TerminateInstances", {"instancesSet": {"items": [{"instanceId": "i-1"}]}}, {}, "ec2_instance", "i-1", "deleted"),
    ("StopInstances", {"instancesSet": {"items": [{"instanceId": "i-1"}]}}, {}, "ec2_instance", "i-1", "modified"),
    ("CreateVpc", {}, {"vpc": {"vpcId": "vpc-9"}}, "vpc", "vpc-9", "created"),
    ("CreateSubnet", {}, {"subnet": {"subnetId": "subnet-9"}}, "subnet", "subnet-9", "created"),
    ("CreateRoute", {"routeTableId": "rtb-1", "destinationCidrBlock": "0.0.0.0/0", "gatewayId": "igw-1"}, {}, "route_table", "rtb-1", "modified"),
    ("ModifyNetworkInterfaceAttribute", {"networkInterfaceId": "eni-1", "groupSet": {"items": ["sg-1"]}}, {}, "network_interface", "eni-1", "modified"),
    ("CreateRole", {"roleName": "R", "assumeRolePolicyDocument": '{"Statement":[]}'}, {}, "iam_role", "R", "created"),
    ("AttachRolePolicy", {"roleName": "R", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, {}, "iam_role", "R", "modified"),
    ("CreatePolicyVersion", {"policyArn": "arn:aws:iam::1:policy/P", "policyDocument": '{"Statement":[]}'}, {}, "iam_policy", "arn:aws:iam::1:policy/P", "modified"),
    ("CreateBucket", {"bucketName": "bkt"}, {}, "s3_bucket", "bkt", "created"),
    ("DeleteBucket", {"bucketName": "bkt"}, {}, "s3_bucket", "bkt", "deleted"),
    ("PutBucketTagging", {"bucketName": "bkt"}, {}, "s3_bucket", "bkt", "modified"),
    ("PutBucketVersioning", {"bucketName": "bkt"}, {}, "s3_bucket", "bkt", "modified"),
    ("ModifyVolume", {"volumeId": "vol-1"}, {}, "unknown", "vol-1", "modified"),           # generic fallback: still recorded
])
def test_event_mapping_covers_supported_apis(name, params, resp, rtype, rid, action):
    raw = eventbridge(name, params, source="aws.s3" if "Bucket" in name else "aws.iam" if "Role" in name or "Policy" in name else "aws.ec2")
    raw["detail"]["responseElements"] = resp
    ch, why = changes_of(raw)
    assert why is None and (ch[0]["resource_type"], ch[0]["resource_id"], ch[0]["action"]) == (rtype, rid, action)


# ------------------------------------------------------------------ assessment helpers
def world_with(port=None, cidr="0.0.0.0/0", attached=True, routable=True, proto="tcp", role_access=False):
    w = lab_world()
    if not role_access:                                   # no S3 permissions -> no path to data: tests pure port/exposure logic
        w["resources"]["iam_roles"][0]["inline_policies"] = []
    if not attached:
        w["resources"]["ec2_instances"][0]["security_group_ids"] = []
    if not routable:
        w["resources"]["ec2_instances"][0]["public_ip"] = None
    return w


def assess_sg(port, cidr="0.0.0.0/0", attached=True, routable=True, proto="tcp", role_access=False):
    b = world_with(attached=attached, routable=routable, role_access=role_access); a = copy.deepcopy(b); a["snapshot_id"] = "a"
    apply_s1(a, port=port, cidr=cidr)
    if proto == "-1":
        a["resources"]["security_groups"][0]["rules"][-1].update(protocol="-1", from_port=None, to_port=None)
    ch = diff_snapshots(b, a)[0]
    return assess_change(ch, Context(a, b))


def test_tcp_8080_world_open_is_never_ignored():
    """The brief's example: reachable instance + unknown service -> MEDIUM, requires review, incident, explanation."""
    r = assess_sg(8080)
    assert r["severity"] == "MEDIUM" and r["review_status"] == "requires_review" and r["incident_policy"] == "escalate"
    text = " ".join(r["reasons"]) + r["impact"]
    assert "8080" in text and "whole internet" in text and "unknown" in text.lower()
    assert r["offending"] and r["recommended_actions"]


def test_8080_on_unattached_group_is_low_but_flagged_for_review():
    r = assess_sg(8080, attached=False)
    assert r["severity"] == "LOW" and r["review_status"] == "requires_review" and r["incident_policy"] == "none"
    assert "flagged for analyst review" in r["incident_decision"] and "Escalate" in r["incident_decision"]


def test_context_changes_severity():
    assert assess_sg(22)["severity"] == "CRITICAL" and assess_sg(22)["review_status"] == "confirmed_high_risk"
    assert assess_sg(22, routable=False)["severity"] == "HIGH"                       # not reachable: still High
    assert assess_sg(3306)["severity"] == "HIGH" and assess_sg(3306, routable=False)["severity"] == "MEDIUM"
    assert assess_sg(0, proto="-1")["severity"] == "CRITICAL"
    web = assess_sg(443)
    assert web["severity"] == "LOW" and web["review_status"] == "expected" and web["incident_policy"] == "none"


def test_restricted_sources_and_removals_are_informational():
    assert assess_sg(22, cidr="203.0.113.4/32")["severity"] == "INFORMATIONAL"
    assert assess_sg(22, cidr="10.0.0.0/8")["severity"] == "INFORMATIONAL"
    assert assess_sg(22, cidr="198.0.0.0/8")["severity"] == "MEDIUM"                  # very broad public range
    b = lab_world(); apply_s1(b); a = copy.deepcopy(b); a["resources"]["security_groups"][0]["rules"] = a["resources"]["security_groups"][0]["rules"][:1]
    r = assess_change(diff_snapshots(b, a)[0], Context(a, b))
    assert r["severity"] == "INFORMATIONAL" and "reduced" in " ".join(r["reasons"]).lower()


def iam(doc_actions, resource="*", arn=None, reachable=True):
    b = lab_world()
    if not reachable:
        b["resources"]["ec2_instances"][0]["public_ip"] = None
    a = copy.deepcopy(b); a["snapshot_id"] = "a"
    role = a["resources"]["iam_roles"][0]
    if arn:
        role["attached_policies"].append({"policy_name": arn.split("/")[-1], "policy_arn": arn, "aws_managed": True, "document": None})
    else:
        role["inline_policies"].append({"policy_name": "X", "document": {"Statement": [{"Effect": "Allow", "Action": doc_actions, "Resource": resource}]}})
    return assess_change(diff_snapshots(b, a)[0], Context(a, b))


def test_iam_severity_depends_on_privilege_and_context():
    assert iam("*")["severity"] == "CRITICAL"
    assert iam("s3:*", reachable=False)["severity"] == "HIGH"
    assert iam("iam:PassRole", reachable=False)["severity"] == "HIGH"                  # privilege escalation capable
    assert iam("s3:GetObject", "arn:aws:s3:::x/*", reachable=False)["severity"] == "INFORMATIONAL"
    assert iam("s3:PutObject", "arn:aws:s3:::x/*", reachable=False)["severity"] == "LOW"
    assert iam(None, arn="arn:aws:iam::aws:policy/AdministratorAccess")["severity"] == "CRITICAL"
    assert iam(None, arn="arn:aws:iam::aws:policy/ReadOnlyAccess", reachable=False)["severity"] == "INFORMATIONAL"
    assert iam(None, arn="arn:aws:iam::1:policy/Unknown", reachable=False)["severity"] == "MEDIUM"


def test_trust_policy_and_s3_assessment():
    b = lab_world(); a = copy.deepcopy(b)
    a["resources"]["iam_roles"][0]["trust_policy"] = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    assert assess_change(diff_snapshots(b, a)[0], Context(a, b))["severity"] == "CRITICAL"
    a["resources"]["iam_roles"][0]["trust_policy"] = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "sts:AssumeRole"}]}
    assert assess_change(diff_snapshots(b, a)[0], Context(a, b))["severity"] == "HIGH"
    b = lab_world(); a = copy.deepcopy(b); apply_s3(a)
    r = assess_change(diff_snapshots(b, a)[0], Context(a, b))
    assert r["severity"] == "CRITICAL" and "sensitiv" in " ".join(r["reasons"]).lower()
    b = lab_world(); a = copy.deepcopy(b)                                              # non-sensitive public bucket
    a["resources"]["s3_buckets"][1]["public_access_block"] = None
    r = assess_change(diff_snapshots(b, a)[0], Context(a, b))
    assert r["severity"] == "HIGH"
    a = copy.deepcopy(b); a["resources"]["s3_buckets"][0]["tags"] = {"data": "public", "env": "prod"}
    assert assess_change(diff_snapshots(b, a)[0], Context(a, b))["severity"] == "MEDIUM"      # classification lowered


def test_informational_and_low_changes_still_get_explicit_decision():
    b = lab_world(); a = copy.deepcopy(b); a["resources"]["ec2_instances"][0]["state"] = "stopped"
    r = assess_change(diff_snapshots(b, a)[0], Context(a, b))
    assert r["severity"] == "INFORMATIONAL" and r["incident_policy"] == "none" and r["incident_decision"]
    a = copy.deepcopy(b); a["resources"]["vpcs"].append({"vpc_id": "vpc-x", "cidr": "10.9.0.0/16", "tags": {}})
    r = assess_change(diff_snapshots(b, a)[0], Context(a, b))
    assert r["severity"] == "INFORMATIONAL" and r["review_status"] == "expected"


def test_new_public_instance_and_route_to_igw():
    b = lab_world(); b["resources"]["ec2_instances"][0]["public_ip"] = None
    a = copy.deepcopy(b); a["resources"]["ec2_instances"][0]["public_ip"] = "203.0.113.9"
    r = assess_change(diff_snapshots(b, a)[0], Context(a, b))
    assert r["severity"] == "MEDIUM" and r["incident_policy"] == "escalate"
    b = lab_world(); b["resources"]["route_tables"].append({"route_table_id": "rtb-1", "vpc_id": "vpc-1", "routes": [], "associations": [], "tags": {}})
    a = copy.deepcopy(b); a["resources"]["route_tables"][0]["routes"].append({"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-1", "state": "active"})
    assert assess_change(diff_snapshots(b, a)[0], Context(a, b))["severity"] == "HIGH"


def test_attack_path_to_sensitive_data_raises_an_otherwise_medium_change():
    plain, with_path = assess_sg(8080), assess_sg(8080, role_access=True)
    assert plain["severity"] == "MEDIUM" and with_path["severity"] == "HIGH" and with_path["incident_policy"] == "auto"
    assert any("Attack path" in r and "customer-data" in r for r in with_path["reasons"]) and with_path["review_status"] == "suspicious"
    assert assess_sg(443, role_access=True)["severity"] == "HIGH"       # even a web port: it now leads to sensitive data


def test_eventbridge_rule_template_matches_what_the_code_understands():
    """Every API name in infra/eventbridge-rules.TEMPLATE.json maps to a change (rule and code cannot drift apart)."""
    import json
    from pathlib import Path
    from cci.changes.from_event import _build
    tpl = json.loads((Path(__file__).resolve().parents[1] / "infra" / "eventbridge-rules.TEMPLATE.json").read_text())
    names = [n for k, v in tpl.items() if k.startswith("rule_") for n in v["detail"]["eventName"]]
    assert len(names) > 60 and len(set(names)) == len(names)
    for n in names:
        src = "s3.amazonaws.com" if "Bucket" in n or "Account" in n else "iam.amazonaws.com" if tpl["rule_B_us_east_1_iam"]["detail"]["eventName"].count(n) else "ec2.amazonaws.com"
        ev = {"event_name": n, "request_parameters": {}, "response_elements": {}, "event_source": src, "event_id": "x", "actor": {"name": "a"}}
        assert _build(ev) is not None, n
