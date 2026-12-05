"""Snapshot diff: additions, modifications and deletions across EVERY collected resource type."""
import copy
import json
from pathlib import Path

from cci.changes.snapshot_diff import diff_snapshots, TYPES
from cci.config import PART1_DIR
from cci.mock import apply_s1, apply_s2, apply_s3, lab_world
from cci.snapshot.adapter import adapt_part1_snapshot
from cci.snapshot.provider import latest_part1_snapshot_file


def pair(mutate):
    b = lab_world(); a = copy.deepcopy(b); a["snapshot_id"] = "after"; a["taken_at"] = "2026-12-01T11:00:00+00:00"
    mutate(a)
    return b, a


def by(changes, rtype, rid=None):
    return [c for c in changes if c["resource_type"] == rtype and (rid is None or c["resource_id"] == rid)]


def test_no_change_and_first_snapshot():
    b = lab_world()
    assert diff_snapshots(b, copy.deepcopy(b)) == [] and diff_snapshots(None, b) == []


def test_all_nine_types_created_modified_deleted():
    objs = {"security_groups": {"group_id": "sg-new", "name": "n", "vpc_id": "vpc-1", "tags": {}, "rules": []},
            "ec2_instances": {"instance_id": "i-new", "state": "running", "public_ip": None, "subnet_id": "subnet-1", "security_group_ids": [], "iam_role": None, "tags": {}},
            "iam_roles": {"role_name": "NewRole", "role_arn": "arn", "trust_policy": {}, "attached_policies": [], "inline_policies": []},
            "iam_policies": {"policy_name": "P", "arn": "arn:aws:iam::1:policy/P", "default_version_id": "v1", "document": {"Statement": []}},
            "s3_buckets": {"bucket_name": "newb", "tags": {}, "public_access_block": None, "policy": None, "policy_is_public": False, "acl_is_public": False, "is_public": False},
            "vpcs": {"vpc_id": "vpc-new", "cidr": "10.1.0.0/16", "tags": {}},
            "subnets": {"subnet_id": "subnet-new", "vpc_id": "vpc-1", "map_public_ip_on_launch": False, "has_internet_route": False, "tags": {}},
            "route_tables": {"route_table_id": "rtb-new", "vpc_id": "vpc-1", "routes": [], "associations": [], "tags": {}},
            "network_interfaces": {"network_interface_id": "eni-new", "public_ip": None, "security_groups": [], "status": "in-use"}}
    kinds = {k: t for t, (k, _) in TYPES.items()}
    def add(w):
        for k, o in objs.items():
            w["resources"][k].append(copy.deepcopy(o))
    b, a = pair(add)
    ch = diff_snapshots(b, a)
    assert sorted(c["resource_type"] for c in ch if c["action"] == "created") == sorted(TYPES)      # all 9 types detected as created
    # deletion is the mirror image
    assert sorted(c["resource_type"] for c in diff_snapshots(a, b) if c["action"] == "deleted") == sorted(TYPES)
    assert all(c["previous"] is None and c["new"] for c in ch) and all(c["detection_source"] == "snapshot_diff" for c in ch)


def test_modifications_carry_previous_and_new_config():
    def mut(a):
        apply_s1(a); apply_s1(a, port=8080); apply_s2(a); apply_s3(a)
        a["resources"]["ec2_instances"][0].update(state="stopped", public_ip=None)
        a["resources"]["subnets"][0]["map_public_ip_on_launch"] = False
    b, a = pair(mut)
    ch = diff_snapshots(b, a)
    sg = by(ch, "security_group", "sg-web")[0]
    assert sg["action"] == "modified" and len(sg["aspects"]) == 2 and sg["previous"]["rules"] != sg["new"]["rules"]
    assert {x["kind"] for x in by(ch, "iam_role")[0]["aspects"]} == {"iam_inline_policy_put"}
    assert {x["kind"] for x in by(ch, "s3_bucket", "customer-data")[0]["aspects"]} >= {"s3_pab", "s3_policy_set"}
    kinds = {x["kind"] for x in by(ch, "ec2_instance")[0]["aspects"]}
    assert kinds == {"instance_state_changed", "instance_public_ip_changed"}
    assert by(ch, "subnet")[0]["aspects"][0]["kind"] == "subnet_public_ip_default"


def test_removed_rule_and_policy_are_reported_too():
    b = lab_world(); apply_s1(b); apply_s2(b)
    a = copy.deepcopy(b); a["resources"]["security_groups"][0]["rules"] = a["resources"]["security_groups"][0]["rules"][:1]
    a["resources"]["iam_roles"][0]["inline_policies"] = a["resources"]["iam_roles"][0]["inline_policies"][:1]
    kinds = {x["kind"] for c in diff_snapshots(b, a) for x in c["aspects"]}
    assert {"sg_rule_removed", "iam_inline_policy_deleted"} <= kinds


def test_route_table_change_and_unknown_attribute_change_not_dropped():
    def mut(a):
        a["resources"]["route_tables"].append({"route_table_id": "rtb-1", "vpc_id": "vpc-1", "routes": [], "associations": [], "tags": {}})
    b, a = pair(mut)
    b2 = copy.deepcopy(a); a2 = copy.deepcopy(a)
    a2["resources"]["route_tables"][0]["routes"].append({"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-1", "state": "active"})
    a2["resources"]["vpcs"][0]["tags"] = {"x": "y"}
    ch = diff_snapshots(b2, a2)
    assert by(ch, "route_table")[0]["aspects"][0]["kind"] == "route_added"
    assert by(ch, "vpc")[0]["aspects"][0]["kind"] == "attributes_changed"      # unknown change type still reported


def test_real_part1_snapshot_diff():
    p1 = json.loads(Path(latest_part1_snapshot_file(PART1_DIR)).read_text(encoding="utf-8"))
    b = adapt_part1_snapshot(p1); a = copy.deepcopy(b); a["snapshot_id"] = "later"
    assert diff_snapshots(b, a) == []
    sg = a["resources"]["security_groups"][-1]
    sg["rules"].append({"direction": "ingress", "protocol": "tcp", "from_port": 8080, "to_port": 8080, "cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [], "source_security_groups": [], "open_to_internet": True})
    ch = diff_snapshots(b, a)
    assert len(ch) == 1 and ch[0]["resource_id"] == sg["group_id"] and ch[0]["aspects"][0]["cidr"] == "0.0.0.0/0"
    assert {"route_table", "network_interface", "iam_policy"} <= set(TYPES)          # real snapshot carries these types
    assert b["resources"]["route_tables"] and b["resources"]["network_interfaces"]
