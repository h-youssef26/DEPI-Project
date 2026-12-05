"""Attack-path graph scenarios on ISOLATED in-memory fixtures (cci.mock.lab_world). No AWS, no SQS, no real database.
Each test recalculates the graph from a snapshot, exactly as GET /graph does for the latest snapshot."""
import copy

from cci.graph.attack_paths import find_attack_paths
from cci.graph.builder import build_graph
from cci.graph.diff import diff_graphs
from cci.mock import PUBLIC_POLICY, apply_s1, apply_s2, apply_s3, lab_world


def paths(world):
    return find_attack_paths(build_graph(world))


def res(world):
    return world["resources"]


def bucket(world, name):
    return next(b for b in res(world)["s3_buckets"] if b["bucket_name"] == name)


def ids(world):
    return {p["id"] for p in paths(world)}


def second_web(world, sg_id="sg-api", instance="i-api", open_port=None, role="AppRole"):
    """Add another instance (+ security group) next to the lab web server."""
    world["resources"]["security_groups"].append({"group_id": sg_id, "name": sg_id, "vpc_id": "vpc-1", "tags": {}, "rules": []})
    world["resources"]["ec2_instances"].append({"instance_id": instance, "name": instance, "state": "running", "public_ip": "203.0.113.20",
        "private_ip": "10.0.1.9", "subnet_id": "subnet-1", "vpc_id": "vpc-1", "security_group_ids": [sg_id], "iam_role": role, "tags": {}, "launch_time": None})
    if open_port:
        res(world)["security_groups"][-1]["rules"].append({"direction": "ingress", "protocol": "tcp", "from_port": open_port, "to_port": open_port,
            "cidrs": ["0.0.0.0/0"], "ipv6_cidrs": [], "source_security_groups": [], "open_to_internet": True})


# 1 ------------------------------------------------------------------------------------------------
def test_01_normal_environment_has_no_attack_path():
    g = build_graph(lab_world())
    assert {"internet", "ec2:i-web", "role:AppRole", "bucket:customer-data", "bucket:public-assets", "sg:sg-web"} <= set(g.nodes)
    assert not [e for e in g.edges.values() if e["src"] == "internet"]          # nothing is exposed
    assert find_attack_paths(g) == []


# 2 ------------------------------------------------------------------------------------------------
def test_02_public_ec2_meeting_all_conditions_gives_a_path():
    w = lab_world(); apply_s1(w)
    p = paths(w)
    assert len(p) == 1 and p[0]["nodes"] == ["internet", "sg:sg-web", "ec2:i-web", "role:AppRole", "bucket:customer-data"]
    assert p[0]["score_inputs"]["exposure_kind"] == "admin_port" and p[0]["path_score"] >= 70


# 3 ------------------------------------------------------------------------------------------------
def test_03_ec2_without_a_valid_public_entry_has_no_path():
    for mutate in (lambda w: res(w)["ec2_instances"][0].update(public_ip=None),                      # no public IP
                   lambda w: res(w)["subnets"][0].update(has_internet_route=False),                  # no route to an IGW
                   lambda w: res(w)["ec2_instances"][0].update(state="stopped")):                    # not running
        w = lab_world(); apply_s1(w); mutate(w)
        g = build_graph(w)
        assert find_attack_paths(g) == []
        assert ("sg:sg-web", "ec2:i-web", "attached") not in g.edges                                 # not internet-routable
    w = lab_world(); second_web(w, open_port=443)                                                    # open SG that is NOT attached to the web server
    assert ids(w) == {"internet > sg:sg-api > ec2:i-api > role:AppRole > bucket:customer-data"}      # only the instance that uses it


def test_03b_security_group_attachment_alone_is_not_an_attack_path():
    w = lab_world()
    g = build_graph(w)
    assert ("sg:sg-web", "ec2:i-web", "attached") in g.edges and find_attack_paths(g) == []


# 4 ------------------------------------------------------------------------------------------------
def test_04_instance_role_association_is_an_edge():
    g = build_graph(lab_world())
    assert ("ec2:i-web", "role:AppRole", "runs_as") in g.edges
    w = lab_world(); res(w)["ec2_instances"][0]["iam_role"] = "GhostRole"
    g = build_graph(w)
    assert not [e for e in g.edges.values() if e["type"] == "runs_as"] and any("GhostRole" in x for x in g.warnings)


# 5 ------------------------------------------------------------------------------------------------
def test_05_role_s3_permissions_levels():
    def role_with(actions, resource="*", effect="Allow"):
        w = lab_world(); apply_s1(w)
        res(w)["iam_roles"][0]["inline_policies"] = [{"policy_name": "P", "document": {"Version": "2012-10-17",
            "Statement": [{"Effect": effect, "Action": actions, "Resource": resource}]}}]
        return paths(w)
    assert [p["access_levels"] for p in role_with(["s3:GetObject"])] == [["read"]] * 2                      # both buckets (Resource "*")
    assert all("write" in p["access_levels"] for p in role_with(["s3:PutObject"]))
    assert all({"read", "write"} <= set(p["access_levels"]) for p in role_with("s3:*"))
    assert role_with(["ec2:DescribeInstances"]) == []                                                       # not S3
    assert role_with(["s3:*"], effect="Deny") == []
    narrow = role_with(["s3:GetObject"], resource=["arn:aws:s3:::customer-data/*"])
    assert [p["target"] for p in narrow] == ["bucket:customer-data"]
    assert narrow[0]["score_inputs"]["grant_covers_all_buckets"] is False


# 6 ------------------------------------------------------------------------------------------------
def test_06_public_bucket_gives_internet_to_s3_path():
    w = lab_world(); apply_s3(w)
    p = paths(w)
    assert [x["nodes"] for x in p] == [["internet", "bucket:customer-data"]] and p[0]["score_inputs"]["exposure_kind"] == "public_bucket"


# 7 ------------------------------------------------------------------------------------------------
def test_07_block_public_access_neutralises_a_public_bucket():
    w = lab_world(); apply_s3(w)
    bucket(w, "customer-data")["public_access_block"] = {k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    g = build_graph(w)
    assert find_attack_paths(g) == [] and g.nodes["bucket:customer-data"]["public_but_blocked"] is True
    # ACL path: neutralised only by IgnorePublicAcls
    w = lab_world(); b = bucket(w, "customer-data"); b.update(acl_is_public=True, is_public=True, public_access_block={"IgnorePublicAcls": False, "RestrictPublicBuckets": True})
    assert ids(w) == {"internet > bucket:customer-data"}
    b["public_access_block"] = {"IgnorePublicAcls": True}
    assert ids(w) == set()


# 8 ------------------------------------------------------------------------------------------------
def test_08_valid_multi_resource_attack_path_with_score_breakdown():
    w = lab_world(); apply_s1(w); apply_s2(w)
    top = paths(w)[0]
    assert top["nodes"][0] == "internet" and top["nodes"][-1].startswith("bucket:") and len(top["nodes"]) == 5
    assert set(top["score_breakdown"]) == {"exposure", "privilege", "data_sensitivity", "environment"} and top["path_score"] == sum(top["score_breakdown"].values())
    assert top["fix_candidates"] and top["fix_candidates"][0]["breaks_paths"] >= 1


# 9 ------------------------------------------------------------------------------------------------
def test_09_remediation_removes_the_path_from_the_current_graph():
    w = lab_world(); apply_s1(w); apply_s3(w)
    before = build_graph(copy.deepcopy(w)); assert len(find_attack_paths(before)) == 2
    sg = res(w)["security_groups"][0]; sg["rules"] = [r for r in sg["rules"] if not (r["direction"] == "ingress" and r["open_to_internet"])]
    bucket(w, "customer-data")["public_access_block"] = {k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    after = build_graph(w)
    assert find_attack_paths(after) == []                                        # nothing carried over from the old state
    d = diff_graphs(before, after)
    assert len(d["removed_attack_paths"]) == 2 and d["new_attack_paths"] == [] and d["paths_after"] == 0


# 10 -----------------------------------------------------------------------------------------------
def test_10_resource_configuration_change_updates_edges_and_scores():
    w = lab_world(); apply_s1(w)
    before = build_graph(copy.deepcopy(w)); s0 = find_attack_paths(before)[0]["path_score"]
    apply_s2(w)                                                                  # role gets s3:* on *
    after = build_graph(w)
    d = diff_graphs(before, after)
    assert d["access_changes"] and d["access_changes"][0]["kind"] == "widened" and len(find_attack_paths(after)) == 2   # now also public-assets
    assert find_attack_paths(after)[0]["path_score"] >= s0


# 11 -----------------------------------------------------------------------------------------------
def test_11_multiple_simultaneous_attack_paths():
    w = lab_world(); apply_s1(w); second_web(w, open_port=443); apply_s3(w)
    p = paths(w)
    assert len(p) == 3 and len({x["id"] for x in p}) == 3
    assert {x["nodes"][-1] for x in p} == {"bucket:customer-data"} and any(x["nodes"] == ["internet", "bucket:customer-data"] for x in p)
    shared = [f for x in p for f in x["fix_candidates"] if f["action"] == "remove_role_s3_access"]
    assert shared and max(f["breaks_paths"] for f in shared) == 2               # one role fix cuts both instance paths


# 12 -----------------------------------------------------------------------------------------------
def test_12_removed_or_terminated_resources_disappear():
    w = lab_world(); apply_s1(w); apply_s3(w)
    res(w)["ec2_instances"][0]["state"] = "terminated"
    g = build_graph(w)
    assert "ec2:i-web" not in g.nodes and ids(w) == {"internet > bucket:customer-data"}
    res(w)["ec2_instances"] = []; res(w)["s3_buckets"] = [b for b in res(w)["s3_buckets"] if b["bucket_name"] != "customer-data"]
    g = build_graph(w)
    assert "bucket:customer-data" not in g.nodes and "ec2:i-web" not in g.nodes and find_attack_paths(g) == []


# --- end to end through the API: only the LATEST snapshot drives /graph ---------------------------------
def test_api_graph_follows_the_latest_snapshot(client):
    h = client.h
    assert client.get("/graph", headers=h).get_json()["paths"] == []
    apply_s1(client.prov.world); client.post("/snapshots/collect", headers=h)
    g = client.get("/graph", headers=h).get_json()
    assert len(g["paths"]) == 1 and any(e["data"].get("on_attack_path") for e in g["elements"]["edges"])
    sg = res(client.prov.world)["security_groups"][0]; sg["rules"] = [r for r in sg["rules"] if not r["open_to_internet"] or r["direction"] != "ingress"]
    client.post("/snapshots/collect", headers=h)
    g = client.get("/graph", headers=h).get_json()
    assert g["paths"] == [] and not any(e["data"].get("on_attack_path") for e in g["elements"]["edges"])
