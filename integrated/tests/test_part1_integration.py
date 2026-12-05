"""Part 1 stays untouched and its REAL output (collected from the owner's AWS account earlier) is consumed correctly."""
import hashlib
import json
import sqlite3
from pathlib import Path

from cci.config import PART1_DIR
from cci.graph.attack_paths import find_attack_paths
from cci.graph.builder import build_graph
from cci.snapshot.adapter import adapt_part1_snapshot
from cci.snapshot.provider import FileSnapshotProvider, latest_part1_snapshot_file

# SHA-256 of the ORIGINAL Part 1 files as uploaded
HASHES = {
    "src/discovery/aws_collector.py": "537168194eecf9ef1c233e140d269e9cf45897af689300939221a3b9cb5636eb",
    "src/discovery/validate_snapshot.py": "27353cc5f5f3f1eee56cd5b694147c75004b5c338a3b081e6fde6e447f07a202",
    "contracts/snapshot.schema.json": "1a49643825e02cc9ca22db30e2bdc4add93cdd07f9b4e8e3fffc18bf86d8698b",
}


def test_part1_files_unchanged():
    for rel, h in HASHES.items():
        assert hashlib.sha256((PART1_DIR / rel).read_bytes()).hexdigest() == h, rel


def real_snapshot():
    f = latest_part1_snapshot_file(PART1_DIR)
    assert f, "no real Part 1 snapshot found"
    return json.loads(Path(f).read_text(encoding="utf-8"))


def test_real_part1_snapshot_adapts_and_builds_graph():
    p1 = real_snapshot()
    assert p1["account_id"] == "774888247758"            # real account data, not the mock
    snap = adapt_part1_snapshot(p1)                       # no enrichment: offline
    r = snap["resources"]
    assert len(r["ec2_instances"]) == 1 and len(r["security_groups"]) == 2
    assert all(not x["role_name"].startswith("AWSServiceRole") for x in r["iam_roles"])   # service-linked skipped
    assert any(s["has_internet_route"] for s in r["subnets"])            # default VPC main RT -> IGW
    g = build_graph(snap)
    assert find_attack_paths(g) == []                                     # real baseline: nothing exposed
    inst = g.nodes["ec2:" + r["ec2_instances"][0]["instance_id"]]
    assert inst["internet_routable"] is False                             # no public IP in the real account


def test_adapter_reports_gaps_instead_of_hiding_them():
    p1 = real_snapshot()
    p1["resources"]["s3_buckets"] = [{"bucket_name": "b1", "creation_date": None}]
    p1["resources"]["ec2_instances"][0]["iam_instance_profile"] = "arn:aws:iam::1:instance-profile/x"
    snap = adapt_part1_snapshot(p1)
    text = " ".join(snap["data_gaps"])
    assert "S3 details not collected" in text and "instance profile" in text
    assert snap["resources"]["s3_buckets"][0]["error"] == "NotEnriched"


def test_enrichment_with_fake_clients_builds_lab_path():
    """Fake boto3 clients (NOT real AWS): proves enrichment output feeds the graph through the adapter."""
    from cci.snapshot.enrich import collect_enrichment
    p1 = real_snapshot()
    r = p1["resources"]
    r["ec2_instances"][0].update(public_ip="203.0.113.5", iam_instance_profile="arn:aws:iam::1:instance-profile/AppProf")
    r["security_groups"][1]["ingress_rules"].append({"protocol": "tcp", "from_port": 22, "to_port": 22,
                                                     "cidr": "0.0.0.0/0", "source_group_id": None})
    r["iam_roles"].append({"role_name": "AppRole", "arn": "arn:aws:iam::1:role/AppRole", "path": "/", "role_id": "x",
                           "assume_role_policy_document": {}})
    r["s3_buckets"] = [{"bucket_name": "customer-data", "creation_date": None}]

    class Iam:
        def get_instance_profile(self, InstanceProfileName):
            return {"InstanceProfile": {"Roles": [{"RoleName": "AppRole"}]}}
        def list_role_policies(self, RoleName):
            return {"PolicyNames": ["Read"] if RoleName == "AppRole" else []}
        def get_role_policy(self, RoleName, PolicyName):
            return {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                       "Resource": "arn:aws:s3:::customer-data/*"}]}}
        def get_policy(self, PolicyArn): return {"Policy": {"DefaultVersionId": "v1"}}
        def get_policy_version(self, PolicyArn, VersionId): return {"PolicyVersion": {"Document": {"Statement": []}}}

    class S3:
        def get_bucket_tagging(self, Bucket): return {"TagSet": [{"Key": "data", "Value": "sensitive"}]}
        def get_public_access_block(self, Bucket): return {"PublicAccessBlockConfiguration": {k: True for k in (
            "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}}
        def get_bucket_policy(self, Bucket):
            from botocore.exceptions import ClientError
            raise ClientError({"Error": {"Code": "NoSuchBucketPolicy"}}, "GetBucketPolicy")
        get_bucket_policy_status = get_bucket_policy
        def get_bucket_acl(self, Bucket): return {"Grants": []}

    class Sess:
        def client(self, n): return {"iam": Iam(), "s3": S3()}[n]

    snap = adapt_part1_snapshot(p1, collect_enrichment(Sess(), p1))
    paths = find_attack_paths(build_graph(snap))
    assert len(paths) == 1 and paths[0]["nodes"][-1] == "bucket:customer-data"
    assert paths[0]["sensitivity"] == "high"


def test_part1_events_db_is_consumed(orch, tmp_path):
    """Part 1 stored a flat test event (RunInstances, no details): consumed and RECORDED as an informational change."""
    res = orch.consume_part1_events(PART1_DIR / "data" / "events.db")
    assert res["count"] == 1 and res["results"][0]["status"] == "processed"
    rows, total = orch.store.list_changes()
    assert total == 1 and rows[0]["severity"] == "INFORMATIONAL" and rows[0]["incident_id"] is None
    # idempotent
    assert orch.consume_part1_events(PART1_DIR / "data" / "events.db")["results"][0]["status"] == "duplicate"


def test_part1_events_db_with_full_eventbridge_event(orch, tmp_path):
    from cci.mock import apply_s1, event_s1
    db = tmp_path / "events.db"
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE events(event_id TEXT PRIMARY KEY,event_name TEXT,event_source TEXT,event_data TEXT NOT NULL,received_at TEXT NOT NULL)")
    ev = event_s1(); ev["event_id"] = "p1-1"
    c.execute("INSERT INTO events VALUES('p1-1','x','aws.ec2',?, '2026-12-01')", (json.dumps(ev),)); c.commit(); c.close()
    apply_s1(orch.provider.world)
    res = orch.consume_part1_events(db)
    assert res["results"][0]["status"] == "processed" and res["results"][0]["incident_id"]
