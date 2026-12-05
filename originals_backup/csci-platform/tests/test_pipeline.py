"""Run:  python -m unittest discover -s tests -v   (no AWS, no extra packages)"""
import copy
import json
import unittest
from pathlib import Path

import tempfile
from src.analyze import analyze, load_events
from src.detection.classifier import classify_event
from src.detection.normalizer import normalize, normalize_many
from src.graph.attack_paths import find_attack_paths
from src.graph.builder import build_graph

ROOT = Path(__file__).resolve().parent.parent
load = lambda n: json.loads((ROOT / "samples" / n).read_text())
BASE, S1, S2, S3 = (load(f"sample-snapshot-{n}.json") for n in ("baseline", "after-s1", "after-s2", "after-s3"))
RAW = load("events/raw_events_s1_s2_s3.json")
CUSTOMER = "bucket:csci-customer-data-123456789012"
ASSETS = "bucket:csci-app-assets-123456789012"


def classify(name, params, **extra):
    return classify_event({"event_name": name, "request_parameters": params, **extra})


class ClassifierTests(unittest.TestCase):
    def test_original_sample_event_still_works(self):
        ev = json.loads((ROOT / "src/detection/sample_events.json").read_text())[0]
        r = classify_event(ev)
        self.assertEqual((r["change_type"], r["severity"]), ("SG_ADMIN_PORT_OPEN", "HIGH"))

    def test_detection_team_sample_events(self):          # the 3 events from the Part 2 owner's sample file
        events = json.loads((ROOT / "src/detection/sample_events.json").read_text())
        self.assertEqual([classify_event(e)["change_type"] for e in events],
                         ["SG_ADMIN_PORT_OPEN", "IAM_ADMIN_PRIVILEGES_GRANTED", "S3_BUCKET_PUBLIC_ACCESS"])

    def test_real_cloudtrail_sg_shape_does_not_crash(self):
        r = classify("AuthorizeSecurityGroupIngress", {"groupId": "sg-1", "ipPermissions": {"items": [
            {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}})
        self.assertEqual(r["change_type"], "SG_ADMIN_PORT_OPEN")

    def test_ipv6_and_all_traffic(self):
        r = classify("AuthorizeSecurityGroupIngress", {"ipPermissions": {"items": [
            {"ipProtocol": "tcp", "fromPort": 3389, "toPort": 3389, "ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]}}]}})
        self.assertEqual(r["change_type"], "SG_ADMIN_PORT_OPEN")
        r = classify("AuthorizeSecurityGroupIngress", {"ipPermissions": {"items": [
            {"ipProtocol": "-1", "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}})
        self.assertEqual(r["change_type"], "SG_ADMIN_PORT_OPEN")

    def test_sg_not_flagged(self):
        for cidr, port in (("10.0.0.0/8", 22), ("0.0.0.0/0", 443)):
            r = classify("AuthorizeSecurityGroupIngress", {"ipPermissions": {"items": [
                {"ipProtocol": "tcp", "fromPort": port, "toPort": port, "ipRanges": {"items": [{"cidrIp": cidr}]}}]}})
            self.assertEqual(r["change_type"], "BENIGN", (cidr, port))

    def test_iam_levels(self):
        doc = lambda a, r="*": json.dumps({"Statement": [{"Effect": "Allow", "Action": a, "Resource": r}]}, separators=(",", ":"))
        full = classify("PutRolePolicy", {"policyDocument": doc("*")})
        self.assertEqual((full["change_type"], full["severity"]), ("IAM_ADMIN_PRIVILEGES_GRANTED", "CRITICAL"))
        s2 = classify("PutRolePolicy", {"policyDocument": doc("s3:*")})            # scenario S2
        self.assertEqual((s2["change_type"], s2["severity"]), ("IAM_ADMIN_PRIVILEGES_GRANTED", "HIGH"))
        ok = classify("PutRolePolicy", {"policyDocument": doc("s3:GetObject", "arn:aws:s3:::b/*")})
        self.assertEqual(ok["change_type"], "BENIGN")
        adm = classify("AttachRolePolicy", {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
        self.assertEqual(adm["severity"], "CRITICAL")

    def test_s3_variants(self):
        for name, params in (
            ("DeleteBucketPublicAccessBlock", {"bucketName": "b"}),
            ("DeletePublicAccessBlock", {"bucketName": "b"}),
            ("PutBucketPublicAccessBlock", {"PublicAccessBlockConfiguration": {"BlockPublicPolicy": False}}),
            ("PutBucketAcl", {"AccessControlPolicy": {"Grant": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]}}),
            ("PutBucketAcl", {"x-amz-acl": "public-read"}),
            ("PutBucketPolicy", {"bucketPolicy": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}}),
            ("PutBucketPolicy", {"bucketPolicy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}}]}}),
        ):
            self.assertEqual(classify(name, params)["change_type"], "S3_BUCKET_PUBLIC_ACCESS", name)
        safe = classify("PutBucketPolicy", {"bucketPolicy": {"Statement": [
            {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:role/x"}}]}})
        self.assertEqual(safe["change_type"], "BENIGN")

    def test_risky_managed_policies(self):
        arn = lambda n: f"arn:aws:iam::aws:policy/{n}"
        expect = {"AdministratorAccess": "CRITICAL", "PowerUserAccess": "HIGH", "IAMFullAccess": "HIGH",
                  "AmazonS3FullAccess": "HIGH"}
        for name, sev in expect.items():
            r = classify("AttachRolePolicy", {"roleName": "r", "policyArn": arn(name)})
            self.assertEqual((r["change_type"], r["severity"]), ("IAM_ADMIN_PRIVILEGES_GRANTED", sev), name)
        self.assertEqual(classify("AttachRolePolicy", {"policyArn": arn("ReadOnlyAccess")})["change_type"], "BENIGN")

    def test_customer_managed_policy_with_a_risky_name_is_not_flagged(self):
        r = classify("AttachRolePolicy", {"policyArn": "arn:aws:iam::123456789012:policy/AdministratorAccess"})
        self.assertEqual(r["change_type"], "BENIGN")

    def test_public_service_port_is_benign_but_explained(self):
        r = classify("AuthorizeSecurityGroupIngress", {"groupId": "sg-1", "ipPermissions": {"items": [
            {"ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}},
            resource={"id": "sg-1"})
        self.assertEqual(r["change_type"], "BENIGN")
        self.assertIn("public-service", r["reason"])

    def test_failed_call_is_marked_not_applied(self):
        r = classify("DeleteBucketPublicAccessBlock", {"bucketName": "b"}, error_code="AccessDenied")
        self.assertEqual(r["change_type"], "S3_BUCKET_PUBLIC_ACCESS")
        self.assertFalse(r["applied"])


class NormalizerTests(unittest.TestCase):
    def test_resource_ids(self):
        evs, skipped = normalize_many(RAW)
        self.assertEqual(skipped, 1)                                  # Config event skipped
        ids = {e["event_id"]: e["resource"] for e in evs}
        self.assertEqual(ids["s1"], {"type": "AWS::EC2::SecurityGroup", "id": "sg-0web"})
        self.assertEqual(ids["s2"], {"type": "AWS::IAM::Role", "id": "AppRole"})
        self.assertEqual(ids["s3a"]["id"], "csci-customer-data-123456789012")
        self.assertEqual(evs[0]["actor"]["name"], "ahmed")

    def test_sqs_wrapper_and_passthrough(self):
        sqs = {"Body": json.dumps(RAW[0]), "MessageId": "m1"}
        self.assertEqual(normalize(sqs)["event_name"], "AuthorizeSecurityGroupIngress")
        already = {"event_name": "X", "request_parameters": {}}
        self.assertIs(normalize(already), already)


class GraphTests(unittest.TestCase):
    def test_baseline_has_no_attack_path(self):
        self.assertEqual(find_attack_paths(build_graph(BASE)), [])

    def test_s1_creates_critical_path_to_customer_data(self):
        paths = find_attack_paths(build_graph(S1))
        self.assertEqual(len(paths), 1)
        p = paths[0]
        self.assertEqual(p["nodes"], ["internet", "sg:sg-0web", "ec2:i-0web", "role:AppRole", CUSTOMER])
        self.assertEqual((p["path_severity"], p["path_score"]), ("HIGH", 75))      # proposal Fig.1: S1 = HIGH
        self.assertEqual(p["score_breakdown"], {"exposure": 40, "privilege": 10, "data_sensitivity": 20, "environment": 5})

    def test_open_sg_without_route_or_public_ip_is_not_a_path(self):
        for mutate in (lambda s: s["resources"]["subnets"][0].update(has_internet_route=False),
                       lambda s: s["resources"]["ec2_instances"][0].update(public_ip=None),
                       lambda s: s["resources"]["ec2_instances"][0].update(state="stopped")):
            snap = copy.deepcopy(S1); mutate(snap)
            self.assertEqual(find_attack_paths(build_graph(snap)), [])

    def test_egress_rule_open_to_internet_is_ignored(self):
        self.assertEqual(find_attack_paths(build_graph(BASE)), [])   # baseline SG has only open egress

    def test_s3_wildcard_reaches_every_bucket(self):
        targets = {p["target"] for p in find_attack_paths(build_graph(S2))}
        self.assertEqual(targets, {CUSTOMER, ASSETS})

    def test_deny_statement_wins(self):
        snap = copy.deepcopy(S2)
        snap["resources"]["iam_roles"][0]["inline_policies"].append({"policy_name": "Deny", "document": {
            "Statement": [{"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::csci-customer-data-123456789012/*"}]}})
        targets = {p["target"] for p in find_attack_paths(build_graph(snap))}
        self.assertEqual(targets, {ASSETS})

    def test_public_bucket_is_direct_path(self):
        (p,) = find_attack_paths(build_graph(S3))
        self.assertEqual(p["nodes"], ["internet", CUSTOMER])
        self.assertEqual((p["path_severity"], p["path_score"]), ("HIGH", 75))

    def test_block_public_access_neutralises_public_policy_and_acl(self):
        pab = lambda **kw: {k: kw.get(k, False) for k in
                            ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
        def paths(mutate):
            snap = copy.deepcopy(S3); mutate(snap["resources"]["s3_buckets"][0])
            return find_attack_paths(build_graph(snap))
        # public policy: only RestrictPublicBuckets neutralises it (BlockPublicPolicy only blocks NEW policies)
        self.assertEqual(paths(lambda b: b.update(public_access_block=pab(RestrictPublicBuckets=True))), [])
        self.assertEqual(len(paths(lambda b: b.update(public_access_block=pab(BlockPublicPolicy=True)))), 1)
        # public ACL: only IgnorePublicAcls neutralises it
        acl = dict(policy_is_public=False, acl_is_public=True, is_public=True)
        self.assertEqual(paths(lambda b: b.update(acl, public_access_block=pab(IgnorePublicAcls=True))), [])
        self.assertEqual(len(paths(lambda b: b.update(acl, public_access_block=pab(RestrictPublicBuckets=True)))), 1)

    def test_enabling_block_public_access_removes_the_path(self):       # the "fix verified" case
        fixed = copy.deepcopy(S3)
        fixed["resources"]["s3_buckets"][0]["public_access_block"] = {
            k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
        r = analyze(S3, fixed)
        self.assertEqual((r["summary"]["new"], r["summary"]["removed"]), (0, 1))
        self.assertTrue(build_graph(fixed).nodes[CUSTOMER]["public_but_blocked"])

    def test_score_uses_proposal_bands_and_environment_tag(self):
        from src.graph.attack_paths import severity_for
        self.assertEqual([severity_for(x) for x in (95, 90, 89, 70, 69, 40, 39)],
                         ["CRITICAL", "CRITICAL", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "LOW"])
        prod = copy.deepcopy(S1); prod["resources"]["ec2_instances"][0]["tags"]["Environment"] = "prod"
        (p,) = find_attack_paths(build_graph(prod))
        self.assertEqual((p["score_breakdown"]["environment"], p["path_score"]), (10, 80))

    def test_smallest_fix_is_the_change_that_cuts_most_paths(self):
        (p,) = find_attack_paths(build_graph(S1))
        fix = p["fix_candidates"][0]
        self.assertEqual((fix["action"], fix["group_id"], fix["from_port"], fix["cidr"]),
                         ("revoke_sg_ingress", "sg-0web", 22, "0.0.0.0/0"))
        for p in find_attack_paths(build_graph(S2)):           # S2: both paths share the open SG rule
            self.assertEqual((p["fix_candidates"][0]["action"], p["fix_candidates"][0]["breaks_paths"]),
                             ("revoke_sg_ingress", 2))

    def test_graph_exports(self):
        cy = build_graph(S1).to_cytoscape()
        self.assertEqual(len(cy["nodes"]), 6)      # internet, sg, ec2, role, 2 buckets
        self.assertTrue(all("source" in e["data"] and "target" in e["data"] for e in cy["edges"]))

    def test_unreadable_role_gives_warning_not_crash(self):
        snap = copy.deepcopy(S1)
        snap["resources"]["iam_roles"][0] = {"role_name": "AppRole", "role_arn": "x", "error": "AccessDenied"}
        g = build_graph(snap)
        self.assertEqual(find_attack_paths(g), [])
        self.assertTrue(any("AppRole" in w for w in g.warnings))


class EndToEndTests(unittest.TestCase):
    def impact(self, report, event_id):
        return next(e for e in report["events"] if e["event_id"] == event_id)["impact"]

    def test_s1_baseline_to_after(self):
        r = analyze(BASE, S1, RAW)
        self.assertEqual((r["summary"]["new"], r["summary"]["worst_new_path_severity"]), (1, "HIGH"))
        self.assertEqual(r["exposure_changes"]["added"][0]["node"], "sg:sg-0web")
        self.assertIn("Created 1 new attack path", self.impact(r, "s1"))
        self.assertIn("newer than the 'after' snapshot", self.impact(r, "s2"))

    def test_s2_widens_access_and_adds_path(self):
        r = analyze(S1, S2, RAW)
        self.assertEqual((r["summary"]["new"], r["summary"]["changed"]), (1, 1))
        ch = r["changed_attack_paths"][0]
        self.assertEqual((ch["before"]["path_score"], ch["after"]["path_score"], ch["after"]["path_severity"]), (75, 95, "CRITICAL"))
        self.assertIn("Created 1 new attack path", self.impact(r, "s2"))
        self.assertIn("No new attack path", self.impact(r, "s1"))     # S1 was already in 'before'

    def test_s3_public_bucket(self):
        r = analyze(BASE, S3, RAW)
        self.assertIn("Created 1 new attack path", self.impact(r, "s3a"))
        self.assertIn("Created 1 new attack path", self.impact(r, "s3b"))

    def test_s2_alone_without_exposure_is_not_an_attack_path(self):
        before = copy.deepcopy(BASE)
        after = copy.deepcopy(BASE)
        after["taken_at"] = "2026-10-25T11:00:00+00:00"            # taken after the S2 event
        after["resources"]["iam_roles"][0]["inline_policies"] = copy.deepcopy(S2["resources"]["iam_roles"][0]["inline_policies"])
        r = analyze(before, after, RAW)
        self.assertEqual(r["summary"]["new"], 0)
        self.assertIn("Widened data access", self.impact(r, "s2"))

    def test_revert_removes_path(self):
        r = analyze(S1, BASE)
        self.assertEqual((r["summary"]["new"], r["summary"]["removed"]), (0, 1))

    def test_events_file_can_be_json_list_or_jsonl(self):
        with tempfile.TemporaryDirectory() as d:
            lst, jl = Path(d, "e.json"), Path(d, "e.jsonl")      # jsonl = what read_events.py --save writes
            lst.write_text(json.dumps(RAW))
            jl.write_text("\n".join(json.dumps(e) for e in RAW) + "\n")
            self.assertEqual(load_events(lst), load_events(jl))
            r = analyze(BASE, S1, load_events(jl))
            self.assertIn("Created 1 new attack path", self.impact(r, "s1"))

    def test_report_gives_machine_readable_fields_for_remediation(self):
        added = analyze(BASE, S1)["exposure_changes"]["added"][0]
        self.assertEqual({k: added[k] for k in ("resource_type", "group_id", "protocol", "from_port", "to_port", "cidr")},
                         {"resource_type": "security_group", "group_id": "sg-0web", "protocol": "tcp",
                          "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"})
        pub = analyze(BASE, S3)["exposure_changes"]["added"][0]
        self.assertEqual((pub["resource_type"], pub["bucket_name"]), ("s3_bucket", "csci-customer-data-123456789012"))
        acc = analyze(S1, S2)["access_changes"][0]
        self.assertEqual((acc["role_name"], acc["kind"]), ("AppRole", "widened"))
        self.assertIn("TooBroad", acc["policies_after"])
        self.assertNotIn("TooBroad", acc["policies_before"])

    def test_snapshot_time_without_timezone_does_not_crash(self):
        after = copy.deepcopy(S1); after["taken_at"] = "2026-10-25T11:00:00"        # no timezone
        r = analyze(BASE, after, RAW)
        self.assertIn("Created 1 new attack path", self.impact(r, "s1"))

    def test_report_is_json_serialisable(self):
        json.dumps(analyze(BASE, S1, RAW))


if __name__ == "__main__":
    unittest.main()
