"""
python -m cci.cli check-access   read-only probe of every AWS API the platform uses (shows OK / DENIED)
python -m cci.cli collect        run Part 1's collector (+ enrichment) and print a summary (read-only)
"""
import argparse
import json
import sys

from .config import PART1_DIR, Settings, load_dotenv_file


def check_access(s):
    import boto3
    sess = boto3.Session(profile_name=s.read_profile, region_name=s.region)
    ident = sess.client("sts").get_caller_identity()
    print(f"Identity: {ident['Arn']}  (profile {s.read_profile}, region {s.region})")
    ec2, iam, s3, sqs = (sess.client(x) for x in ("ec2", "iam", "s3", "sqs"))
    probes = [
        ("ec2:DescribeInstances", lambda: ec2.describe_instances(MaxResults=5)),
        ("ec2:DescribeSecurityGroups", lambda: ec2.describe_security_groups(MaxResults=5)),
        ("ec2:DescribeVpcs", lambda: ec2.describe_vpcs()),
        ("ec2:DescribeSubnets", lambda: ec2.describe_subnets()),
        ("ec2:DescribeRouteTables", lambda: ec2.describe_route_tables()),
        ("ec2:DescribeNetworkInterfaces", lambda: ec2.describe_network_interfaces(MaxResults=5)),
        ("iam:ListRoles", lambda: iam.list_roles(MaxItems=5)),
        ("iam:ListPolicies (Local)", lambda: iam.list_policies(Scope="Local", MaxItems=5)),
        ("iam:ListInstanceProfiles (proxy for GetInstanceProfile)", lambda: iam.list_instance_profiles(MaxItems=5)),
        ("s3:ListAllMyBuckets", lambda: s3.list_buckets()),
    ]
    roles = iam.list_roles(MaxItems=50)["Roles"] if _ok(lambda: iam.list_roles(MaxItems=1)) else []
    user_roles = [r for r in roles if not r["Path"].startswith("/aws-service-role/")]
    if user_roles:
        n = user_roles[0]["RoleName"]
        probes += [("iam:ListRolePolicies", lambda: iam.list_role_policies(RoleName=n)),
                   ("iam:ListAttachedRolePolicies", lambda: iam.list_attached_role_policies(RoleName=n))]
    buckets = s3.list_buckets()["Buckets"] if _ok(lambda: s3.list_buckets()) else []
    if buckets:
        b = buckets[0]["Name"]
        probes += [("s3:GetBucketAcl", lambda: s3.get_bucket_acl(Bucket=b)),
                   ("s3:GetBucketPolicyStatus", lambda: s3.get_bucket_policy_status(Bucket=b))]
    if s.sqs_queue_url:
        probes.append(("sqs:GetQueueAttributes", lambda: sqs.get_queue_attributes(QueueUrl=s.sqs_queue_url)))
    bad = 0
    for name, fn in probes:
        try:
            fn(); print(f"  OK       {name}")
        except Exception as e:
            code = (getattr(e, "response", {}) or {}).get("Error", {}).get("Code", type(e).__name__)
            if code in ("NoSuchEntity", "NoSuchTagSet", "NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration"):
                print(f"  OK       {name} ({code}: nothing configured)")
            else:
                bad += 1; print(f"  DENIED   {name}: {code}")
    print("All probes passed." if not bad else f"{bad} probe(s) failed: the platform will report them in data_gaps.")
    return 1 if bad else 0


def _ok(fn):
    try:
        fn(); return True
    except Exception:
        return False


def main():
    load_dotenv_file()
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["check-access", "collect"])
    a = ap.parse_args(); s = Settings()
    if a.cmd == "check-access":
        sys.exit(check_access(s))
    from .snapshot.provider import AwsSnapshotProvider
    snap = AwsSnapshotProvider(s, PART1_DIR).take_snapshot()
    print(json.dumps({"snapshot_id": snap["snapshot_id"], "account_id": snap["account_id"],
                      "counts": {k: len(v) for k, v in snap["resources"].items()}, "data_gaps": snap["data_gaps"]}, indent=2))


if __name__ == "__main__":
    main()
