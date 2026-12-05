"""
Mock AWS world + scenario helpers (S1/S2/S3 from the design). MOCK DATA ONLY: used by tests and the
optional /demo endpoints. It is never proof of real-AWS behaviour.
"""
import copy
import json
import uuid

BUCKET_ARN = "arn:aws:s3:::customer-data"


def lab_world():
    """Safe baseline: web server with NO world ingress, role that can read a sensitive bucket."""
    return {
        "schema_version": "1.0", "snapshot_id": "mock-base", "taken_at": "2026-12-01T00:00:00+00:00",
        "account_id": "000000000000", "region": "eu-north-1", "source": "mock", "data_gaps": [],
        "resources": {
            "route_tables": [], "network_interfaces": [], "iam_policies": [],
            "vpcs": [{"vpc_id": "vpc-1", "cidr": "10.0.0.0/16", "tags": {}}],
            "subnets": [{"subnet_id": "subnet-1", "vpc_id": "vpc-1", "cidr": "10.0.1.0/24",
                         "map_public_ip_on_launch": True, "tags": {}, "has_internet_route": True}],
            "security_groups": [{"group_id": "sg-web", "name": "sg-web", "vpc_id": "vpc-1", "tags": {},
                                 "rules": [{"direction": "egress", "protocol": "-1", "from_port": None,
                                            "to_port": None, "cidrs": ["0.0.0.0/0"], "ipv6_cidrs": [],
                                            "source_security_groups": [], "open_to_internet": True}]}],
            "ec2_instances": [{"instance_id": "i-web", "name": "web", "state": "running",
                               "public_ip": "203.0.113.10", "private_ip": "10.0.1.5", "subnet_id": "subnet-1",
                               "vpc_id": "vpc-1", "security_group_ids": ["sg-web"], "iam_role": "AppRole",
                               "tags": {"Name": "web", "Environment": "prod"}, "launch_time": None}],
            "iam_roles": [{"role_name": "AppRole", "role_arn": "arn:aws:iam::000000000000:role/AppRole",
                           "trust_policy": {}, "attached_policies": [],
                           "inline_policies": [{"policy_name": "ReadCustomerData", "document": {
                               "Version": "2012-10-17", "Statement": [{
                                   "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                                   "Resource": [BUCKET_ARN, BUCKET_ARN + "/*"]}]}}]}],
            "s3_buckets": [
                {"bucket_name": "customer-data", "tags": {"data": "sensitive", "env": "prod"},
                 "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                         "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                 "policy": None, "policy_is_public": False, "acl_is_public": False, "is_public": False},
                {"bucket_name": "public-assets", "tags": {"data": "public", "env": "prod"},
                 "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                         "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                 "policy": None, "policy_is_public": False, "acl_is_public": False, "is_public": False}]}}


# ---- scenario mutations (what the "careless operator" does) ----
def apply_s1(world, sg="sg-web", port=22, cidr="0.0.0.0/0"):
    for g in world["resources"]["security_groups"]:
        if g["group_id"] == sg:
            g["rules"].append({"direction": "ingress", "protocol": "tcp", "from_port": port, "to_port": port,
                               "cidrs": [cidr], "ipv6_cidrs": [], "source_security_groups": [],
                               "open_to_internet": cidr in ("0.0.0.0/0", "::/0")})


def apply_s2(world, role="AppRole", name="TooBroad", action="s3:*"):
    for r in world["resources"]["iam_roles"]:
        if r["role_name"] == role:
            r["inline_policies"].append({"policy_name": name, "document": {
                "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}})


PUBLIC_POLICY = {"Version": "2012-10-17", "Statement": [{
    "Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
    "Resource": BUCKET_ARN + "/*"}]}


def apply_s3(world, bucket="customer-data"):
    for b in world["resources"]["s3_buckets"]:
        if b["bucket_name"] == bucket:
            b["public_access_block"] = None
            b["policy"] = copy.deepcopy(PUBLIC_POLICY)
            b["policy_is_public"] = True
            b["is_public"] = True


# ---- matching raw CloudTrail events (EventBridge-wrapped, real field names) ----
def eventbridge(event_name, params, actor="mallory", time="2026-12-01T10:35:12Z", source="aws.ec2",
                event_id=None, error_code=None):
    detail = {"eventID": event_id or str(uuid.uuid4()), "eventTime": time, "eventName": event_name,
              "eventSource": source.replace("aws.", "") + ".amazonaws.com", "awsRegion": "eu-north-1",
              "sourceIPAddress": "198.51.100.7", "requestParameters": params,
              "userIdentity": {"type": "IAMUser", "userName": actor,
                               "arn": f"arn:aws:iam::000000000000:user/{actor}"}}
    if error_code:
        detail["errorCode"] = error_code
    return {"version": "0", "id": str(uuid.uuid4()), "detail-type": "AWS API Call via CloudTrail",
            "source": source, "region": "eu-north-1", "time": time, "detail": detail}


def event_s1(**kw):
    p = {"groupId": kw.pop("sg", "sg-web"), "ipPermissions": {"items": [{
        "ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "groups": {}, "ipv6Ranges": {}, "prefixListIds": {},
        "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
    return eventbridge("AuthorizeSecurityGroupIngress", p, source="aws.ec2", **kw)


def event_s2(role="AppRole", name="TooBroad", **kw):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    return eventbridge("PutRolePolicy", {"roleName": role, "policyName": name, "policyDocument": json.dumps(doc)},
                       source="aws.iam", **kw)


def event_s3_pab(bucket="customer-data", **kw):
    return eventbridge("DeleteBucketPublicAccessBlock", {"bucketName": bucket, "Host": f"{bucket}.s3.amazonaws.com"},
                       source="aws.s3", **kw)


def event_s3_policy(bucket="customer-data", **kw):
    return eventbridge("PutBucketPolicy", {"bucketName": bucket, "bucketPolicy": copy.deepcopy(PUBLIC_POLICY)},
                       source="aws.s3", **kw)
