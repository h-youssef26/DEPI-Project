
import json
import os
import uuid
from pathlib import Path
from datetime import datetime, timezone

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError
)


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[2]
SNAPSHOTS_DIR = PROJECT_ROOT / "data" / "snapshots"
DATABASE_PATH = PROJECT_ROOT / "data" / "events.db"

# AWS settings
AWS_REGION = os.getenv("AWS_REGION", "eu-north-1")
AWS_PROFILE = os.getenv("AWS_PROFILE")
SQS_QUEUE_URL = "https://sqs.eu-north-1.amazonaws.com/774888247758/cci-events-queue"

def initialize_database():
    """Create the SQLite database and events table."""

    import sqlite3

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            event_name TEXT,
            event_source TEXT,
            event_data TEXT NOT NULL,
            received_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()

    print("Events database initialized successfully.")

def store_event(event):
    """Store an event in the SQLite database."""

    import sqlite3

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("""
            INSERT INTO events (
                event_id,
                event_name,
                event_source,
                event_data,
                received_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            event["event_id"],
            event.get("eventName"),
            event.get("source"),
            json.dumps(event),
            datetime.now(timezone.utc).isoformat()
        ))

        connection.commit()
        print(f"Event stored successfully: {event['event_id']}")
        return True

    except sqlite3.IntegrityError:
        print(f"Duplicate event ignored: {event['event_id']}")
        return False

    finally:
        connection.close()

def create_aws_session():
    """Create a Boto3 session using the configured AWS profile."""

    return boto3.Session(
        profile_name=AWS_PROFILE if AWS_PROFILE else None,
        region_name=AWS_REGION
    )


def collect_ec2_instances(ec2_client):
    """Collect EC2 instance configurations."""

    instances = []

    paginator = ec2_client.get_paginator("describe_instances")

    for page in paginator.paginate():
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):

                instance_data = {
                    "instance_id": instance.get("InstanceId"),
                    "state": instance.get("State", {}).get("Name"),
                    "public_ip": instance.get("PublicIpAddress"),
                    "private_ip": instance.get("PrivateIpAddress"),
                    "vpc_id": instance.get("VpcId"),
                    "subnet_id": instance.get("SubnetId"),
                    "security_groups": [
                        group.get("GroupId")
                        for group in instance.get("SecurityGroups", [])
                    ],
                    "iam_instance_profile": instance.get(
                        "IamInstanceProfile", {}
                    ).get("Arn"),
                    "launch_time": (
                        instance["LaunchTime"].isoformat()
                        if instance.get("LaunchTime")
                        else None
                    ),
                    "tags": {
                        tag["Key"]: tag["Value"]
                        for tag in instance.get("Tags", [])
                    }
                }

                instances.append(instance_data)

    return instances


def normalize_security_group_rules(permissions):
    """Convert AWS permission structures into simple rule records."""

    rules = []

    for permission in permissions:

        protocol = permission.get("IpProtocol")
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")

        for ip_range in permission.get("IpRanges", []):
            rules.append({
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port,
                "cidr": ip_range.get("CidrIp"),
                "source_group_id": None
            })

        for ip_range in permission.get("Ipv6Ranges", []):
            rules.append({
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port,
                "cidr": ip_range.get("CidrIpv6"),
                "source_group_id": None
            })

        for group in permission.get("UserIdGroupPairs", []):
            rules.append({
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port,
                "cidr": None,
                "source_group_id": group.get("GroupId")
            })

        for prefix in permission.get("PrefixListIds", []):
            rules.append({
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port,
                "cidr": None,
                "source_group_id": None,
                "prefix_list_id": prefix.get("PrefixListId")
            })

    return rules


def collect_security_groups(ec2_client):
    """Collect Security Groups and their ingress/egress rules."""

    security_groups = []

    paginator = ec2_client.get_paginator("describe_security_groups")

    for page in paginator.paginate():
        for group in page.get("SecurityGroups", []):

            group_data = {
                "group_id": group.get("GroupId"),
                "group_name": group.get("GroupName"),
                "description": group.get("Description"),
                "vpc_id": group.get("VpcId"),
                "ingress_rules": normalize_security_group_rules(
                    group.get("IpPermissions", [])
                ),
                "egress_rules": normalize_security_group_rules(
                    group.get("IpPermissionsEgress", [])
                )
            }

            security_groups.append(group_data)

    return security_groups

def receive_sqs_messages(sqs_client):
    """Receive messages from the SQS queue."""

    response = sqs_client.receive_message(
        QueueUrl=SQS_QUEUE_URL,
        MaxNumberOfMessages=10,
        WaitTimeSeconds=20
    )

    return response.get("Messages", [])

def process_sqs_messages(sqs_client):
    """Process SQS messages and store valid events in the database."""

    messages = receive_sqs_messages(sqs_client)

    for message in messages:
        receipt_handle = message["ReceiptHandle"]

        try:
            event = json.loads(message["Body"])

            # Ignore events containing errorCode
            if event.get("errorCode"):
                print("Ignoring event with errorCode")

                sqs_client.delete_message(
                    QueueUrl=SQS_QUEUE_URL,
                    ReceiptHandle=receipt_handle
                )
                continue

            # Validate event ID
            event_id = event.get("event_id")

            if not event_id:
                print("Ignoring event without event_id")
                continue

            # Store event in database
            store_event(event)

            # Delete only after successful storage or duplicate detection
            sqs_client.delete_message(
                QueueUrl=SQS_QUEUE_URL,
                ReceiptHandle=receipt_handle
            )

            print(f"Processed event: {event_id}")

        except json.JSONDecodeError:
            print("Invalid JSON message. Message was not deleted.")

        except (KeyError, ClientError, BotoCoreError) as error:
            print("Error processing SQS message:", error)


def collect_snapshot():
    """Collect EC2 and Security Group configurations from AWS."""

    session = create_aws_session()

    # Verify the AWS identity
    sts_client = session.client("sts")
    identity = sts_client.get_caller_identity()

    # Connect to EC2
    ec2_client = session.client("ec2")
    sqs_client = session.client("sqs")

    print("Collecting EC2 instances...")
    instances = collect_ec2_instances(ec2_client)

    print("Collecting Security Groups...")
    security_groups = collect_security_groups(ec2_client)

    print("Collecting VPCs...")
    vpcs = collect_vpcs(ec2_client)

    print("Collecting Subnets...")
    subnets = collect_subnets(ec2_client)

    print("Collecting Route Tables...")
    route_tables = collect_route_tables(ec2_client)

    print("Collecting Network Interfaces...")
    network_interfaces = collect_network_interfaces(ec2_client)

    iam_client = session.client("iam")
    print("Collecting IAM Roles...")
    iam_roles = collect_iam_roles(iam_client)

    print("Collecting IAM Policies...")
    iam_policies = collect_iam_policies(iam_client)

    s3_client = session.client("s3")
    print("Collecting S3 Buckets...")
    s3_buckets = collect_s3_buckets(s3_client)

    print("Collecting IAM Role-Policy Relationships...")
    role_policies = collect_attached_role_policies(iam_client, iam_roles)

    print("Building Resource Relationships...")
    relationships = build_resource_relationships(
    instances,
    security_groups,
    subnets,
    vpcs,
    network_interfaces,
    route_tables
)

    snapshot = {
        "snapshot_id": str(uuid.uuid4()),
        "account_id": identity["Account"],
        "region": AWS_REGION,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "resources": {
            "ec2_instances": instances,
            "security_groups": security_groups,
            "iam_roles": iam_roles,
            "iam_policies": iam_policies,
            "iam_role_policies": role_policies,
            "s3_buckets": s3_buckets,
            "vpcs": vpcs,
            "subnets": subnets,
            "route_tables": route_tables,
            "network_interfaces": network_interfaces,
            "relationships": relationships
        }
    }

    return snapshot


def save_snapshot(snapshot):
    """Save the collected snapshot as a JSON file."""

    SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)

    filename = f"snapshot_{snapshot['snapshot_id']}.json"
    output_path = SNAPSHOTS_DIR / filename

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(snapshot, file, indent=4)

    print(f"\nSnapshot saved successfully: {output_path}")

    return output_path

def build_resource_relationships(
    instances,
    security_groups,
    subnets,
    vpcs,
    network_interfaces,
    route_tables
):
    """Build relationships between discovered AWS resources."""

    relationships = []

    # EC2 -> Security Groups
    for instance in instances:
        for sg_id in instance.get("security_groups", []):
            relationships.append({
                "source": instance.get("instance_id"),
                "relationship": "attached_to",
                "target": sg_id
            })

        # EC2 -> Subnet
        subnet_id = instance.get("subnet_id")
        if subnet_id:
            relationships.append({
                "source": instance.get("instance_id"),
                "relationship": "located_in",
                "target": subnet_id
            })

        # EC2 -> VPC
        vpc_id = instance.get("vpc_id")
        if vpc_id:
            relationships.append({
                "source": instance.get("instance_id"),
                "relationship": "belongs_to",
                "target": vpc_id
            })

    # Subnet -> VPC
    for subnet in subnets:
        relationships.append({
            "source": subnet.get("subnet_id"),
            "relationship": "belongs_to",
            "target": subnet.get("vpc_id")
        })

    # Network Interface -> EC2
    for eni in network_interfaces:
        instance_id = eni.get("instance_id")
        if instance_id:
            relationships.append({
                "source": eni.get("network_interface_id"),
                "relationship": "attached_to",
                "target": instance_id
            })

    return relationships


def collect_vpcs(ec2_client):
    """Collect VPC configurations."""

    vpcs = []

    paginator = ec2_client.get_paginator("describe_vpcs")

    for page in paginator.paginate():
        for vpc in page.get("Vpcs", []):

            vpc_data = {
                "vpc_id": vpc.get("VpcId"),
                "cidr_block": vpc.get("CidrBlock"),
                "state": vpc.get("State"),
                "is_default": vpc.get("IsDefault"),
                "tags": {
                    tag["Key"]: tag["Value"]
                    for tag in vpc.get("Tags", [])
                }
            }

            vpcs.append(vpc_data)

    return vpcs


def collect_subnets(ec2_client):
    """Collect subnet configurations."""

    subnets = []

    paginator = ec2_client.get_paginator("describe_subnets")

    for page in paginator.paginate():
        for subnet in page.get("Subnets", []):

            subnet_data = {
                "subnet_id": subnet.get("SubnetId"),
                "vpc_id": subnet.get("VpcId"),
                "cidr_block": subnet.get("CidrBlock"),
                "availability_zone": subnet.get("AvailabilityZone"),
                "state": subnet.get("State"),
                "available_ip_count": subnet.get("AvailableIpAddressCount"),
                "map_public_ip_on_launch": subnet.get("MapPublicIpOnLaunch"),
                "tags": {
                    tag["Key"]: tag["Value"]
                    for tag in subnet.get("Tags", [])
                }
            }

            subnets.append(subnet_data)

    return subnets


def collect_route_tables(ec2_client):
    """Collect route table configurations."""

    route_tables = []

    paginator = ec2_client.get_paginator("describe_route_tables")

    for page in paginator.paginate():
        for table in page.get("RouteTables", []):

            table_data = {
                "route_table_id": table.get("RouteTableId"),
                "vpc_id": table.get("VpcId"),
                "routes": [
                    {
                        "destination_cidr": route.get("DestinationCidrBlock"),
                        "destination_ipv6": route.get("DestinationIpv6CidrBlock"),
                        "gateway_id": route.get("GatewayId"),
                        "nat_gateway_id": route.get("NatGatewayId"),
                        "network_interface_id": route.get("NetworkInterfaceId"),
                        "state": route.get("State")
                    }
                    for route in table.get("Routes", [])
                ],
                "associations": [
                    {
                        "subnet_id": association.get("SubnetId"),
                        "main": association.get("Main"),
                        "state": association.get("AssociationState", {}).get("State")
                    }
                    for association in table.get("Associations", [])
                ]
            }

            route_tables.append(table_data)

    return route_tables


def collect_network_interfaces(ec2_client):
    """Collect network interface configurations."""

    network_interfaces = []

    paginator = ec2_client.get_paginator("describe_network_interfaces")

    for page in paginator.paginate():
        for interface in page.get("NetworkInterfaces", []):

            interface_data = {
                "network_interface_id": interface.get("NetworkInterfaceId"),
                "vpc_id": interface.get("VpcId"),
                "subnet_id": interface.get("SubnetId"),
                "private_ip": interface.get("PrivateIpAddress"),
                "public_ip": interface.get("Association", {}).get("PublicIp"),
                "status": interface.get("Status"),
                "interface_type": interface.get("InterfaceType"),
                "description": interface.get("Description"),
                "instance_id": interface.get("Attachment", {}).get("InstanceId"),
                "security_groups": [
                    group.get("GroupId")
                    for group in interface.get("Groups", [])
                ]
            }

            network_interfaces.append(interface_data)

    return network_interfaces


def collect_iam_roles(iam_client):
    """Collect IAM role configurations."""

    roles = []

    paginator = iam_client.get_paginator("list_roles")

    for page in paginator.paginate():
        for role in page.get("Roles", []):

            role_data = {
                "role_name": role.get("RoleName"),
                "role_id": role.get("RoleId"),
                "arn": role.get("Arn"),
                "path": role.get("Path"),
                "create_date": (
                    role["CreateDate"].isoformat()
                    if role.get("CreateDate")
                    else None
                ),
                "assume_role_policy_document": role.get(
                    "AssumeRolePolicyDocument"
                )
            }

            roles.append(role_data)

    return roles


def collect_iam_policies(iam_client):
    """Collect customer-managed IAM policies and their documents."""

    policies = []

    paginator = iam_client.get_paginator("list_policies")

    for page in paginator.paginate(Scope="Local"):
        for policy in page.get("Policies", []):

            policy_arn = policy.get("Arn")
            version_id = policy.get("DefaultVersionId")

            policy_document = None

            if policy_arn and version_id:
                response = iam_client.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=version_id
                )

                policy_document = response.get(
                    "PolicyVersion", {}
                ).get("Document")

            policy_data = {
                "policy_name": policy.get("PolicyName"),
                "policy_id": policy.get("PolicyId"),
                "arn": policy_arn,
                "path": policy.get("Path"),
                "default_version_id": version_id,
                "document": policy_document
            }

            policies.append(policy_data)

    return policies

def collect_attached_role_policies(iam_client, roles):
    """Collect managed policies attached to each IAM role."""

    role_policies = []

    for role in roles:
        role_name = role.get("role_name")

        response = iam_client.list_attached_role_policies(
            RoleName=role_name
        )

        for policy in response.get("AttachedPolicies", []):

            policy_data = {
                "role_name": role_name,
                "policy_name": policy.get("PolicyName"),
                "policy_arn": policy.get("PolicyArn")
            }

            role_policies.append(policy_data)

    return role_policies

def collect_s3_buckets(s3_client):
    """Collect S3 buckets in the AWS account."""

    buckets = []

    response = s3_client.list_buckets()

    for bucket in response.get("Buckets", []):

        bucket_data = {
            "bucket_name": bucket.get("Name"),
            "creation_date": (
                bucket.get("CreationDate").isoformat()
                if bucket.get("CreationDate")
                else None
            )
        }

        buckets.append(bucket_data)

    return buckets



def main():

    try:
        print(f"Connecting to AWS region: {AWS_REGION}")

        sqs_client = create_aws_session().client("sqs")
        process_sqs_messages(sqs_client)

        snapshot = collect_snapshot()

        print("\nCollection summary:")
        print("Account ID:", snapshot["account_id"])
        print("Region:", snapshot["region"])
        print(
            "EC2 instances:",
            len(snapshot["resources"]["ec2_instances"])
        )
        print(
            "Security Groups:",
            len(snapshot["resources"]["security_groups"])
        )

        save_snapshot(snapshot)

    except NoCredentialsError:
        print(
            "\nERROR: AWS credentials not found. "
            "Configure an AWS profile before running the collector."
        )

    except ClientError as error:
        print("\nAWS API error:", error)

    except BotoCoreError as error:
        print("\nAWS connection error:", error)



if __name__ == "__main__":
    initialize_database()
    main()

