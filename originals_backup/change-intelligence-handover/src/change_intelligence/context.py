import json
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Optional

from .models import ChangeEvent, RiskContext

SENSITIVITY_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3}


def load_snapshot(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def find_bucket(snapshot: dict, name: str) -> Optional[dict]:
    for bucket in snapshot["resources"]["s3_buckets"]:
        if bucket["bucket_name"] == name or name in bucket["bucket_name"]:
            return bucket
    return None


def find_role(snapshot: dict, name: Optional[str]) -> Optional[dict]:
    for role in snapshot["resources"]["iam_roles"]:
        if role["role_name"] == name:
            return role
    return None


def instances_using_sg(snapshot: dict, group_id: str) -> list[dict]:
    return [
        instance
        for instance in snapshot["resources"]["ec2_instances"]
        if group_id in instance.get("security_group_ids", [])
    ]


def is_internet_facing(snapshot: dict, instance: dict) -> bool:
    if instance.get("state") != "running":
        return False

    # 1. التأكد من وجود مسار إنترنت أو IP عام
    has_public_ip = bool(instance.get("public_ip"))
    subnet = next(
        (s for s in snapshot["resources"]["subnets"] if s["subnet_id"] == instance.get("subnet_id")),
        None,
    )
    has_internet_route = subnet and subnet.get("has_internet_route", False)

    if not (has_public_ip or has_internet_route):
        return False

    # 2. التأكد الصارم من أن قواعد الـ Security Group تحتوي على قاعدة مفتوحة للإنترنت (Ingress)
    for sg in snapshot["resources"]["security_groups"]:
        if sg["group_id"] in instance.get("security_group_ids", []):
            for rule in sg.get("rules", []):
                direction = rule.get("direction", "ingress")
                if direction == "ingress" and rule.get("open_to_internet"):
                    return True

    return False


def action_level(action: str) -> int:
    a = action.lower()
    if a in ("*", "s3:*"):
        return 30
    if a.startswith(("s3:put", "s3:delete")):
        return 20
    if a.startswith(("s3:get", "s3:list")):
        return 10
    return 0


def _documents(role: dict):
    for policy in role.get("inline_policies", []) + role.get("attached_policies", []):
        document = policy.get("document")
        if isinstance(document, str):
            document = json.loads(document)
        if document:
            yield document


def role_access_level(role: dict, bucket_name: str) -> int:
    bucket_arn = f"arn:aws:s3:::{bucket_name}"
    object_arn = f"{bucket_arn}/*"
    level = 0

    for document in _documents(role):
        statements = document.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue
            resources = _as_list(statement.get("Resource"))
            if not any(fnmatchcase(bucket_arn, r) or fnmatchcase(object_arn, r) for r in resources):
                continue
            for action in _as_list(statement.get("Action")):
                level = max(level, action_level(action))
    return level


def instances_for_event(event: ChangeEvent, snapshot: dict) -> list[dict]:
    instances = snapshot["resources"]["ec2_instances"]
    if event.resource_type == "security_group":
        return [i for i in instances if event.resource_id in i.get("security_group_ids", [])]
    if event.resource_type == "iam_role":
        return [i for i in instances if i.get("iam_role") == event.resource_id]
    return []


def build_context(event: ChangeEvent, snapshot: dict) -> RiskContext:
    context = RiskContext()

    if event.resource_type == "s3_bucket":
        bucket = find_bucket(snapshot, event.resource_id)
        if bucket:
            tags = bucket.get("tags", {})
            context.sensitivity = tags.get("Sensitivity", "unknown")
            context.environment = tags.get("Environment", "lab")

    for instance in instances_for_event(event, snapshot):
        if is_internet_facing(snapshot, instance):
            context.internet_facing = True
        context.environment = instance.get("tags", {}).get("Environment", context.environment)

        role = find_role(snapshot, instance.get("iam_role"))
        if not role:
            continue
        for bucket in snapshot["resources"]["s3_buckets"]:
            level = role_access_level(role, bucket["bucket_name"])
            if level == 0:
                continue
            context.reachable_privilege = max(context.reachable_privilege, level)
            sensitivity = bucket.get("tags", {}).get("Sensitivity", "unknown")
            if SENSITIVITY_RANK.get(sensitivity, 0) > SENSITIVITY_RANK.get(context.sensitivity, 0):
                context.sensitivity = sensitivity

    return context