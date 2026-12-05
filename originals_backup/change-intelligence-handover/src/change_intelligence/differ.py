import json

from .models import ChangeEvent, DiffItem

PUBLIC_ACCESS_BLOCK_REMOVED = {"DeletePublicAccessBlock", "DeleteBucketPublicAccessBlock"}

def diff(event: ChangeEvent) -> list[DiffItem]:
    if event.error_code:
        return []

    name = event.event_name

    if name == "AuthorizeSecurityGroupIngress":
        return _security_group_rules(event, op="+")
    if name == "RevokeSecurityGroupIngress":
        return _security_group_rules(event, op="-")
    if name == "PutRolePolicy":
        return _role_policy_statements(event)
    if name == "AttachRolePolicy":
        policy_arn = event.request_params.get("policyArn", "unknown")
        return [DiffItem(op="+", path="attached_policy", value=policy_arn)]
    if name == "DeleteRolePolicy":
        policy_name = event.request_params.get("policyName", "unknown")
        return [DiffItem(op="-", path="policy", value=policy_name)]
    if name == "DetachRolePolicy":
        policy_arn = event.request_params.get("policyArn", "unknown")
        return [DiffItem(op="-", path="attached_policy", value=policy_arn)]
    if name in PUBLIC_ACCESS_BLOCK_REMOVED:
        return [DiffItem(op="-", path="public_access_block", value="BlockPublicAccess")]
    if name == "PutBucketPolicy":
        return _bucket_policy_statements(event)
    return []


def _security_group_rules(event: ChangeEvent, op: str) -> list[DiffItem]:
    items = []
    permissions = event.request_params.get("ipPermissions", {}).get("items", [])

    for perm in permissions:
        protocol = perm.get("ipProtocol")
        from_port = perm.get("fromPort")
        to_port = perm.get("toPort")
        port = from_port if from_port == to_port else f"{from_port}-{to_port}"

        for ip_range in perm.get("ipRanges", {}).get("items", []):
            items.append(
                DiffItem(
                    op=op,
                    path="ingress",
                    value=f"{protocol}/{port} from {ip_range['cidrIp']}",
                )
            )
    return items


def _role_policy_statements(event: ChangeEvent) -> list[DiffItem]:
    document = _load_policy(event.request_params.get("policyDocument"))

    items = []
    for statement in _allow_statements(document):
        for action in _as_list(statement.get("Action")):
            for resource in _as_list(statement.get("Resource")):
                items.append(
                    DiffItem(op="+", path="policy", value=f"{action} on {resource}")
                )
    return items


def _bucket_policy_statements(event: ChangeEvent) -> list[DiffItem]:
    document = _load_policy(event.request_params.get("bucketPolicy"))

    items = []
    for statement in _allow_statements(document):
        for principal in _principals(statement.get("Principal")):
            for action in _as_list(statement.get("Action")):
                for resource in _as_list(statement.get("Resource")):
                    items.append(
                        DiffItem(
                            op="+",
                            path="bucket_policy",
                            value=f"Principal:{principal} can {action} on {resource}",
                        )
                    )
    return items


def _load_policy(raw) -> dict:
    if raw is None:
        return {}
    if isinstance(raw, str):
        return json.loads(raw)
    return raw


def _allow_statements(document: dict) -> list[dict]:
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return [s for s in statements if s.get("Effect") == "Allow"]


def _principals(principal) -> list:
    if principal is None:
        return []
    if isinstance(principal, dict):
        result = []
        for value in principal.values():
            result.extend(_as_list(value))
        return result
    return _as_list(principal)


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]