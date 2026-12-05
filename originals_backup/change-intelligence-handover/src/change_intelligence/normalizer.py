from datetime import datetime

from .models import ChangeEvent

RESOURCE_TYPES = {
    # Security Groups
    "AuthorizeSecurityGroupIngress": "security_group",
    "RevokeSecurityGroupIngress": "security_group",
    "AuthorizeSecurityGroupEgress": "security_group",
    "RevokeSecurityGroupEgress": "security_group",
    "ModifySecurityGroupRules": "security_group",
    # IAM roles
    "PutRolePolicy": "iam_role",
    "DeleteRolePolicy": "iam_role",
    "AttachRolePolicy": "iam_role",
    "DetachRolePolicy": "iam_role",
    # S3 buckets
    "PutBucketPolicy": "s3_bucket",
    "DeleteBucketPolicy": "s3_bucket",
    "PutBucketAcl": "s3_bucket",
    "PutBucketPublicAccessBlock": "s3_bucket",
    "DeleteBucketPublicAccessBlock": "s3_bucket",
    "PutPublicAccessBlock": "s3_bucket",
    "DeletePublicAccessBlock": "s3_bucket",
}

RESOURCE_ID_KEYS = {
    "security_group": "groupId",
    "iam_role": "roleName",
    "s3_bucket": "bucketName",
}


def _unwrap(raw: dict) -> dict:
    """EventBridge يلفّ حدث CloudTrail جوه حقل detail. نفتح الغلاف لو موجود."""
    if raw.get("detail-type") == "AWS API Call via CloudTrail" and "detail" in raw:
        return raw["detail"]
    return raw


def _actor(identity: dict) -> str:
    """userName مش دايماً موجود (مثلاً مع بيانات مؤقتة أو Root)."""
    return (
        identity.get("userName")
        or identity.get("sessionContext", {}).get("sessionIssuer", {}).get("userName")
        or identity.get("arn")
        or identity.get("type", "unknown")
    )


def normalize(raw: dict) -> ChangeEvent:
    raw = _unwrap(raw)
    if "eventName" not in raw:
        raise ValueError("Not a CloudTrail API event (maybe an AWS Config event)")

    params = raw.get("requestParameters") or {}
    event_name = raw["eventName"]

    resource_type = RESOURCE_TYPES.get(event_name, "unknown")
    id_key = RESOURCE_ID_KEYS.get(resource_type)
    resource_id = params.get(id_key, "unknown") if id_key else "unknown"

    return ChangeEvent(
        event_id=raw["eventID"],
        timestamp=datetime.fromisoformat(raw["eventTime"].replace("Z", "+00:00")),
        actor=_actor(raw.get("userIdentity", {})),
        source_ip=raw.get("sourceIPAddress"),
        event_name=event_name,
        resource_type=resource_type,
        resource_id=resource_id,
        request_params=params,
        error_code=raw.get("errorCode"),
    )