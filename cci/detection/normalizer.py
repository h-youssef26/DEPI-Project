"""
Normalizer: raw change-feed message (Part 1: EventBridge -> SQS) -> the event shape
that classifier.py (Part 2) understands and that Part 3 links to graph nodes.

Accepted inputs (one event, or a list of events):
  * an SQS record           {"Body": "<json string of an EventBridge event>", ...}
  * an EventBridge event    {"detail-type": "AWS API Call via CloudTrail", "detail": {...}}
  * an already normalized   {"event_name": ..., "request_parameters": ...}  (passed through)
Config "Configuration Item Change" events are not API calls, so they are skipped (None).

Output keys (same as sample_events.json, plus error_code):
  event_id, event_time, event_name, actor{type,name,arn}, source_ip, region,
  resource{type,id}, request_parameters, error_code, change_type=None, severity=None
"""
import json

SG_EVENTS = {"AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules",
             "RevokeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"}
IAM_ROLE_EVENTS = {"AttachRolePolicy", "PutRolePolicy", "DetachRolePolicy", "DeleteRolePolicy"}
IAM_USER_EVENTS = {"AttachUserPolicy", "PutUserPolicy"}
IAM_GROUP_EVENTS = {"AttachGroupPolicy", "PutGroupPolicy"}
S3_EVENTS = {"PutBucketAcl", "PutBucketPolicy", "DeleteBucketPolicy",
             "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock",
             "DeletePublicAccessBlock", "PutPublicAccessBlock"}


def _find(obj, *keys):
    """Case-insensitive recursive search for the first value stored under any of `keys`."""
    wanted = {k.lower() for k in keys}
    stack = [obj]
    while stack:
        cur = stack.pop(0)
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k.lower() in wanted and isinstance(v, (str, int)):
                    return v
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def _resource(event_name, params):
    if event_name in SG_EVENTS:
        return {"type": "AWS::EC2::SecurityGroup", "id": _find(params, "groupId")}
    if event_name in IAM_ROLE_EVENTS:
        return {"type": "AWS::IAM::Role", "id": _find(params, "roleName")}
    if event_name in IAM_USER_EVENTS:
        return {"type": "AWS::IAM::User", "id": _find(params, "userName")}
    if event_name in IAM_GROUP_EVENTS:
        return {"type": "AWS::IAM::Group", "id": _find(params, "groupName")}
    if event_name in S3_EVENTS:
        return {"type": "AWS::S3::Bucket", "id": _find(params, "bucketName")}
    return {"type": None, "id": None}


def _actor(ui):
    ui = ui or {}
    name = ui.get("userName")
    if not name:
        issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
        name = issuer.get("userName") or (ui.get("arn") or "").split("/")[-1] or None
    return {"type": ui.get("type"), "name": name, "arn": ui.get("arn")}


def normalize(raw):
    """Return one normalized event dict, or None if `raw` is not a CloudTrail API-call event."""
    if isinstance(raw, str):
        raw = json.loads(raw)
    if not isinstance(raw, dict):
        return None
    body = raw.get("Body", raw.get("body"))
    if body is not None:                       # SQS record
        return normalize(body)
    if "event_name" in raw:                    # already normalized
        raw.setdefault("error_code", None)
        return raw
    detail = raw.get("detail")
    if not isinstance(detail, dict) and "eventName" in raw:
        # flat message, e.g. the shape Part 1's collector stores: {"event_id","eventName","source"}.
        # No requestParameters -> cannot be classified as risky, but it is kept as an (ignored) event.
        return {"event_id": raw.get("event_id") or raw.get("eventID") or raw.get("id"),
                "event_time": raw.get("eventTime") or raw.get("time"),
                "event_name": raw["eventName"], "actor": _actor(raw.get("userIdentity")), "source_ip": None,
                "region": raw.get("awsRegion"), "resource": {"type": None, "id": None},
                "request_parameters": raw.get("requestParameters") or {}, "error_code": raw.get("errorCode"),
                "change_type": None, "severity": None, "detected_by": "flat-message",
                "event_source": raw.get("source"), "response_elements": {}, "account_id": raw.get("account")}
    if not isinstance(detail, dict) or "eventName" not in detail:
        return None                            # e.g. Config Configuration Item Change / GuardDuty finding
    params = detail.get("requestParameters") or {}
    return {
        "event_id": raw.get("event_id") or detail.get("eventID") or raw.get("id"),
        "event_time": detail.get("eventTime") or raw.get("time"),
        "event_name": detail["eventName"],
        "actor": _actor(detail.get("userIdentity")),
        "source_ip": detail.get("sourceIPAddress"),
        "region": detail.get("awsRegion") or raw.get("region"),
        "resource": _resource(detail["eventName"], params),
        "request_parameters": params,
        "error_code": detail.get("errorCode"),
        "change_type": None,
        "severity": None,
        "detected_by": raw.get("x_detected_by") or "cloudtrail",
        "event_source": detail.get("eventSource") or raw.get("source"),
        "response_elements": detail.get("responseElements") or {},
        "account_id": detail.get("recipientAccountId") or raw.get("account"),
    }


def is_guardduty(raw):
    if isinstance(raw, str):
        raw = json.loads(raw)
    body = raw.get("Body", raw.get("body")) if isinstance(raw, dict) else None
    if body is not None:
        return is_guardduty(body)
    return isinstance(raw, dict) and raw.get("detail-type") == "GuardDuty Finding"


def normalize_finding(raw):
    """GuardDuty finding (EventBridge) -> {finding_id, type, severity, resource_id, time}."""
    if isinstance(raw, str):
        raw = json.loads(raw)
    body = raw.get("Body", raw.get("body"))
    if body is not None:
        return normalize_finding(body)
    d = raw.get("detail", {})
    res = d.get("resource", {})
    rid = (res.get("instanceDetails") or {}).get("instanceId")
    if not rid:
        buckets = res.get("s3BucketDetails") or []
        rid = buckets[0].get("name") if buckets else None
    sev = d.get("severity", 0)
    return {"finding_id": d.get("id") or raw.get("id"), "type": d.get("type"),
            "severity": "HIGH" if sev >= 7 else ("MEDIUM" if sev >= 4 else "LOW"),
            "resource_id": rid, "time": d.get("updatedAt") or raw.get("time"), "data": d}


def normalize_many(items):
    """Normalize a list; returns (events, skipped_count)."""
    if isinstance(items, dict):
        items = [items]
    events, skipped = [], 0
    for it in items:
        ev = normalize(it)
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    return events, skipped
