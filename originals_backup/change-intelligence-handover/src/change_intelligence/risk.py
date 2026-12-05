import re

from .context import action_level
from .models import ChangeEvent, DiffItem, RiskContext, RiskScore, Severity

# ---- Scoring rules: change the numbers here only ----
WORLD_CIDRS = {"0.0.0.0/0", "::/0"}
ADMIN_PORTS = {22, 3389}
WEB_PORTS = {80, 443}

EXPOSURE_ALL_PORTS = 40
EXPOSURE_ADMIN_PORT = 40
EXPOSURE_OTHER_PORT = 25
EXPOSURE_WEB_PORT = 5
EXPOSURE_PUBLIC_BUCKET = 40
EXPOSURE_BLOCK_REMOVED = 20
EXPOSURE_PUBLIC_SERVER_ROLE = 25
CONFIRMED_PUBLIC_BONUS = 5

DATA_POINTS = {"high": 20, "medium": 10, "low": 0}
ENVIRONMENT_POINTS = {"prod": 10, "staging": 5}

PRIVILEGE_REASONS = {
    30: "Full S3 access (s3:*)",
    20: "Write or delete access to S3 data",
    10: "Read access to S3 data",
    0: "No elevated permissions involved",
}

SG_VALUE = re.compile(r"^(?P<proto>\S+)/(?P<port>\S+) from (?P<cidr>\S+)$")
BUCKET_POLICY_VALUE = re.compile(r"^Principal:(?P<principal>\S+) can (?P<action>\S+) on (?P<resource>.+)$")
POLICY_VALUE = re.compile(r"^(?P<action>\S+) on (?P<resource>.+)$")


def _port_range(port: str):
    if port in ("None", "-1", "all"):
        return None
    if "-" in port:
        low, high = port.split("-", 1)
        return int(low), int(high)
    return int(port), int(port)


def _sg_exposure(value: str) -> tuple[int, str]:
    match = SG_VALUE.match(value)
    if not match or match["cidr"] not in WORLD_CIDRS:
        return 0, ""

    port_range = None if match["proto"] == "-1" else _port_range(match["port"])
    if port_range is None or (port_range[0] == 0 and port_range[1] >= 65535):
        return EXPOSURE_ALL_PORTS, "All ports are open to the whole Internet"

    low, high = port_range
    if any(low <= p <= high for p in ADMIN_PORTS):
        return EXPOSURE_ADMIN_PORT, f"Admin port ({match['port']}) is open to the whole Internet"
    if any(low <= p <= high for p in WEB_PORTS):
        return EXPOSURE_WEB_PORT, f"Web port ({match['port']}) is open to the Internet (usually expected)"
    return EXPOSURE_OTHER_PORT, f"Port {match['port']} is open to the whole Internet"


def _exposure(event: ChangeEvent, diffs: list[DiffItem], context: RiskContext) -> tuple[int, str]:
    best, reason = 0, "No direct Internet exposure found in this change"

    for item in diffs:
        points, why = 0, ""
        if item.path == "ingress" and item.op == "+":
            points, why = _sg_exposure(item.value)
        elif item.path == "bucket_policy" and item.op == "+":
            match = BUCKET_POLICY_VALUE.match(item.value)
            if match and match["principal"] == "*":
                points = EXPOSURE_PUBLIC_BUCKET
                why = "Bucket policy lets anyone on the Internet access the data directly"
        elif item.path == "public_access_block" and item.op == "-":
            points = EXPOSURE_BLOCK_REMOVED
            why = "Public Access Block was removed, so the bucket can now be made public"
        if points > best:
            best, reason = points, why

    if event.resource_type == "iam_role" and context.internet_facing and best < EXPOSURE_PUBLIC_SERVER_ROLE:
        best = EXPOSURE_PUBLIC_SERVER_ROLE
        reason = "The changed role belongs to a server that is reachable from the Internet"

    if event.resource_type == "security_group" and context.internet_facing and best >= EXPOSURE_OTHER_PORT:
        bonus = min(CONFIRMED_PUBLIC_BONUS, 40 - best)
        if bonus:
            best += bonus
            reason += " (+bonus: server confirmed reachable: running, public IP, route to Internet)"

    return best, reason


def _privilege(diffs: list[DiffItem], context: RiskContext) -> tuple[int, str]:
    level = 0

    for item in diffs:
        if item.op != "+":
            continue
        item_level = 0
        if item.path == "policy":
            match = POLICY_VALUE.match(item.value)
            item_level = action_level(match["action"]) if match else 0
        elif item.path == "attached_policy":
            item_level = 30 if item.value.endswith(("AdministratorAccess", "FullAccess")) else 10
        elif item.path == "bucket_policy":
            match = BUCKET_POLICY_VALUE.match(item.value)
            item_level = action_level(match["action"]) if match else 0
        level = max(level, item_level)

    level = max(level, context.reachable_privilege)
    return level, PRIVILEGE_REASONS.get(level, PRIVILEGE_REASONS[0])


def _data(context: RiskContext) -> tuple[int, str]:
    points = DATA_POINTS.get(context.sensitivity, 0)
    if context.sensitivity == "unknown":
        return points, "Data sensitivity is unknown (no Sensitivity tag found)"
    return points, f"Related data is tagged Sensitivity={context.sensitivity}"


def _environment(context: RiskContext) -> tuple[int, str]:
    points = ENVIRONMENT_POINTS.get(context.environment, 0)
    return points, f"Environment is '{context.environment}'"


def _severity(total: int) -> Severity:
    if total >= 90:
        return Severity.CRITICAL
    if total >= 70:
        return Severity.HIGH
    if total >= 40:
        return Severity.MEDIUM
    return Severity.LOW


def score(event: ChangeEvent, diffs: list[DiffItem], context: RiskContext) -> RiskScore:
    exposure, exposure_why = _exposure(event, diffs, context)
    privilege, privilege_why = _privilege(diffs, context)
    data, data_why = _data(context)
    environment, environment_why = _environment(context)
    total = exposure + privilege + data + environment

    return RiskScore(
        exposure=exposure,
        privilege=privilege,
        data_sensitivity=data,
        environment=environment,
        total=total,
        severity=_severity(total),
        reasons=[
            f"Exposure {exposure}/40: {exposure_why}",
            f"Privilege {privilege}/30: {privilege_why}",
            f"Data sensitivity {data}/20: {data_why}",
            f"Environment {environment}/10: {environment_why}",
        ],
    )