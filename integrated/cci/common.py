"""Shared helpers (tag semantics, ids, time)."""
import hashlib
from datetime import datetime, timezone

OPEN_CIDRS = ("0.0.0.0/0", "::/0")
RISKY_TYPES = ("SG_ADMIN_PORT_OPEN", "IAM_OVERPERMISSIVE", "S3_PUBLIC")


def utcnow_iso():
    return datetime.now(timezone.utc).isoformat()


def parse_time(s):
    """ISO-8601 (with Z or offset) -> aware datetime (UTC if naive)."""
    if isinstance(s, datetime):
        dt = s
    else:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def as_list(v):
    return [] if v is None else (list(v) if isinstance(v, (list, tuple, set)) else [v])


def short_hash(text, n=8):
    return hashlib.sha1(str(text).encode("utf-8")).hexdigest()[:n]


def sensitivity_of(tags):
    """high|medium|low|unknown. Accepts the team tag (Sensitivity=high/medium/low) and the
    design-document tag (data=sensitive/internal/public)."""
    t = {str(k).lower(): str(v).lower() for k, v in (tags or {}).items()}
    s = t.get("sensitivity")
    if s in ("high", "medium", "low"):
        return s
    return {"sensitive": "high", "internal": "medium", "public": "low"}.get(t.get("data"), "unknown")


def environment_of(tags):
    """Environment / env tag, lower-cased, or None."""
    t = {str(k).lower(): str(v).lower() for k, v in (tags or {}).items()}
    return t.get("environment") or t.get("env") or None


# ---- severity (5 levels) ----
SEVERITIES = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
ACTIVE_INCIDENT_STATUSES = ("open", "under_review", "in_progress")
INCIDENT_STATUSES = ("open", "under_review", "in_progress", "resolved", "false_positive")
REVIEW_STATUSES = ("expected", "requires_review", "suspicious", "confirmed_high_risk")


def max_severity(*sevs):
    return max((s for s in sevs if s), key=lambda s: SEV_RANK[s], default="INFORMATIONAL")


def severity_for_score(score):
    return ("CRITICAL" if score >= 90 else "HIGH" if score >= 70 else "MEDIUM" if score >= 40
            else "LOW" if score >= 15 else "INFORMATIONAL")
