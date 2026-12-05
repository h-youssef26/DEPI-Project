"""Settings from environment variables (see .env.example). Nothing secret is stored in code."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]            # ...
BUNDLE = ROOT.parent                                  # .../cci-platform
PART1_DIR = Path(os.getenv("PART1_DIR", BUNDLE / "AWS-CONF"))


def load_dotenv_file(path=None):
    """Minimal .env loader (no dependency). Existing environment variables win."""
    p = Path(path or ROOT / ".env")
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _csv(name):
    return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]


class Settings:
    def __init__(self):
        e = os.environ.get
        self.snapshot_source = e("SNAPSHOT_SOURCE", "aws")             # aws | file | mock
        self.read_profile = e("AWS_PROFILE", "cci-collector")          # read-only identity
        self.region = e("AWS_REGION", "eu-north-1")
        self.enrich = e("ENRICH_SNAPSHOT", "true").lower() == "true"
        self.remediation_mode = e("REMEDIATION_MODE", "dry_run")       # dry_run | boto3 | mock
        self.remediation_profile = e("REMEDIATION_AWS_PROFILE", "cci-remediator")
        self.allowed_sgs, self.allowed_roles, self.allowed_buckets = (
            _csv("ALLOWED_SECURITY_GROUPS"), _csv("ALLOWED_ROLES"), _csv("ALLOWED_BUCKETS"))
        self.db_path = e("CCI_DB_PATH", str(ROOT / "data" / "cci.db"))
        self.jwt_secret = e("JWT_SECRET", "")
        self.jwt_minutes = int(e("JWT_MINUTES", "480"))
        self.admin_user = e("ADMIN_USER", "admin")
        self.admin_password = e("ADMIN_PASSWORD", "")
        self.window_min = int(e("CORRELATION_WINDOW_MIN", "30"))
        self.sqs_queue_url = e("SQS_QUEUE_URL", "")
        self.demo = e("DEMO_ENDPOINTS", "false").lower() == "true"
        self.snapshot_min_interval = int(e("SNAPSHOT_MIN_INTERVAL_SEC", "60"))   # reuse a snapshot this fresh for events
        self.merge_window_sec = int(e("MERGE_WINDOW_SEC", "180"))
        self.sqs_consumer = e("SQS_CONSUMER", "false").lower() == "true"          # background consumer thread
        self.auto_scan_minutes = int(e("AUTO_SCAN_MINUTES", "0"))                  # background snapshot-diff (0 = off)
        self.part1_events_db = str(PART1_DIR / "data" / "events.db")
