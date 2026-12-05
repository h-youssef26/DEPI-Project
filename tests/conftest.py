import copy
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.pop("AWS_PROFILE", None)

from cci.backend.app import create_app            # noqa: E402
from cci.backend.db import Store                  # noqa: E402
from cci.backend.orchestrator import Orchestrator  # noqa: E402
from cci.config import Settings                   # noqa: E402
from cci.remediation.executor import MockRemediator  # noqa: E402
from cci.snapshot.provider import MockSnapshotProvider  # noqa: E402


def make_settings(**kw):
    s = Settings()
    s.snapshot_source, s.remediation_mode, s.demo = "mock", "mock", True
    s.snapshot_min_interval = 0
    s.jwt_secret, s.admin_user, s.admin_password = "test-secret", "admin", "Test-Passw0rd!"
    s.allowed_sgs, s.allowed_roles, s.allowed_buckets = ["sg-web"], ["AppRole"], ["customer-data"]
    for k, v in kw.items():
        setattr(s, k, v)
    return s


@pytest.fixture
def parts():
    s = make_settings()
    store, prov = Store(":memory:"), MockSnapshotProvider()
    return s, store, prov, MockRemediator(prov)


@pytest.fixture
def orch(parts):
    s, store, prov, rem = parts
    o = Orchestrator(store, prov, rem, s)
    o.ensure_baseline()
    return o


@pytest.fixture
def client(parts):
    s, store, prov, rem = parts
    app = create_app(s, store, prov, rem)
    c = app.test_client()
    tok = c.post("/auth/login", json={"username": "admin", "password": "Test-Passw0rd!"}).get_json()["access_token"]
    c.h = {"Authorization": f"Bearer {tok}"}
    c.prov, c.orch = prov, app.config["orch"]
    c.orch.ensure_baseline()
    return c
