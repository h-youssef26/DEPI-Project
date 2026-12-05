"""SnapshotProvider implementations. Every provider returns a *graph snapshot* (v1.0)."""
import copy
import importlib.util
import json
import os
import uuid
from pathlib import Path

from ..common import utcnow_iso
from .adapter import adapt_part1_snapshot


class SnapshotProvider:
    name = "base"

    def take_snapshot(self):
        raise NotImplementedError


def load_part1_module(part1_dir, profile=None, region=None):
    """Import Part 1's aws_collector.py UNMODIFIED (it reads AWS_PROFILE/AWS_REGION at import)."""
    if profile:
        os.environ["AWS_PROFILE"] = profile
    if region:
        os.environ["AWS_REGION"] = region
    path = Path(part1_dir) / "src" / "discovery" / "aws_collector.py"
    spec = importlib.util.spec_from_file_location("part1_aws_collector", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def latest_part1_snapshot_file(part1_dir):
    files = sorted(Path(part1_dir, "data", "snapshots").glob("snapshot_*.json"), key=os.path.getmtime)
    return files[-1] if files else None


class AwsSnapshotProvider(SnapshotProvider):
    """Real AWS: runs Part 1's collector (read-only), saves its file exactly as Part 1 does, then enriches."""
    name = "aws"

    def __init__(self, settings, part1_dir):
        self.s, self.part1_dir = settings, part1_dir

    def take_snapshot(self):
        import boto3
        mod = load_part1_module(self.part1_dir, self.s.read_profile, self.s.region)
        p1 = mod.collect_snapshot()
        mod.save_snapshot(p1)
        enr = None
        if self.s.enrich:
            from .enrich import collect_enrichment
            enr = collect_enrichment(boto3.Session(profile_name=self.s.read_profile, region_name=self.s.region), p1)
        return adapt_part1_snapshot(p1, enr)


class FileSnapshotProvider(SnapshotProvider):
    """Offline: adapts an existing Part 1 snapshot file (no AWS call unless enrich=True)."""
    name = "file"

    def __init__(self, path=None, part1_dir=None, session=None):
        self.path, self.part1_dir, self.session = path, part1_dir, session

    def take_snapshot(self):
        path = self.path or latest_part1_snapshot_file(self.part1_dir)
        if not path:
            raise FileNotFoundError("no Part 1 snapshot file found")
        p1 = json.loads(Path(path).read_text(encoding="utf-8"))
        enr = None
        if self.session is not None:
            from .enrich import collect_enrichment
            enr = collect_enrichment(self.session, p1)
        return adapt_part1_snapshot(p1, enr)


class MockSnapshotProvider(SnapshotProvider):
    """In-memory fake account (tests / demo). `world` is mutated by MockRemediator and the scenarios."""
    name = "mock"

    def __init__(self, world=None):
        from ..mock import lab_world
        self.world = world if world is not None else lab_world()
        self._n = 0

    def take_snapshot(self):
        self._n += 1
        snap = copy.deepcopy(self.world)
        snap["snapshot_id"] = f"mock-{self._n:04d}-{uuid.uuid4().hex[:6]}"
        snap["taken_at"] = utcnow_iso()
        return snap
