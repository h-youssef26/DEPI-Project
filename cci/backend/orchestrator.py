"""
Orchestrator. ONE shared pipeline for every detection mechanism:

  SQS event  --> event_to_changes ----\
                                       >-- ingest_changes: dedupe -> merge sources -> assess -> persist -> incident decision/grouping
  Snapshot diff --> diff_snapshots ---/                              (one DB transaction)

Nothing is silently dropped: ignored/malformed/duplicate events are written to event_log with the reason; processing
errors are written to processing_failures and the SQS message is NOT deleted (retry -> DLQ).
"""
import json
import logging
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from ..changes.assessment import Context, assess_change
from ..changes.from_event import event_to_changes
from ..changes.snapshot_diff import diff_snapshots, index, resource_config
from ..common import ACTIVE_INCIDENT_STATUSES, INCIDENT_STATUSES, REVIEW_STATUSES, parse_time, short_hash, utcnow_iso
from ..detection.normalizer import is_guardduty, normalize, normalize_finding
from ..intelligence.correlation import match_change, match_finding
from ..intelligence.incident import build_incident
from ..remediation.verify import verify_incident

log = logging.getLogger("cci.orchestrator")
KEEP_SOURCES = ("Analyst", "Verification", "Remediation")


class NotFound(Exception):
    pass


class Conflict(Exception):
    pass


def _family(kind):
    return kind.split("_")[0]


class Orchestrator:
    def __init__(self, store, provider, remediator, settings):
        self.store, self.provider, self.remediator, self.s = store, provider, remediator, settings

    # ------------------------------------------------------------------ snapshots
    def take_snapshot(self):
        snap = self.provider.take_snapshot()
        with self.store.tx() as c:
            self.store.save_snapshot(c, snap)
        return snap

    def ensure_baseline(self):
        return self.store.latest_snapshot() or self.take_snapshot()

    def _snapshot_for_event(self):
        """Fresh snapshot, but reuse a very recent one (avoids hammering the AWS APIs on event bursts)."""
        latest = self.store.latest_snapshot()
        if latest and self.s.snapshot_min_interval > 0:
            age = (datetime.now(timezone.utc) - parse_time(latest["taken_at"])).total_seconds()
            if 0 <= age < self.s.snapshot_min_interval:
                return latest
        return self.take_snapshot()

    # ------------------------------------------------------------------ shared pipeline
    def _try_merge(self, ch, ctx):
        """Same change seen by SQS and by snapshot diff -> ONE record with both sources."""
        slack = self.s.merge_window_sec
        for cand in self.store.find_merge_candidates(ch["resource_type"], ch["resource_id"]):
            if ch["detection_source"] in cand["detection_sources"]:
                continue
            diff, ev = (ch, cand) if ch["detection_source"] == "snapshot_diff" else (cand, ch)
            if not diff.get("window_start") or not ev.get("event_time"):
                continue
            t = parse_time(ev["event_time"]).timestamp()
            if not (parse_time(diff["window_start"]).timestamp() - slack <= t <= parse_time(diff["window_end"]).timestamp() + slack):
                continue
            if not ({_family(a["kind"]) for a in cand["aspects"]} & {_family(a["kind"]) for a in ch["aspects"]}):
                continue
            cand["detection_sources"] = sorted(set(cand["detection_sources"]) | {ch["detection_source"]})
            if diff is ch:       # the diff knows the exact before/after configuration
                cand["previous"], cand["new"] = ch["previous"], ch["new"]
                cand["window_start"], cand["window_end"] = ch["window_start"], ch["window_end"]
                known = {json.dumps(a, sort_keys=True, default=str) for a in cand["aspects"]}
                cand["aspects"] += [a for a in ch["aspects"] if json.dumps(a, sort_keys=True, default=str) not in known]
            cand["assessment"] = assess_change(cand, ctx)
            return cand
        return None

    def ingest_changes(self, changes, before, after, source, raw_event=None, message_id=None, event_log=None):
        """changes: records from from_event / diff_snapshots. Returns per-change result dicts. ONE transaction."""
        ctx = Context(after, before)
        now, results, touched = utcnow_iso(), [], {}
        with self.store.tx() as c:
            if raw_event is not None and not self.store.insert_event(c, raw_event, now):
                self.store.log_event(c, raw_event["event_id"], "duplicate", "event_id already processed", source,
                                     raw_event.get("event_name"), message_id, None, now)
                return [{"status": "duplicate", "event_id": raw_event["event_id"]}]
            if before is not None:
                self.store.save_snapshot(c, before)
            self.store.save_snapshot(c, after)
            fresh = []
            for ch in changes:
                if self.store.has_change(ch["dedup_key"]):
                    results.append({"status": "duplicate", "dedup_key": ch["dedup_key"]})
                    continue
                merged = self._try_merge(ch, ctx)
                if merged:
                    self.store.save_change(c, merged)
                    results.append({"status": "merged", "change_id": merged["change_id"], "sources": merged["detection_sources"],
                                    "incident_id": merged.get("incident_id")})
                    if merged.get("incident_id"):
                        touched[merged["incident_id"]] = True
                    elif merged["assessment"]["incident_policy"] in ("auto", "escalate"):
                        fresh.append(merged)
                    continue
                ch["change_id"] = "CHG-" + short_hash(ch["dedup_key"], 12)
                ch["detected_at"], ch["detection_sources"] = now, [ch["detection_source"]]
                ch["assessment"] = assess_change(ch, ctx)
                self.store.insert_change(c, ch)
                fresh.append(ch)
                results.append({"status": "recorded", "change_id": ch["change_id"], "severity": ch["assessment"]["severity"],
                                "risk_score": ch["assessment"]["risk_score"], "review_status": ch["assessment"]["review_status"],
                                "incident_decision": ch["assessment"]["incident_decision"], "resource": f"{ch['resource_type']}:{ch['resource_id']}"})
            by_id = {r.get("change_id"): r for r in results}
            for ch in fresh:
                iid = self._group(c, ch, before, after)
                if iid:
                    ch["incident_id"] = iid
                    touched[iid] = True
                    if ch["change_id"] in by_id:
                        by_id[ch["change_id"]]["incident_id"] = iid
            for iid in touched:
                self._rebuild(c, iid, after)
            if raw_event is not None:
                self.store.log_event(c, raw_event["event_id"], "processed", f"{len(changes)} change(s) recorded", source,
                                     raw_event.get("event_name"), message_id, None, now)
        return results

    def _group(self, c, ch, before, after):
        """Join an active incident (design 7.3) or open a new one per the incident policy. Returns incident_id or None."""
        a = ch["assessment"]
        for inc in self.store.open_incidents():
            if match_change(ch, inc, self.s.window_min):
                self.store.link_incident_change(c, inc["incident_id"], ch["change_id"])
                ch["incident_id"] = inc["incident_id"]
                return inc["incident_id"]
        if a["incident_policy"] in ("auto", "escalate"):
            inc = build_incident([dict(ch, incident_id=None)], before or after, after, Context(after, before))
            self.store.save_incident(c, inc)
            self.store.link_incident_change(c, inc["incident_id"], ch["change_id"])
            ch["incident_id"] = inc["incident_id"]
            return inc["incident_id"]
        return None

    def _rebuild(self, c, iid, after):
        """Recompute an incident from all of its linked changes (pure build_incident)."""
        old = self.store.get_incident(iid)
        changes = self.store.changes_for_incident(iid)
        if not changes:
            return
        before = self.store.get_snapshot(old["meta"]["before_snapshot_id"]) if old else None
        inc = build_incident(changes, before or after, after, Context(after, before), old["findings"] if old else [])
        if old:
            inc["incident_id"], inc["status"], inc["verification"] = old["incident_id"], old["status"], old.get("verification")
            inc["timeline"] += [t for t in old["timeline"] if t["source"] in KEEP_SOURCES]
            inc["timeline"].sort(key=lambda t: parse_time(t["time"]))
            inc["detected_at"] = old.get("detected_at", inc["detected_at"])
            inc["meta"]["before_snapshot_id"] = old["meta"]["before_snapshot_id"]
        self.store.save_incident(c, inc)

    # ------------------------------------------------------------------ SQS / events
    def handle_message(self, raw, message_id=None, source="sqs"):
        t0 = time.perf_counter()
        ms = lambda: int((time.perf_counter() - t0) * 1000)
        now = utcnow_iso()
        text = raw if isinstance(raw, str) else json.dumps(raw, default=str)

        def ignore(reason, event=None, kind="ignored"):
            with self.store.tx() as c:
                if event:
                    self.store.insert_event(c, event, now)
                self.store.log_event(c, (event or {}).get("event_id"), kind, reason, source, (event or {}).get("event_name"), message_id, text, now)
            log.info("event %s: %s (%s)", kind, reason, (event or {}).get("event_id"))
            return {"status": kind, "reason": reason, "event_id": (event or {}).get("event_id"), "processing_ms": ms()}

        try:
            obj = json.loads(raw) if isinstance(raw, str) else raw
            if not isinstance(obj, dict):
                raise ValueError("not a JSON object")
        except ValueError as e:
            return ignore(f"malformed message ({e})")
        if is_guardduty(obj):
            return self._handle_finding(obj, ms)
        try:
            ev = normalize(obj)
        except Exception as e:
            return ignore(f"malformed event ({type(e).__name__}: {e})")
        if ev is None:
            return ignore("not a CloudTrail API-call event (e.g. Config item change)")
        if not ev.get("event_id"):
            return ignore("event has no event_id")
        ev["event_time"] = ev.get("event_time") or now
        if self.store.q("SELECT 1 FROM change_events WHERE event_id=?", (ev["event_id"],)):
            return ignore("event_id already processed", ev, "duplicate")
        before = self.store.latest_snapshot()
        changes, reason = event_to_changes(ev, before, None)
        if not changes:
            return ignore(reason, ev)
        after = self._snapshot_for_event()
        changes, _ = event_to_changes(ev, before, after)
        res = self.ingest_changes(changes, before, after, source, raw_event=ev, message_id=message_id)
        if res and res[0].get("status") == "duplicate" and "event_id" in res[0]:
            return {"status": "duplicate", "event_id": ev["event_id"], "processing_ms": ms()}
        inc = next((r["incident_id"] for r in res if r.get("incident_id")), None)
        return {"status": "processed", "event_id": ev["event_id"], "changes": res, "incident_id": inc,
                "severity": max((r.get("severity") for r in res if r.get("severity")), default=None,
                                key=lambda s: ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"].index(s)), "processing_ms": ms()}

    def _handle_finding(self, raw, ms):
        f = normalize_finding(raw)
        joined = next((i for i in self.store.open_incidents() if match_finding(f, i)), None)
        with self.store.tx() as c:
            if not self.store.insert_finding(c, f, joined["incident_id"] if joined else None):
                return {"status": "duplicate", "finding_id": f["finding_id"], "processing_ms": ms()}
            if joined:
                joined["findings"].append(f)
                joined["timeline"].append({"time": f["time"], "source": "GuardDuty",
                                           "text": f"{f.get('type')} on {f.get('resource_id')} (severity {f.get('severity')})"})
                joined["timeline"].sort(key=lambda x: parse_time(x["time"]))
                self.store.save_incident(c, joined)
            self.store.log_event(c, f["finding_id"], "processed", "GuardDuty finding stored", "sqs", "GuardDuty Finding", None, None, utcnow_iso())
        return {"status": "finding", "finding_id": f["finding_id"], "incident_id": joined["incident_id"] if joined else None, "processing_ms": ms()}

    def scan(self):
        """Secondary detection: diff the new snapshot against the previous one and push EVERY change through the shared pipeline."""
        prev = self.store.latest_snapshot()
        snap = self.take_snapshot()
        if prev is None:
            return {"status": "baseline_created", "snapshot_id": snap["snapshot_id"], "changes": [], "data_gaps": snap.get("data_gaps", [])}
        changes = diff_snapshots(prev, snap)
        res = self.ingest_changes(changes, prev, snap, "snapshot-diff") if changes else []
        with self.store.tx() as c:
            self.store.log_event(c, None, "processed", f"snapshot diff {prev['snapshot_id']} -> {snap['snapshot_id']}: {len(changes)} change(s)",
                                 "snapshot-diff", "scan", None, None, utcnow_iso())
        return {"status": "scanned", "snapshot_id": snap["snapshot_id"], "previous_snapshot_id": prev["snapshot_id"],
                "changes": res, "data_gaps": snap.get("data_gaps", [])}

    def consume_part1_events(self, db_path=None):
        """Read events Part 1's collector stored in AWS-CONF/data/events.db (opened read-only)."""
        path = Path(db_path or self.s.part1_events_db)
        if not path.exists():
            return {"status": "no_events_db", "path": str(path), "results": []}
        con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
        try:
            rows = con.execute("SELECT event_id, event_data FROM events ORDER BY received_at").fetchall()
        finally:
            con.close()
        results = []
        for eid, data in rows:
            try:
                raw = json.loads(data)
                raw.setdefault("event_id", eid)
                results.append(self.handle_message(raw, source="part1-events-db"))
            except Exception as e:
                self.store.record_failure("part1-events-db", eid, f"{type(e).__name__}: {e}", data, utcnow_iso())
                results.append({"status": "error", "event_id": eid, "error": str(e)})
        return {"status": "ok", "count": len(rows), "results": results}

    def poll_sqs(self, sqs, queue_url, max_messages=10, wait=20):
        """One long-poll round. A message is deleted ONLY after handle_message committed (or logged an explicit ignore)."""
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=max_messages, WaitTimeSeconds=wait,
                                   AttributeNames=["ApproximateReceiveCount"])
        out = []
        for m in resp.get("Messages", []):
            mid = m.get("MessageId")
            try:
                r = self.handle_message(m["Body"], message_id=mid)
            except Exception as e:
                log.exception("message %s failed; left on the queue for retry/DLQ", mid)
                self.store.record_failure("sqs", mid, f"{type(e).__name__}: {e}", m.get("Body"), utcnow_iso())
                out.append({"status": "error", "message_id": mid, "error": str(e)})
                continue
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            self.store.resolve_failures(mid)
            out.append(r)
        return out

    # ------------------------------------------------------------------ analyst actions
    def set_status(self, incident_id, status, user, note=None):
        if status not in INCIDENT_STATUSES:
            raise ValueError(f"status must be one of {', '.join(INCIDENT_STATUSES)}")
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise NotFound(incident_id)
        old, inc["status"] = inc["status"], status
        inc["timeline"].append({"time": utcnow_iso(), "source": "Analyst",
                                "text": f"{user} changed status {old} -> {status}" + (f": {note}" if note else "")})
        with self.store.tx() as c:
            self.store.save_incident(c, inc)
        return {"incident_id": incident_id, "status": status}

    def patch_change(self, change_id, user, review_status=None, note=None):
        ch = self.store.get_change(change_id)
        if not ch:
            raise NotFound(change_id)
        if review_status is not None:
            if review_status not in REVIEW_STATUSES:
                raise ValueError(f"review_status must be one of {', '.join(REVIEW_STATUSES)}")
            ch["assessment"]["review_status"] = review_status
        if note is not None:
            ch["note"] = f"{user}: {note}"
        with self.store.tx() as c:
            self.store.save_change(c, ch)
        return {"change_id": change_id, "review_status": ch["assessment"]["review_status"], "note": ch.get("note")}

    def escalate_change(self, change_id, user):
        """Analyst escalates a reviewable change (e.g. Medium) into an incident."""
        ch = self.store.get_change(change_id)
        if not ch:
            raise NotFound(change_id)
        if ch.get("incident_id"):
            raise Conflict(f"change already belongs to incident {ch['incident_id']}")
        after = self.store.latest_snapshot() or self.take_snapshot()
        with self.store.tx() as c:
            ch["assessment"]["incident_policy"] = "escalate"
            ch["assessment"]["incident_decision"] = f"Escalated to an incident by {user}."
            iid = self._group(c, ch, None, after)
            self.store.save_change(c, ch)
            self._rebuild(c, iid, after)
        return {"change_id": change_id, "incident_id": iid}

    # ------------------------------------------------------------------ remediation
    def fix_preview(self, incident_id):
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise NotFound(incident_id)
        out = []
        for fx in inc["recommended_fix"]:
            out.append({
                "exact_resource": fx["resource"], "action": fx["action"], "exact_change": fx["params"],
                "automatic": fx["automatic"], "manual_reason": fx.get("manual_reason"),
                "required_permissions": fx["required_permissions"],
                "identity_used": f"profile '{self.s.remediation_profile}' (separate write identity; NOT the read-only collector)",
                "expected_result": fx["expected_effect"], "possible_cost": fx["cost"],
                "how_to_verify": "approve-fix re-collects a snapshot with the read-only profile and re-runs the graph + configuration checks; or POST /incidents/{id}/reanalyze.",
                "how_to_revert": fx["rollback"] + " (POST /remediations/{action_id}/rollback; before-state is stored)",
                "condition": fx["condition"]})
        return {"incident_id": incident_id, "status": inc["status"], "remediation_mode": self.remediator.mode,
                "allowed": {"security_groups": self.s.allowed_sgs, "roles": self.s.allowed_roles, "buckets": self.s.allowed_buckets},
                "recommended_actions": inc.get("recommended_actions", []), "fixes": out}

    def approve_fix(self, incident_id, user, confirm=False):
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise NotFound(incident_id)
        if inc["status"] not in ACTIVE_INCIDENT_STATUSES:
            raise Conflict(f"incident is {inc['status']}, not active")
        fixes = [f for f in inc["recommended_fix"] if f["automatic"]]
        if not fixes:
            raise Conflict("no automatic fix available: follow the recommended actions manually")
        if not confirm:
            raise ValueError("explicit approval required: send {\"confirm\": true}")
        actions = []
        for fx in fixes:
            with self.store.tx() as c:
                aid = self.store.add_action(c, incident_id, fx["action"], fx["params"], user, "running", utcnow_iso())
            out = self.remediator.execute(fx["action"], fx["params"], incident_id, user)
            status = "failed" if not out["ok"] else ("dry_run" if out["dry_run"] else "done")
            with self.store.tx() as c:
                self.store.finish_action(c, aid, status, out, utcnow_iso())
            actions.append({"id": aid, "action": fx["action"], "status": status, "error": out["error"], "result": out.get("result")})
            if not out["ok"]:
                return {"status": "failed", "error": out["error"], "actions": actions}
        if self.remediator.mode == "dry_run":
            inc["timeline"].append({"time": utcnow_iso(), "source": "Remediation", "text":
                                    f"{user} approved the fix in DRY-RUN mode: {len(actions)} action(s) planned, nothing changed in AWS."})
            with self.store.tx() as c:
                self.store.save_incident(c, inc)
            return {"status": "dry_run", "message": "REMEDIATION_MODE=dry_run: approval recorded, nothing was changed in AWS. "
                    "Set REMEDIATION_MODE=boto3 (and the ALLOWED_* lists) to apply for real.", "actions": actions}
        return {**self._verify_and_save(inc, f"Fix applied by {user}"), "actions": actions}

    def _verify_and_save(self, inc, note):
        after = self.provider.take_snapshot()
        v = verify_incident(inc, after)
        inc["status"], inc["verification"] = v["status"], v
        inc["meta"]["after_snapshot_id"] = after["snapshot_id"]
        inc["timeline"].append({"time": utcnow_iso(), "source": "Verification", "text":
                                f"{note}. Re-scan: " + ("attack path closed and configuration clean -> resolved."
                                                        if v["ok"] else "residual issues: " + "; ".join(v["residual"]))})
        with self.store.tx() as c:
            self.store.save_snapshot(c, after)
            self.store.save_incident(c, inc)
        return {"status": v["status"], "verification": v, "incident_id": inc["incident_id"]}

    def reanalyze(self, incident_id, user="system"):
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise NotFound(incident_id)
        if inc["status"] in ("resolved", "false_positive"):
            raise Conflict(f"incident is already {inc['status']}")
        return self._verify_and_save(inc, f"Re-analysis requested by {user}")

    def rollback_action(self, action_id, user):
        a = self.store.get_action(action_id)
        if not a:
            raise NotFound(str(action_id))
        if a["status"] != "done" or not a["rollback"]:
            raise Conflict("only a completed action with a stored rollback can be rolled back")
        rb = a["rollback"]
        out = self.remediator.execute(rb["action"], rb["params"], a["incident_id"], user)
        if not out["ok"]:
            return {"status": "failed", "error": out["error"], "action_id": action_id}
        with self.store.tx() as c:
            c.execute("UPDATE remediation_actions SET status='rolled_back', finished_at=? WHERE id=?", (utcnow_iso(), action_id))
        inc = self.store.get_incident(a["incident_id"])
        after = self.provider.take_snapshot()
        inc["status"], inc["verification"] = "open", None
        inc["meta"]["after_snapshot_id"] = after["snapshot_id"]
        inc["timeline"].append({"time": utcnow_iso(), "source": "Remediation", "text":
                                f"Action {action_id} ({a['action']}) rolled back by {user}; incident re-opened."})
        with self.store.tx() as c:
            self.store.save_snapshot(c, after)
            self.store.save_incident(c, inc)
        return {"status": "rolled_back", "action_id": action_id, "incident_id": inc["incident_id"]}
