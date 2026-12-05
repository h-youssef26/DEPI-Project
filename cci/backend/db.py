"""SQLite store (design section 6: 8 tables). One transaction per message (NFR-02)."""
import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots(seq INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_id TEXT UNIQUE NOT NULL,
  taken_at TEXT, account_id TEXT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS change_events(event_id TEXT PRIMARY KEY, event_time TEXT, event_name TEXT, actor_name TEXT,
  resource_type TEXT, resource_id TEXT, source_ip TEXT, region TEXT, change_type TEXT, severity TEXT,
  data TEXT NOT NULL, received_at TEXT);
CREATE TABLE IF NOT EXISTS incidents(incident_id TEXT PRIMARY KEY, status TEXT NOT NULL, level TEXT, score INTEGER,
  change_type TEXT, root_cause_event_id TEXT, first_event_time TEXT, last_event_time TEXT,
  before_snapshot_id TEXT, after_snapshot_id TEXT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incident_events(incident_id TEXT NOT NULL, event_id TEXT NOT NULL,
  PRIMARY KEY(incident_id, event_id));
CREATE TABLE IF NOT EXISTS findings(finding_id TEXT PRIMARY KEY, type TEXT, severity TEXT, resource_id TEXT, time TEXT,
  incident_id TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS attack_paths(id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, path_id TEXT,
  kind TEXT, entry TEXT, access TEXT, nodes TEXT, snapshot_id TEXT);
CREATE TABLE IF NOT EXISTS remediation_actions(id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL,
  action TEXT, params TEXT, status TEXT, requested_by TEXT, result TEXT, before_state TEXT, rollback TEXT, error TEXT,
  created_at TEXT, finished_at TEXT);
CREATE TABLE IF NOT EXISTS changes(change_id TEXT PRIMARY KEY, dedup_key TEXT UNIQUE NOT NULL, event_id TEXT,
  resource_type TEXT, resource_id TEXT, action TEXT, summary TEXT, severity TEXT, risk_score INTEGER, review_status TEXT,
  category TEXT, incident_id TEXT, incident_decision TEXT, detection_sources TEXT, event_name TEXT, event_source TEXT,
  actor_name TEXT, source_ip TEXT, event_time TEXT, detected_at TEXT, account_id TEXT, region TEXT, detection_method TEXT,
  previous TEXT, new TEXT, data TEXT NOT NULL, note TEXT, window_start TEXT, window_end TEXT);
CREATE INDEX IF NOT EXISTS ix_changes_res ON changes(resource_type, resource_id);
CREATE INDEX IF NOT EXISTS ix_changes_time ON changes(event_time);
CREATE TABLE IF NOT EXISTS incident_changes(incident_id TEXT NOT NULL, change_id TEXT NOT NULL, PRIMARY KEY(incident_id, change_id));
CREATE TABLE IF NOT EXISTS event_log(log_id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT, message_id TEXT, source TEXT,
  status TEXT, reason TEXT, event_name TEXT, received_at TEXT, payload TEXT);
CREATE TABLE IF NOT EXISTS processing_failures(id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, message_id TEXT, error TEXT,
  payload TEXT, attempts INTEGER DEFAULT 1, first_seen TEXT, last_seen TEXT, resolved INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'analyst');
"""
J = lambda v: json.dumps(v, default=str)
L = lambda s: json.loads(s) if s else None


class Store:
    def __init__(self, path=":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.conn.executescript(SCHEMA)

    @contextmanager
    def tx(self):
        """BEGIN IMMEDIATE ... COMMIT; any exception rolls everything back."""
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise

    def q(self, sql, args=()):
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def reset(self):
        with self.tx() as c:
            for t in ("snapshots", "change_events", "incidents", "incident_events", "findings", "attack_paths",
                      "remediation_actions", "changes", "incident_changes", "event_log", "processing_failures"):
                c.execute(f"DELETE FROM {t}")

    # ---- snapshots
    def save_snapshot(self, c, snap):
        c.execute("INSERT OR IGNORE INTO snapshots(snapshot_id,taken_at,account_id,data) VALUES(?,?,?,?)",
                  (snap["snapshot_id"], snap.get("taken_at"), snap.get("account_id"), J(snap)))

    def latest_snapshot(self):
        r = self.q("SELECT data FROM snapshots ORDER BY seq DESC LIMIT 1")
        return L(r[0]["data"]) if r else None

    def get_snapshot(self, sid):
        r = self.q("SELECT data FROM snapshots WHERE snapshot_id=?", (sid,))
        return L(r[0]["data"]) if r else None

    def list_snapshots(self):
        return [dict(r) for r in self.q("SELECT seq,snapshot_id,taken_at,account_id FROM snapshots ORDER BY seq DESC")]

    # ---- events
    def insert_event(self, c, e, received_at):
        """Returns False if event_id already exists (idempotency, NFR-03)."""
        try:
            c.execute("INSERT INTO change_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (
                e["event_id"], e.get("event_time"), e.get("event_name"), (e.get("actor") or {}).get("name"),
                (e.get("resource") or {}).get("type"), (e.get("resource") or {}).get("id"), e.get("source_ip"),
                e.get("region"), e.get("change_type"), e.get("severity"), J(e), received_at))
            return True
        except sqlite3.IntegrityError:
            return False

    def events_for_incident(self, iid):
        rows = self.q("SELECT e.data FROM change_events e JOIN incident_events ie ON ie.event_id=e.event_id "
                      "WHERE ie.incident_id=?", (iid,))
        return [L(r["data"]) for r in rows]

    # ---- incidents
    def open_incidents(self):
        return [L(r["data"]) for r in self.q("SELECT data FROM incidents WHERE status IN ('open','under_review','in_progress') ORDER BY last_event_time")]

    def save_incident(self, c, inc, snapshot_id_for_paths=None):
        c.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(incident_id) DO UPDATE SET "
                  "status=excluded.status, level=excluded.level, score=excluded.score, change_type=excluded.change_type, "
                  "root_cause_event_id=excluded.root_cause_event_id, first_event_time=excluded.first_event_time, "
                  "last_event_time=excluded.last_event_time, before_snapshot_id=excluded.before_snapshot_id, "
                  "after_snapshot_id=excluded.after_snapshot_id, data=excluded.data",
                  (inc["incident_id"], inc["status"], inc["risk"]["level"], inc["risk"]["score"], inc["change_type"],
                   inc["root_cause_event_id"], inc["first_event_time"], inc["last_event_time"],
                   inc["meta"]["before_snapshot_id"], inc["meta"]["after_snapshot_id"], J(inc)))
        for eid in inc["meta"]["event_ids"]:
            c.execute("INSERT OR IGNORE INTO incident_events VALUES(?,?)", (inc["incident_id"], eid))
        c.execute("DELETE FROM attack_paths WHERE incident_id=?", (inc["incident_id"],))
        d = inc["attack_path_delta"]
        for kind, paths in (("new", d["new_paths"]), ("closed", d["closed_paths"])):
            for p in paths:
                c.execute("INSERT INTO attack_paths(incident_id,path_id,kind,entry,access,nodes,snapshot_id) VALUES(?,?,?,?,?,?,?)",
                          (inc["incident_id"], p["id"], kind, p.get("exposure"), "/".join(p.get("access_levels", [])),
                           J(p["nodes"]), d["after_snapshot"]))

    def get_incident(self, iid):
        r = self.q("SELECT data FROM incidents WHERE incident_id=?", (iid,))
        return L(r[0]["data"]) if r else None

    def list_incidents(self, status=None, level=None):
        sql, args = "SELECT data FROM incidents WHERE 1=1", []
        if status:
            sql += " AND status=?"; args.append(status)
        if level:
            sql += " AND level=?"; args.append(level.upper())
        sql += " ORDER BY last_event_time DESC"
        return [L(r["data"]) for r in self.q(sql, args)]

    # ---- findings
    def insert_finding(self, c, f, incident_id=None):
        try:
            c.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?)", (f["finding_id"], f.get("type"), f.get("severity"),
                      f.get("resource_id"), f.get("time"), incident_id, J(f)))
            return True
        except sqlite3.IntegrityError:
            return False

    # ---- remediation actions
    def add_action(self, c, iid, action, params, user, status="running", created_at=None):
        cur = c.execute("INSERT INTO remediation_actions(incident_id,action,params,status,requested_by,created_at) VALUES(?,?,?,?,?,?)",
                        (iid, action, J(params), status, user, created_at))
        return cur.lastrowid

    def finish_action(self, c, aid, status, out, finished_at):
        c.execute("UPDATE remediation_actions SET status=?, result=?, before_state=?, rollback=?, error=?, finished_at=? WHERE id=?",
                  (status, J(out.get("result")), J(out.get("before_state")), J(out.get("rollback")), out.get("error"), finished_at, aid))

    def _action(self, r):
        d = dict(r)
        for k in ("params", "result", "before_state", "rollback"):
            d[k] = L(d[k])
        return d

    def get_action(self, aid):
        r = self.q("SELECT * FROM remediation_actions WHERE id=?", (aid,))
        return self._action(r[0]) if r else None

    def list_actions(self, incident_id=None):
        sql = "SELECT * FROM remediation_actions" + (" WHERE incident_id=?" if incident_id else "") + " ORDER BY id DESC"
        return [self._action(r) for r in self.q(sql, (incident_id,) if incident_id else ())]

    # ---- users
    def upsert_user(self, username, password_hash, role="analyst"):
        with self.tx() as c:
            c.execute("INSERT INTO users VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, role=excluded.role",
                      (username, password_hash, role))

    def get_user(self, username):
        r = self.q("SELECT * FROM users WHERE username=?", (username,))
        return dict(r[0]) if r else None

    # ---- changes (every detected change is persisted; nothing is dropped)
    CH_COLS = ("change_id", "dedup_key", "event_id", "resource_type", "resource_id", "action", "summary", "severity",
               "risk_score", "review_status", "category", "incident_id", "incident_decision", "detection_sources", "event_name",
               "event_source", "actor_name", "source_ip", "event_time", "detected_at", "account_id", "region",
               "detection_method", "previous", "new", "data", "note", "window_start", "window_end")

    def insert_change(self, c, ch):
        """ch: full change dict incl. assessment. False if dedup_key already exists."""
        a = ch["assessment"]
        row = {"change_id": ch["change_id"], "dedup_key": ch["dedup_key"], "event_id": ch.get("event_id"),
               "resource_type": ch["resource_type"], "resource_id": ch["resource_id"], "action": ch["action"],
               "summary": ch["summary"], "severity": a["severity"], "risk_score": a["risk_score"],
               "review_status": a["review_status"], "category": a["category"], "incident_id": ch.get("incident_id"),
               "incident_decision": a["incident_decision"], "detection_sources": J(ch["detection_sources"]),
               "event_name": ch.get("event_name"), "event_source": ch.get("event_source"),
               "actor_name": (ch.get("actor") or {}).get("name"), "source_ip": ch.get("source_ip"),
               "event_time": ch["event_time"], "detected_at": ch["detected_at"], "account_id": ch.get("account_id"),
               "region": ch.get("region"), "detection_method": ch.get("detection_method"),
               "previous": J(ch.get("previous")), "new": J(ch.get("new")), "data": J(ch), "note": None,
               "window_start": ch.get("window_start"), "window_end": ch.get("window_end")}
        try:
            c.execute(f"INSERT INTO changes({','.join(self.CH_COLS)}) VALUES({','.join('?' * len(self.CH_COLS))})",
                      [row[k] for k in self.CH_COLS])
            return True
        except sqlite3.IntegrityError:
            return False

    def save_change(self, c, ch):
        """Update an existing change (merge of sources, incident link, review status)."""
        a = ch["assessment"]
        c.execute("UPDATE changes SET severity=?, risk_score=?, review_status=?, incident_id=?, incident_decision=?, "
                  "detection_sources=?, previous=?, new=?, data=?, note=? WHERE change_id=?",
                  (a["severity"], a["risk_score"], a["review_status"], ch.get("incident_id"), a["incident_decision"],
                   J(ch["detection_sources"]), J(ch.get("previous")), J(ch.get("new")), J(ch), ch.get("note"), ch["change_id"]))

    def has_change(self, dedup_key):
        return bool(self.q("SELECT 1 FROM changes WHERE dedup_key=?", (dedup_key,)))

    def get_change(self, cid):
        r = self.q("SELECT data, note FROM changes WHERE change_id=?", (cid,))
        if not r:
            return None
        d = L(r[0]["data"]); d["note"] = r[0]["note"]
        return d

    def find_merge_candidates(self, rtype, rid):
        rows = self.q("SELECT data FROM changes WHERE resource_type=? AND resource_id=? ORDER BY event_time DESC LIMIT 25", (rtype, rid))
        return [L(r["data"]) for r in rows]

    def changes_for_incident(self, iid):
        rows = self.q("SELECT c.data FROM changes c JOIN incident_changes ic ON ic.change_id=c.change_id WHERE ic.incident_id=? ORDER BY c.event_time", (iid,))
        return [L(r["data"]) for r in rows]

    def link_incident_change(self, c, iid, cid):
        c.execute("INSERT OR IGNORE INTO incident_changes VALUES(?,?)", (iid, cid))
        c.execute("UPDATE changes SET incident_id=? WHERE change_id=?", (iid, cid))

    def list_changes(self, severity=None, resource_type=None, source=None, review_status=None, action=None, q=None,
                     incident_id=None, resource_id=None, limit=100, offset=0):
        sql, args = "SELECT * FROM changes WHERE 1=1", []
        for col, v in (("severity", severity and severity.upper()), ("resource_type", resource_type), ("review_status", review_status),
                       ("action", action), ("incident_id", incident_id), ("resource_id", resource_id)):
            if v:
                sql += f" AND {col}=?"; args.append(v)
        if source:
            sql += " AND detection_sources LIKE ?"; args.append(f'%"{source}"%')
        if q:
            sql += " AND (summary LIKE ? OR resource_id LIKE ? OR actor_name LIKE ? OR event_name LIKE ?)"; args += [f"%{q}%"] * 4
        total = self.q(sql.replace("SELECT *", "SELECT COUNT(*) n"), args)[0]["n"]
        sql += " ORDER BY event_time DESC, rowid DESC LIMIT ? OFFSET ?"
        rows = []
        for r in self.q(sql, args + [limit, offset]):
            d = dict(r); d["detection_sources"] = L(d["detection_sources"])
            for k in ("previous", "new", "data"):
                d.pop(k, None)
            rows.append(d)
        return rows, total

    # ---- event log / failures
    def log_event(self, c, event_id, status, reason, source, event_name=None, message_id=None, payload=None, received_at=None):
        c.execute("INSERT INTO event_log(event_id,message_id,source,status,reason,event_name,received_at,payload) VALUES(?,?,?,?,?,?,?,?)",
                  (event_id, message_id, source, status, reason, event_name, received_at, (payload or "")[:4000]))

    def list_event_log(self, status=None, limit=100):
        sql, a = "SELECT * FROM event_log" + (" WHERE status=?" if status else "") + " ORDER BY log_id DESC LIMIT ?", ([status] if status else []) + [limit]
        return [dict(r) for r in self.q(sql, a)]

    def record_failure(self, source, message_id, error, payload, now):
        with self.tx() as c:
            r = c.execute("SELECT id, attempts FROM processing_failures WHERE message_id=? AND resolved=0", (message_id,)).fetchone() if message_id else None
            if r:
                c.execute("UPDATE processing_failures SET attempts=?, last_seen=?, error=? WHERE id=?", (r["attempts"] + 1, now, error, r["id"]))
            else:
                c.execute("INSERT INTO processing_failures(source,message_id,error,payload,attempts,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)",
                          (source, message_id, error, (payload or "")[:4000], 1, now, now))

    def resolve_failures(self, message_id):
        if message_id:
            with self.tx() as c:
                c.execute("UPDATE processing_failures SET resolved=1 WHERE message_id=?", (message_id,))

    def list_failures(self, limit=100):
        return [dict(r) for r in self.q("SELECT * FROM processing_failures ORDER BY id DESC LIMIT ?", (limit,))]
