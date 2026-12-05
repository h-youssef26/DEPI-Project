"""Background workers: continuous SQS consumer and optional periodic snapshot-diff scan."""
import logging
import threading
import time

from ..common import utcnow_iso

log = logging.getLogger("cci.worker")


class SqsConsumer(threading.Thread):
    """Long-polls the queue forever. Idle cost: one request per `wait` seconds (20 s). Errors back off exponentially."""

    def __init__(self, orch, sqs, queue_url, wait=20, max_messages=10):
        super().__init__(daemon=True, name="sqs-consumer")
        self.orch, self.sqs, self.url, self.wait, self.max = orch, sqs, queue_url, wait, max_messages
        self._halt = threading.Event()
        self.status = {"running": False, "queue_url": queue_url, "polls": 0, "messages": 0, "processed": 0, "ignored": 0,
                       "duplicate": 0, "failed": 0, "last_poll": None, "last_error": None, "backoff_sec": 0}

    def stop(self):
        self._halt.set()

    def poll_once(self):
        res = self.orch.poll_sqs(self.sqs, self.url, self.max, self.wait)
        st = self.status
        st["polls"] += 1
        st["last_poll"] = utcnow_iso()
        st["messages"] += len(res)
        for r in res:
            k = {"processed": "processed", "finding": "processed", "ignored": "ignored", "duplicate": "duplicate"}.get(r["status"], "failed")
            st[k] += 1
        return res

    def run(self):
        self.status["running"] = True
        delay = 1
        while not self._halt.is_set():
            try:
                self.poll_once()
                delay = 1
                self.status["backoff_sec"] = 0
            except Exception as e:  # network / credentials / throttling: record, back off, keep running
                self.status["last_error"] = f"{type(e).__name__}: {e}"
                self.status["failed"] += 1
                self.orch.store.record_failure("sqs-poll", None, self.status["last_error"], None, utcnow_iso())
                log.warning("SQS poll failed (%s); retry in %ss", e, delay)
                self.status["backoff_sec"] = delay
                self._halt.wait(delay)
                delay = min(delay * 2, 60)
        self.status["running"] = False


class Scanner(threading.Thread):
    def __init__(self, orch, minutes):
        super().__init__(daemon=True, name="auto-scan")
        self.orch, self.minutes, self._halt = orch, minutes, threading.Event()
        self.status = {"running": False, "interval_minutes": minutes, "runs": 0, "last_run": None, "last_result": None, "last_error": None}

    def stop(self):
        self._halt.set()

    def run_once(self):
        try:
            r = self.orch.scan()
            self.status["last_result"] = {"status": r["status"], "changes": len(r["changes"])}
            self.status["last_error"] = None
        except Exception as e:
            self.status["last_error"] = f"{type(e).__name__}: {e}"
            self.orch.store.record_failure("auto-scan", None, self.status["last_error"], None, utcnow_iso())
        self.status["runs"] += 1
        self.status["last_run"] = utcnow_iso()

    def run(self):
        self.status["running"] = True
        while not self._halt.is_set():
            self.run_once()
            self._halt.wait(self.minutes * 60)
        self.status["running"] = False
