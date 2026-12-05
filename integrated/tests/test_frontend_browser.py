"""
Real-browser test of the dashboard (Playwright + Chromium) against a LIVE backend process-in-thread with MOCK AWS data.
Skipped automatically when Playwright/Chromium is not installed (pip install playwright; playwright install chromium).
"""
import threading
import time

import pytest

pw = pytest.importorskip("playwright.sync_api")
from werkzeug.serving import make_server

from cci.backend.app import create_app
from cci.backend.db import Store
from cci.common import utcnow_iso
from cci.mock import *
from cci.remediation.executor import DryRunRemediator
from cci.snapshot.provider import MockSnapshotProvider
from tests.conftest import make_settings

PW = "Browser-Passw0rd!"


@pytest.fixture(scope="module")
def live():
    s = make_settings(remediation_mode="dry_run", admin_password=PW)
    store, prov = Store(":memory:"), MockSnapshotProvider()
    app = create_app(s, store, prov, DryRunRemediator(s))
    orch = app.config["orch"]; orch.ensure_baseline()
    w = prov.world
    apply_s1(w, port=8080); apply_s2(w); apply_s3(w)
    w["resources"]["vpcs"].append({"vpc_id": "vpc-new", "cidr": "10.7.0.0/16", "tags": {}})
    orch.scan()
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {"url": f"http://127.0.0.1:{srv.server_port}", "orch": orch, "prov": prov}
    srv.shutdown()


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:
            pytest.skip(f"Chromium not available: {e}")
        yield b
        b.close()


def test_console_end_to_end(live, browser):
    page = browser.new_page(viewport={"width": 1500, "height": 950})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "fonts.g" not in m.text and "ERR_" not in m.text else None)
    page.add_init_script("window.CCI_POLL_MS = 700")
    page.goto(live["url"])

    # ---- login: wrong then right
    page.wait_for_selector("#ldlg[open]")
    page.fill("#lu", "admin"); page.fill("#lp", "wrong"); page.click("#lgo")
    page.wait_for_function("document.querySelector('#lerr').textContent.length > 0")
    errors.clear()                                              # the 401 is the expected result of the wrong password
    page.fill("#lp", PW); page.click("#lgo")
    page.wait_for_function("!document.querySelector('#ldlg').open")

    # ---- overview: real KPIs and a graph built from the snapshot (no fixed nodes)
    page.wait_for_function("document.querySelectorAll('#nl .n').length > 0")
    nodes = page.evaluate("[...document.querySelectorAll('#nl .n')].map(n => n.dataset.id)")
    assert "internet" in nodes and "ec2:i-web" in nodes and "role:AppRole" in nodes and "s3:customer-data" in nodes
    assert not any(n.startswith(("rds:", "trail:", "root", "account")) for n in nodes)         # nothing invented
    assert page.evaluate("document.querySelectorAll('#eg path.hot').length") >= 2
    assert int(page.inner_text("#k2")) >= 1 and int(page.inner_text("#k3")) >= 4
    assert "SOURCE: MOCK" in page.inner_text("#mode")
    page.screenshot(path="/tmp/cci_overview.png")
    for style in ("zones", "blue", "min", "radar"):                                            # all four graph views render the same data
        page.click(f"#gs button[data-s={style}]")
        page.wait_for_function(f"document.querySelector('#g').classList.contains('sk-{style}')")
        assert page.evaluate("document.querySelectorAll('#nl .n').length") == len(nodes)
        page.wait_for_function("[...document.querySelectorAll('#eg path')].every(p => (p.getAttribute('d')||'').length > 5)")

    # ---- incident panel from /incidents/<id>
    page.wait_for_selector("#L .inc"); page.wait_for_selector("#R #b-appr")
    assert "what happened" in page.inner_text("#R").lower()

    # ---- Changes page: filter, detail, review
    page.click("#nav button[data-pg=changes]"); page.wait_for_selector("#pg-changes tr[data-ch]")
    assert page.locator("#pg-changes tr[data-ch]").count() == 4
    page.select_option("#c-sv", "INFORMATIONAL")
    page.wait_for_function("document.querySelectorAll('#pg-changes tr[data-ch]').length === 1")
    page.click("#c-clr"); page.wait_for_function("document.querySelectorAll('#pg-changes tr[data-ch]').length === 4")
    page.locator("#pg-changes tr[data-ch]", has_text="sg-web").first.click()
    page.wait_for_selector("#mdlg[open] pre"); assert page.locator("#mdlg .dl.add").count() > 0
    page.select_option("#cr-s", "expected"); page.fill("#cr-n", "approved CAB-9"); page.click("#cr-go")
    page.wait_for_function("!document.querySelector('#mdlg').open")

    # ---- live update without any click: a new change appears in the feed
    live["orch"].handle_message(eventbridge("CreateBucket", {"bucketName": "brand-new-bucket"}, source="aws.s3", time=utcnow_iso()))
    page.click("#nav button[data-pg=overview]")
    page.wait_for_function("document.querySelector('#S').innerText.includes('brand-new-bucket')", timeout=8000)

    # ---- Incidents / Attack paths / Resources / Remediation / Operations
    page.click("#nav button[data-pg=incidents]"); page.wait_for_selector("#pg-incidents tr[data-id]")
    page.click("#nav button[data-pg=paths]"); page.wait_for_selector("#pg-paths .sub-card")
    assert "smallest fixes" in page.inner_text("#pg-paths").lower()
    page.click("#nav button[data-pg=resources]"); page.wait_for_selector("#pg-resources tr[data-id]")
    page.select_option("#r-t", "s3_bucket"); page.wait_for_function("document.querySelectorAll('#pg-resources tr[data-id]').length === 2")
    page.locator("#pg-resources tr[data-id]", has_text="customer-data").click(); page.wait_for_selector("#mdlg[open]")
    assert "attack paths through this resource" in page.inner_text("#mdlg").lower(); page.click("#mdlg [data-close]")
    page.click("#nav button[data-pg=remediation]"); page.wait_for_selector("#pg-remediation")
    rem = page.inner_text("#pg-remediation")
    assert "ALLOWED_" not in rem and "REAL AWS" not in rem and "Mode:" not in rem and "explicit approval" not in rem   # info block removed
    assert "incidents with an automatic fix" in rem.lower() and "history" in rem.lower()
    assert page.locator("#nav button[data-pg=operations]").count() == 0 and page.locator("#pg-operations").count() == 0   # Operations page removed
    page.goto(live["url"] + "#/operations"); page.wait_for_selector("#pg-overview:not([hidden])")                      # old link falls back to the overview

    # ---- Collect Changes: runs the existing ingest + scan endpoints and the new change shows up (no click on any other button)
    calls = []
    page.on("request", lambda r: calls.append((r.method, r.url.split("/", 3)[3])) if r.method == "POST" else None)
    page.once("dialog", lambda d: d.accept())
    assert page.inner_text("#aws").strip().lower().endswith("collect changes")
    live["prov"].world["resources"]["vpcs"].append({"vpc_id": "vpc-collected", "cidr": "10.9.0.0/16", "tags": {}})
    page.click("#aws"); page.wait_for_function("document.querySelector('#S').innerText.includes('vpc-collected')", timeout=10000)
    posts = [c[1] for c in calls]
    assert "ingest/part1" in posts and "scan" in posts and "snapshots/collect" not in posts and posts.index("ingest/part1") < posts.index("scan")
    page.click("#nav button[data-pg=changes]")
    page.wait_for_function("document.querySelector('#pg-changes').innerText.includes('vpc-collected')", timeout=8000); page.click("#nav button[data-pg=overview]")

    # ---- dry-run approval: preview modal, nothing changes in (mock) AWS
    page.click("#nav button[data-pg=overview]"); page.wait_for_selector("#b-appr:not([disabled])")
    page.click("#b-appr"); page.wait_for_selector("#fx-go")
    assert "dry_run" in page.inner_text("#mdlg") and "Revert" in page.inner_text("#mdlg")
    page.click("#fx-go"); page.wait_for_function("!document.querySelector('#mdlg').open")
    sg = live["prov"].world["resources"]["security_groups"][0]["rules"]
    assert any(r["open_to_internet"] and r["direction"] == "ingress" for r in sg)

    # ---- remediation in the environment -> next snapshot -> the path disappears from the graph
    hot_before = page.evaluate("document.querySelectorAll('#eg path.hot').length")
    w = live["prov"].world
    for g in w["resources"]["security_groups"]:
        g["rules"] = [r for r in g["rules"] if not (r["direction"] == "ingress" and r["open_to_internet"])]
    live["orch"].scan()
    page.wait_for_function(f"document.querySelectorAll('#eg path.hot').length < {hot_before}", timeout=8000)
    page.screenshot(path="/tmp/cci_after_fix.png")

    page.click("#lo"); page.wait_for_selector("#ldlg[open]")
    assert not errors, errors
    page.close()
