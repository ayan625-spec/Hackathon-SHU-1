"""Run with .venv/Scripts/python.exe -m tests.browser_smoke on a Chrome-equipped host."""
import contextlib
import csv
import io
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

import httpx
import uvicorn
from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect

from app_db.database import AppwriteDatabase, ScanDatabase
from backend import main as api
from services.ai_insight_service import AIInsightService
from services.github_service import RepositoryError
from services.scan_control import check_scan
from services.scan_service import ScanService
from tests.fixtures import FAKE_PASSWORD, FAKE_TOKEN, write_fixture
from utils.process_runner import terminate_tree


def wait_for(predicate, timeout=18):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.2)
    raise AssertionError("Timed out waiting for browser or application state")


def chrome_path():
    browser = os.getenv("DEVFLOW_TEST_CHROME")
    candidates = [Path(browser)] if browser else [
        Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Google/Chrome/Application/chrome.exe",
        Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
    ]
    return next(candidate for candidate in candidates if candidate.is_file())


def debugger_port(path):
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        return lines[0] if lines and lines[0].isdecimal() else None
    except OSError:
        return None


class BrowserSmokeDatabase(ScanDatabase):
    def __init__(self, path):
        super().__init__(path)
        self.history_ready = False

    def history(self):
        if not self.history_ready:
            self.history_ready = True
            raise sqlite3.OperationalError("Controlled first history request failure")
        return super().history()


class Browser:
    def __init__(self, channel):
        self.channel = channel
        self.seq = 0
        self.errors = []

    def call(self, method, **params):
        self.seq += 1
        self.channel.send(json.dumps({"id":self.seq,"method":method,"params":params}))
        while True:
            item = json.loads(self.channel.recv(timeout=15))
            if item.get("method") == "Runtime.exceptionThrown":
                self.errors.append(item["params"]["exceptionDetails"].get("text"))
            if item.get("id") == self.seq:
                if "error" in item:
                    raise AssertionError(item["error"])
                return item.get("result",{})

    def value(self, expression):
        reply = self.call("Runtime.evaluate",expression=expression,returnByValue=True,awaitPromise=True)
        if reply.get("exceptionDetails"):
            raise AssertionError(reply["exceptionDetails"])
        return reply["result"].get("value")

    def click(self, selector):
        assert self.value(f"(() => {{const target = document.querySelector({json.dumps(selector)}); "
                          "if (!target || target.disabled) return false; target.click(); return true;})()"), selector

    def page(self, route, title):
        self.click(f'a.nav-link[href^="#{route}"]')
        wait_for(lambda: self.value(f"document.querySelector('h1')?.textContent === {json.dumps(title)}"))
        assert self.value("document.querySelector('#navigation [aria-current=page]').textContent.trim()") == title

    def type(self, selector, contents):
        return self.value(
            f"(() => {{ const node = document.querySelector({json.dumps(selector)}); "
            f"node.value = {json.dumps(contents)}; node.dispatchEvent(new Event('input', {{bubbles:true}})); }})()"
        )


@contextlib.contextmanager
def open_browser(profile, *extra_args):
    process = subprocess.Popen(
        [str(chrome_path()), "--headless=new", "--disable-gpu", "--no-first-run",
         "--disable-background-networking", "--remote-debugging-port=0",
         f"--user-data-dir={profile}", *extra_args, "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        start_new_session=os.name != "nt",
    )
    try:
        port = wait_for(lambda: debugger_port(profile / "DevToolsActivePort"))
        endpoints = httpx.get(f"http://127.0.0.1:{port}/json/list").json()
        address = next(item["webSocketDebuggerUrl"] for item in endpoints if item["type"] == "page")
        with connect(address, max_size=2**24) as channel:
            browser = Browser(channel)
            try:
                yield browser
            finally:
                with contextlib.suppress(ConnectionClosed, TimeoutError):
                    browser.call("Browser.close")
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=5)
    finally:
        if process.poll() is None:
            terminate_tree(process)


def check_console(browser, base, downloads):
    browser.call("Runtime.enable")
    browser.call("Network.enable")
    browser.call("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(downloads))
    browser.call("Emulation.setDeviceMetricsOverride",width=1440,height=1000,deviceScaleFactor=1,mobile=False)
    browser.call("Page.navigate",url=base)
    wait_for(lambda: browser.value("document.querySelector('#connection-label')?.textContent === 'API connected'"))
    assert browser.value("document.querySelector('h1').textContent") == "Security Overview"
    assert browser.value("document.querySelectorAll('#navigation a').length") == 16
    assert browser.value("document.querySelector('svg use').getAttribute('href').startsWith('/assets/icons.svg#')")
    wait_for(lambda: browser.value("Boolean(document.querySelector('#retry-history'))"))
    browser.click("#retry-history")
    wait_for(lambda: browser.value("document.querySelector('#view').innerText.includes('No scans have been saved')"))
    browser.click("#connection")
    wait_for(lambda: browser.value("document.querySelector('#connection-label').textContent === 'API connected'"))
    browser.page("scan", "New Repository Scan")
    browser.type("#repo-url","https://other.example/example/fixture")
    browser.click("#scan-form button")
    assert browser.value("document.querySelector('#repo-url').getAttribute('aria-invalid')") == "true"
    browser.type("#repo-url","https://github.com/example/missing")
    browser.click("#scan-form button")
    wait_for(lambda: browser.value("document.querySelector('#scan-progress [role=alert]')?.textContent.includes('Fixture repository was not found')"))
    browser.type("#repo-url", "https://github.com/example/cancel")
    browser.click("#scan-form button")
    wait_for(lambda: browser.value("Boolean(document.querySelector('#cancel-scan'))"))
    browser.click("#cancel-scan")
    wait_for(lambda: browser.value("document.querySelector('#scan-progress').innerText.includes('Scan cancelled.')"))
    browser.type("#repo-url","https://github.com/example/fixture")
    browser.call("Network.setBlockedURLs",urls=[f"{base}/api/scans/*/status"])
    try:
        browser.click("#scan-form button")
        wait_for(lambda: browser.value("Boolean(document.querySelector('#resume-scan'))"))
        assert browser.value("Boolean(sessionStorage.getItem('devflow-active-scan'))")
    finally:
        browser.call("Network.setBlockedURLs",urls=[])
    browser.click("#resume-scan")
    wait_for(lambda: browser.value("location.hash.startsWith('#overview/')"),timeout=105)
    wait_for(lambda: browser.value("Boolean(document.querySelector('.record'))"))
    report_id = browser.value("location.hash.split('/')[1]")
    report = httpx.get(f"{base}/api/scans/{report_id}").json()
    assert FAKE_PASSWORD not in json.dumps(report) and FAKE_TOKEN not in json.dumps(report)
    if report["coverage"]["successful"] < report["coverage"]["required"]:
        assert report["grade"] is None
    scanner_outcomes = {row["scanner"]:row["status"] for row in report["scanners"]}
    assert scanner_outcomes["bandit"] == "success" and scanner_outcomes["radon"] == "success"
    assert scanner_outcomes["gitleaks"] == "success", report["scanners"]
    assert scanner_outcomes["web-static"] == "success", report["scanners"]
    assert any(item["category"] == "secrets" and item["file_path"] == "credential.txt" for item in report["findings"])
    assert any(item["category"] == "dependency" for item in report["findings"]), report["scanners"]
    assert any(item["file_path"] == "widget.ts" and "web-dom-html-sink" in item["rule_ids"]
               for item in report["findings"])
    metric = str(report["health_score"]) if report["grade"] else "Withheld"
    assert browser.value(f"document.querySelector('.metrics .metric-value').textContent.includes({json.dumps(metric)})")
    for route, title, proof in [
        ("repository", "Repository Analysis", "Detected languages"),
        ("secrets", "Secret Detection", "github-pat"),
        ("dependencies", "Dependency Vulnerabilities", "django"),
        ("quality", "Code Quality", "radon-cc"),
        ("debt", "Technical Debt", "radon-cc"),
        ("report", "Detailed Reports", "Findings by category"),
        ("integrations", "Integration Status", "Gemini"),
        ("summary", "AI Executive Summary", "Local executive summary"),
        ("remediation", "Remediation", "Open a finding"),
    ]:
        browser.page(route,title)
        assert browser.value(f"document.querySelector('#view').innerText.includes({json.dumps(proof)})")
    browser.page("history","Scan History")
    wait_for(lambda: browser.value("Boolean(document.querySelector('.history-table a'))"))
    browser.click(".history-table a")
    wait_for(lambda: browser.value(f"location.hash === '#overview/{report_id}'"))
    browser.page("vulnerabilities","Vulnerability Findings")
    assert browser.value("Boolean(document.querySelector('[data-offset=\"40\"]:not(:disabled)'))")
    browser.click('[data-offset="40"]')
    assert browser.value("Boolean(document.querySelector('[data-offset=\"-40\"]:not(:disabled)'))")
    browser.click('[data-offset="-40"]')
    browser.type("#search","node-shell-command")
    assert browser.value("document.querySelector('#finding-results').textContent.includes('node-shell-command')")
    browser.type("#search","")
    browser.value("const severity = document.querySelector('#severity'); severity.value = 'high'; severity.dispatchEvent(new Event('change',{bubbles:true}));")
    assert browser.value("Array.from(document.querySelectorAll('#finding-results tbody .pill')).every(item => item.textContent === 'High')")
    browser.value("document.querySelector('#severity').value = ''; document.querySelector('#severity').dispatchEvent(new Event('change',{bubbles:true}));")
    browser.value("const sort = document.querySelector('#sort'); sort.value = 'file_path'; sort.dispatchEvent(new Event('change',{bubbles:true}));")
    assert browser.value("document.querySelector('#finding-results tbody tr').textContent.includes('configuration.yaml')")
    browser.type("#search","B608")
    wait_for(lambda: browser.value("Boolean(document.querySelector('[data-finding]'))"))
    browser.click("[data-finding]")
    assert browser.value("document.querySelector('dialog').open")
    assert browser.value("document.querySelector('dialog').innerText.includes('sample.py:2')")
    browser.click("#guidance")
    wait_for(lambda: browser.value("document.querySelector('#guidance-output')?.innerText.includes('Gemini is optional')"))
    browser.click("#close-finding")
    browser.type("#search","no-such-finding")
    assert browser.value("document.querySelector('#finding-results').innerText.includes('No matching findings')")
    browser.page("export","Report Export")
    for extension in ("json","csv"):
        browser.click(f"a[href$='/export/{extension}']")
        download = downloads / f"devflow-{report_id}.{extension}"
        wait_for(download.is_file)
        content = download.read_text(encoding="utf-8")
        assert FAKE_TOKEN not in content and FAKE_PASSWORD not in content
        if extension == "json":
            assert json.loads(content) == report
        else:
            assert len(list(csv.DictReader(io.StringIO(content)))) == len(report["findings"])
    browser.page("settings","Settings")
    wait_for(lambda: browser.value("document.querySelector('#view').innerText.includes('Local SQLite')"))
    browser.click("#check-tools")
    wait_for(lambda: browser.value("document.querySelector('#view').innerText.includes('Version command completed')"),timeout=75)
    assert browser.value("document.querySelector('#view').innerText.includes('Web Static')")
    browser.value("location.hash = '#overview/' + '0'.repeat(32);")
    wait_for(lambda: browser.value("Boolean(document.querySelector('#retry-report'))"))
    browser.click("#retry-report")
    wait_for(lambda: browser.value("Boolean(document.querySelector('#retry-report'))"))
    browser.page("history","Scan History")
    wait_for(lambda: browser.value("Boolean(document.querySelector('.history-table a'))"))
    browser.click(".history-table a")
    wait_for(lambda: browser.value(f"location.hash === '#overview/{report_id}'"))
    browser.call("Emulation.setDeviceMetricsOverride",width=820,height=1000,deviceScaleFactor=1,mobile=False)
    assert browser.value("document.documentElement.scrollWidth <= window.innerWidth")
    browser.call("Input.dispatchKeyEvent",type="keyDown",key="Tab",code="Tab",windowsVirtualKeyCode=9)
    browser.call("Input.dispatchKeyEvent",type="keyUp",key="Tab",code="Tab",windowsVirtualKeyCode=9)
    assert browser.value("document.activeElement !== document.body")
    browser.call("Emulation.setDeviceMetricsOverride",width=390,height=844,deviceScaleFactor=1,mobile=True)
    assert browser.value("getComputedStyle(document.querySelector('#sidebar')).visibility") == "hidden"
    browser.click("#menu-toggle")
    assert browser.value("document.querySelector('#menu-toggle').getAttribute('aria-expanded')") == "true"
    browser.click("#nav-overlay")
    assert browser.value("document.querySelector('#menu-toggle').getAttribute('aria-expanded')") == "false"
    browser.click("#menu-toggle")
    browser.page("coverage","Scanner Status & Coverage")
    wait_for(lambda: browser.value("Boolean(document.querySelector('.scanner-table'))"))
    assert browser.value("document.querySelector('#menu-toggle').getAttribute('aria-expanded')") == "false"
    assert browser.value("document.documentElement.scrollWidth <= window.innerWidth")
    assert browser.value("document.querySelector('.table-wrap').scrollWidth > document.querySelector('.table-wrap').clientWidth")
    assert not browser.errors, browser.errors
    print(json.dumps({"browser":"Chrome DevTools at 1440px, 820px and 390px", "scan_id":report_id,
                      "scanners":scanner_outcomes, "coverage":report["coverage"], "counts":report["counts"],
                      "rules":sorted({item["rule_id"] for item in report["findings"]}), "grade":report["grade"]},
                     ensure_ascii=True))


def main():
    with tempfile.TemporaryDirectory(prefix="devflow_browser_") as temporary:
        root = Path(temporary)
        fixture = root / "fixture"
        write_fixture(fixture)
        (fixture / "pagination.ts").write_text(
            "export function fixture(element: HTMLElement, value: string) {\n"
            + "  element.innerHTML = value;\n" * 42 + "}\n", encoding="utf-8",
        )

        @contextlib.contextmanager
        def snapshot(url):
            if url.endswith("/missing"):
                raise RepositoryError("Fixture repository was not found.", 404)
            if url.endswith("/cancel"):
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    check_scan()
                    time.sleep(.05)
                raise AssertionError("The browser did not cancel the fixture scan.")
            yield fixture,"fixture",{"commit":"0"*40,"tracked_entries":len(list(fixture.iterdir())),"omitted_files":0}

        with patch.dict(os.environ,{"GEMINI_API_KEY":"","GEMINI_MODEL":"","APPWRITE_API_KEY":""}):
            ai, mirror = AIInsightService(), AppwriteDatabase()
        database = BrowserSmokeDatabase(root / "scans.sqlite3")
        service = ScanService(database,mirror,ai)
        with patch.multiple(api,database=database,scan_service=service,ai=ai,appwrite=mirror), \
             patch("services.scan_service.GitHubService.snapshot",snapshot), socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            base = f"http://127.0.0.1:{listener.getsockname()[1]}"
            server = uvicorn.Server(uvicorn.Config(api.app,log_level="warning"))
            thread = threading.Thread(target=server.run,kwargs={"sockets":[listener]},daemon=True)
            thread.start()
            wait_for(lambda: server.started)
            try:
                downloads = root / "downloads"
                downloads.mkdir()
                with open_browser(root / "profile") as browser:
                    check_console(browser, base, downloads)
            finally:
                server.should_exit = True
                thread.join(timeout=10)
                service.executor.shutdown(wait=True)


if __name__ == "__main__":
    main()
