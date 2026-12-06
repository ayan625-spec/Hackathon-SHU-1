"""Serve the Vercel build and production API on separate loopback HTTPS origins."""
import base64
import contextlib
import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

import httpx
import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from tests.browser_smoke import open_browser, wait_for
from tests.test_production import AppwriteMock, OWNER, TOKENS, production_api


def certificate(root):
    openssl = shutil.which("openssl")
    if openssl is None and os.name == "nt":
        openssl = str(Path(shutil.which("git")).parents[1] / "usr" / "bin" / "openssl.exe")
    key, cert = root / "key.pem", root / "cert.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    pem = subprocess.check_output([openssl, "x509", "-in", str(cert), "-pubkey", "-noout"])
    spki = subprocess.run([openssl, "pkey", "-pubin", "-outform", "DER"],
                          input=pem, check=True, capture_output=True).stdout
    return key, cert, base64.b64encode(hashlib.sha256(spki).digest()).decode()


def bind(listener):
    listener.bind(("127.0.0.1", 0))
    return f"https://127.0.0.1:{listener.getsockname()[1]}"


@contextlib.contextmanager
def serve(app, listener, key, cert):
    config = uvicorn.Config(app, ssl_keyfile=key, ssl_certfile=cert, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        wait_for(lambda: server.started)
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=15)


def check_console(browser, frontend, downloads):
    browser.call("Runtime.enable")
    browser.call("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(downloads))
    browser.call("Page.navigate", url=frontend + "/")
    wait_for(lambda: browser.value("document.querySelector('#workspace-access')?.open"))
    browser.type("#access-token", "x" * 43)
    browser.click("#access-form button")
    wait_for(lambda: browser.value("document.querySelector('#access-error')?.textContent.includes('valid')"))
    browser.type("#access-token", TOKENS[OWNER])
    browser.click("#access-form button")
    wait_for(lambda: browser.value("document.querySelector('#connection-label')?.textContent === 'API connected'"))
    browser.page("scan", "New Repository Scan")
    browser.type("#repo-url", "https://github.com/example/fixture")
    browser.click("#scan-form button")
    wait_for(lambda: browser.value("location.hash.startsWith('#overview/')"))
    wait_for(lambda: browser.value("Boolean(document.querySelector('.record'))"))
    browser.page("export", "Report Export")
    browser.click("a[href$='/export/json']")

    def downloaded_report():
        path = next(downloads.glob("devflow-*.json"), None)
        if path:
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (FileNotFoundError, PermissionError, ValueError):
                return None
        return None

    assert wait_for(downloaded_report)["user_id"] == OWNER
    browser.click("#sign-out")
    wait_for(lambda: browser.value("document.querySelector('#workspace-access')?.open"))
    assert not browser.errors, browser.errors


def main():
    with tempfile.TemporaryDirectory(prefix="devflow_prod_browser_") as temporary, \
         socket.socket() as api_socket, socket.socket() as web_socket:
        root = Path(temporary)
        key, cert, pin = certificate(root)
        backend_origin, frontend_origin = bind(api_socket), bind(web_socket)
        shutil.copytree("frontend", root / "frontend", ignore=shutil.ignore_patterns("__pycache__"))
        subprocess.run([shutil.which("node"), str(root / "frontend" / "build.mjs")],
                       env={**os.environ, "DEVFLOW_PUBLIC_API_ORIGIN": backend_origin}, check=True)
        frontend = FastAPI()
        vercel = json.loads(Path("vercel.json").read_text(encoding="utf-8"))
        headers = {item["key"]: item["value"] for rule in vercel["headers"] if rule["source"] == "/(.*)"
                   for item in rule["headers"]}
        assert "Content-Security-Policy" in headers

        @frontend.middleware("http")
        async def set_deployment_headers(request, call_next):
            response = await call_next(request)
            response.headers.update(headers)
            return response

        frontend.mount("/", StaticFiles(directory=root / ".vercel-static", html=True))
        api = production_api(frontend_origin)
        api.database.client.close()
        provider = httpx.Client(base_url="https://database.example.invalid/v1",
                                transport=httpx.MockTransport(AppwriteMock()))
        api.database.client = provider

        # Serve a separate empty snapshot, away from test TLS keys and the generated frontend.
        fixture = root / "fixture"
        fixture.mkdir()

        @contextlib.contextmanager
        def fixture_snapshot(_):
            yield fixture, "fixture", {"commit": "a" * 40, "tracked_entries": 0, "omitted_files": 0}

        profile, downloads = root / "browser-profile", root / "downloads"
        downloads.mkdir()
        with provider, patch("services.scan_service.GitHubService.snapshot", fixture_snapshot), \
             serve(api.app, api_socket, key, cert), serve(frontend, web_socket, key, cert):
            with open_browser(profile, f"--ignore-certificate-errors-spki-list={pin}") as browser:
                check_console(browser, frontend_origin, downloads)
    print("Production frontend sign-in, authenticated cross-origin scan, JSON export and sign-out passed.")


if __name__ == "__main__":
    main()
