"""Verify a real portfolio deployment with two application bearer identities."""

import argparse
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from dotenv import dotenv_values

from app_db.verify_staging import StagingVerificationError, _check_gemini, _check_reports, _expect, _wait_for_report


def verify(origin, settings, repo_url, commit):
    parsed = urlsplit(origin)
    if (parsed.scheme != "https" or not (parsed.hostname or "").endswith(".vercel.app")
            or parsed.username is not None or origin != f"https://{parsed.netloc}"):
        raise StagingVerificationError("Use the HTTPS Vercel project URL without a path or trailing slash.")
    names = ("DEVFLOW_SMOKE_OWNER", "DEVFLOW_SMOKE_OWNER_TOKEN", "DEVFLOW_SMOKE_OTHER_TOKEN")
    if not all(settings.get(name) for name in names):
        raise StagingVerificationError("Configure the test owner and both test tokens in the private environment file.")
    owner, token, other_token = (settings[name] for name in names)
    if token == other_token:
        raise StagingVerificationError("Use two distinct test tokens.")
    owner_auth = {"Authorization": f"Bearer {token}"}
    other_auth = {"Authorization": f"Bearer {other_token}"}
    with httpx.Client(base_url=origin, timeout=30, follow_redirects=False, trust_env=False) as client:
        health = _expect(client.get("/health"), 200, "Hosted health check")
        if health.json().get("status") != "healthy":
            raise StagingVerificationError("Vercel did not return the application's health result.")
        console = _expect(client.get("/"), 200, "Hosted console")
        if "DevFlow Sentinel" not in console.text:
            raise StagingVerificationError("Vercel did not serve the DevFlow Sentinel console.")
        _expect(client.get("/assets/console.js"), 200, "Hosted console asset")
        _expect(client.get("/api/settings"), 401, "Hosted bearer authentication")
        diagnostics = _expect(client.get("/api/tools", headers=owner_auth), 200, "Hosted scanner diagnostics").json()
        if len(diagnostics) != 7 or any(check["status"] != "success" for check in diagnostics):
            raise StagingVerificationError("At least one hosted scanner or Git diagnostic did not pass.")
        submission = _expect(client.post("/api/scans", headers=owner_auth,
                                         json={"repo_url": repo_url, "commit": commit}), 202, "Hosted scan creation").json()
        scan_id = submission["id"]
        path = f"/api/scans/{scan_id}"
        _wait_for_report(client, path, owner_auth)
        report = _check_reports(client, path, scan_id, owner, commit, owner_auth, other_auth)
        if (report["coverage"]["successful"] != 5 or report["coverage"]["required"] != 5 or not report["findings"]
                or len(report["scanners"]) != 6 or any(scanner["status"] != "success" for scanner in report["scanners"])):
            raise StagingVerificationError("The hosted scan did not achieve full coverage and real findings.")
        _check_gemini(client, report, owner_auth, other_auth)
    print(f"Verified {origin}: six active scanners, 5/5 required coverage, {len(report['findings'])} findings, "
          "Gemini summary and remediation, Appwrite storage and history, isolation, and both exports.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin")
    parser.add_argument("--env-file", type=Path, default=Path(".env.vercel-local"))
    parser.add_argument("--repo", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    try:
        verify(args.origin, dotenv_values(args.env_file, interpolate=False), args.repo, args.commit)
    except StagingVerificationError as error:
        parser.exit(1, f"Hosted verification failed: {error}\n")
    except (httpx.HTTPError, KeyError, ValueError, OSError) as error:
        parser.exit(1, f"Hosted verification failed ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()
