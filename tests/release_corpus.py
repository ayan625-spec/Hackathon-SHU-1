"""Exercise pinned public example repositories through a running DevFlow API."""
import argparse
import csv
import io
import json
import os
import time
from pathlib import Path

import httpx


EXAMPLES = {
    "pypa/sampleproject": "621e4974ca25ce531773def586ba3ed8e736b3fc",
    "nodejs/examples": "b29f1b74ed46b6df328e2c8b2d623c8fdf5ebb3f",
    "octocat/spoon-knife": "d0dd1f61b33d64e29d8bc1372a94ef6a2fee76a9",
    "nextjs/saas-starter": "6e33e58b1e553a41fe22e6b941a7229a002de361",
    "fastapi/full-stack-fastapi-template": "a79cf1cd4c4b3884b24a9361844726736ae423fb",
}


def verify(client, repository, commit):
    start = time.monotonic()
    queued = client.post("/api/scans", json={"repo_url": f"https://github.com/{repository}", "commit": commit})
    queued.raise_for_status()
    scan_id = queued.json()["id"]
    path = f"/api/scans/{scan_id}"
    while time.monotonic() - start < 330:
        status = client.get(path + "/status")
        status.raise_for_status()
        job = status.json()
        if job["state"] == "failed":
            return {"commit": commit, "error": job["message"]}
        if job["state"] == "finished":
            break
        time.sleep(2.5)
    else:
        return {"commit": commit, "error": "Timed out waiting for the report."}

    response = client.get(path)
    response.raise_for_status()
    report = response.json()
    assert report["repository"]["commit"] == commit
    assert report["repository"]["files"] > 0
    if report["coverage"]["successful"] < report["coverage"]["required"]:
        assert report["grade"] is None and report["health_score"] is None
    for result in report["findings"]:
        reference = result["file_path"]
        if reference:
            assert not reference.startswith("/") and ".." not in reference.split("/")
        assert result["line_number"] is None or result["line_number"] > 0
    history = client.get("/api/scans")
    history.raise_for_status()
    assert any(row["id"] == scan_id for row in history.json())
    json_export, csv_export = (client.get(path + "/export/" + extension) for extension in ("json", "csv"))
    json_export.raise_for_status()
    csv_export.raise_for_status()
    assert json_export.json() == report
    assert len(list(csv.DictReader(io.StringIO(csv_export.text)))) == len(report["findings"])
    return {"id": scan_id, "commit": commit, "files": report["repository"]["files"],
            "languages": report["repository"]["languages"], "coverage": report["coverage"],
            "grade": report["grade"], "counts": report["counts"], "scanners": report["scanners"],
            "findings": len(report["findings"]), "duration_seconds": report["duration"], "ai": report["ai_status"],
            "persistence": report["persistence"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--repository", action="append", choices=EXAMPLES)
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    token = os.getenv("DEVFLOW_TEST_ACCESS_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    results = {}
    with httpx.Client(base_url=options.api, timeout=20, headers=headers, follow_redirects=False, trust_env=False) as client:
        for repository in options.repository or EXAMPLES:
            try:
                result = verify(client, repository, EXAMPLES[repository])
            except (httpx.HTTPError, ValueError, KeyError, AssertionError) as error:
                result = {"commit": EXAMPLES[repository], "error": type(error).__name__}
            results[repository] = result
            print(json.dumps({"repository": repository, **result}, ensure_ascii=True), flush=True)
    if options.output:
        options.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    if any("error" in result for result in results.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
