# DevFlow Sentinel

DevFlow Sentinel scans public GitHub repositories, combines findings from six scanners, and shows how much of the revision each tool covered. The console supports private scan history, Gemini-assisted triage, and JSON and CSV exports.

[Open the live console](https://devflow-sentinel.vercel.app/) · [Vercel deployment guide](PORTFOLIO-DEPLOYMENT.md) · [Release gates](RELEASE-GATES.md)

The hosted console lets visitors create an account with a username and password. Existing operators can select **Use a workspace token** to reach their original workspaces.

![DevFlow Sentinel's public sign-in screen with username, password, and account creation controls](docs/screenshots/visitor-sign-in.png)

## Features

- Scan a public GitHub repository at its default branch or a specific commit. Follow scanner progress and cancel a running scan.
- Review deduplicated findings for vulnerabilities, credential patterns, vulnerable dependencies, and Python maintainability. Filter by severity and inspect rule IDs, file locations, confidence, and remediation.
- See which checks finished, timed out, failed, or lacked coverage. Grades require full applicable coverage.
- Keep hosted reports and history private to each account. Export complete JSON reports or spreadsheet-safe CSV finding rows.
- Generate executive summaries and finding-level guidance with Gemini. The console serves local guidance when Gemini is unavailable or its quota is exhausted.

## Scanners and stack

| Scanner | Coverage |
| --- | --- |
| Semgrep | Curated static-analysis rules across supported source and configuration formats |
| Bandit | Python security patterns |
| Web Static | JavaScript, TypeScript, inline scripts, HTML, and YAML using a pinned TypeScript parser where applicable |
| Gitleaks | Credential patterns in the fetched snapshot, with matched values redacted before reports are stored |
| Radon | Python complexity and maintainability metrics |
| OSV-Scanner | Known advisories in supported dependency files, with an OSV API fallback for supported pinned dependencies |

The frontend uses HTML, CSS, and JavaScript. FastAPI runs on Python 3.14 and coordinates Git, the scanner subprocesses, coverage, and scoring. Local reports use SQLite. The hosted deployment uses Appwrite Auth, TablesDB, and Storage, and serves the console and API from the same Vercel origin. The optional Streamlit launcher embeds the local console. Docker provides a Linux runtime with the native tools bundled.

## Architecture

```mermaid
flowchart LR
    Console["Browser console"] --> API["FastAPI"]
    API --> Auth["Appwrite Auth"]
    API --> Job["Bounded scan worker"]
    Job --> Snapshot["Public GitHub snapshot"]
    Snapshot --> Scanners["Six scanners"]
    Scanners --> Report["Finding normalization, coverage, and scoring"]
    Report --> Storage["SQLite locally or private Appwrite storage on Vercel"]
    Report --> Gemini["Gemini summaries and remediation"]
    API --> Storage
```

FastAPI identifies hosted users from an Appwrite session cookie or an operator bearer token. It applies that identity to scan status, cancellation, reports, history, exports, and remediation. The Vercel deployment reserves one active scan across function instances and persists progress in Appwrite.

## Run locally

Install Git, Python 3.14, and uv. Node.js and npm are needed for the JavaScript and TypeScript portion of Web Static. For full native coverage, install Gitleaks and OSV-Scanner v2 and make them available on `PATH`. The Python lockfile includes Semgrep, Bandit, and Radon.

```powershell
git clone https://github.com/ayan625-spec/Hackathon-SHU-1.git
Set-Location Hackathon-SHU-1
git switch release/devflow-sentinel
uv sync --locked
npm.cmd install --prefix .devflow-tools --cache .devflow-tools/npm-cache --ignore-scripts --no-audit --no-fund --package-lock=false --registry https://registry.npmjs.org typescript@5.9.3
uv run --locked python main.py
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) for the console or [the local API documentation](http://127.0.0.1:8000/docs). The default local server binds to loopback and starts with SQLite at `data/scans.sqlite3`. Copy `.env.example` to a private `.env` to configure optional Gemini credentials or Appwrite mirroring. The template also lists environment variables for approved native scanner paths.

For a Linux runtime with the native scanners bundled, build and run the Docker image.

```powershell
docker build --platform linux/amd64 --tag devflow-sentinel:local .
docker run --name devflow-sentinel-local --memory 4g --cpus 2 --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,size=512m --mount source=devflow-sentinel-data,target=/var/lib/devflow -p 127.0.0.1:8088:8000 -e DEVFLOW_MODE=local -e FASTAPI_HOST=0.0.0.0 devflow-sentinel:local
```

The container serves the console at [http://127.0.0.1:8088/](http://127.0.0.1:8088/). The named volume preserves scans. For hosted setup, use the portfolio guide and the blank production environment template. The portfolio runs on Vercel Hobby with Appwrite and Gemini free-tier settings and a rolling allowance of 16 scans per 30 days. [Hosted deployment and limits](PORTFOLIO-DEPLOYMENT.md)

## Testing and release evidence

```powershell
uv run --locked python -m unittest discover -s tests -v
uv run --locked python -m tests.scanner_smoke --require-native
uv run --locked python -m tests.browser_smoke
uv run --locked python -m tests.browser_production_smoke
```

| Check | Result |
| --- | --- |
| Unit and API suite | 42 tests passed for the visitor-account release, including cookie origin validation and isolation from operator reports. |
| Production browser smoke | Separate-origin bearer sign-in, scanning, JSON export, and sign-out passed. |
| Live visitor browser | Sign-up, refresh, sign-out, and sign-in passed at a 390 px viewport. Two visitor accounts and the operator workspace were checked for isolation. |
| Live pinned Werkzeug scan | All six scanners succeeded, all five required checks passed, and the report contained 1,857 deduplicated findings. Appwrite persistence, private storage, history, JSON and CSV exports, and the Gemini summary passed. A focused follow-up verified visitor Gemini remediation after the first request used local guidance. |

The Linux and Windows release notes record tool and platform qualifications. [Earlier verification results](RELEASE-VERIFICATION.md) · [Live visitor deployment evidence](PORTFOLIO-DEPLOYMENT.md#verify-on-vercel)

## Security and limitations

- Scans use a bounded public repository snapshot and read regular Git blobs without executing repository code. Git history, LFS content, submodule contents, archives, and oversized files fall outside the scanned snapshot.
- Results depend on the configured rules, available tools, and supported languages and lockfiles. Review findings and coverage before relying on a report. The Windows native Semgrep executable may require approval under local application-control policy.
- Hosted cookie-authenticated changes require the configured HTTPS origin. Operator token digests and provider credentials belong in private configuration. Visitor accounts use usernames and passwords and have no email password reset.
- For Gemini, the app sends aggregate counts for summaries and normalized category and severity for remediation. The OSV API fallback sends pinned package names and versions.
- Free-tier quotas can pause scans or AI requests. The release gates document remaining advisories in Semgrep’s pinned transitive dependencies. [Dependency and credential notes](RELEASE-GATES.md#dependency-security)
