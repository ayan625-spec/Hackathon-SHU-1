# DevFlow Sentinel

DevFlow Sentinel scans public GitHub repositories and reports findings alongside scanner coverage. The responsive HTML, CSS and JavaScript console is served by FastAPI and has no Node dependencies. A Streamlit launcher remains available on port 8501.

For the Vercel Hobby candidate, see [Zero-cost portfolio deployment](PORTFOLIO-DEPLOYMENT.md). For the Docker fallback and Appwrite setup, see [Production deployment](DEPLOYMENT.md).
For the latest tested release gates, see [Release verification](RELEASE-VERIFICATION.md).

## Architecture

The static console submits a repository revision to FastAPI and polls the scan job. A bounded worker pool fetches an HTTPS Git snapshot and stages its regular files. The scanner orchestrator runs applicable tools, merges their findings and records each coverage outcome. The scoring service grades snapshots with complete required coverage. Local mode writes reports to SQLite. The deployed API uses owner-scoped Appwrite rows and private report files. Gemini receives normalized report context only when configured.

**Portfolio summary.** Built a DevSecOps scanner that orchestrates six analysis tools, reports coverage and deduplicated findings, and provides an authenticated FastAPI dashboard with private Appwrite storage, exportable reports, and Gemini-assisted remediation.

## Windows setup

Open PowerShell in the repository root. Use Python 3.14.10, Git for Windows and uv. The committed lockfile contains the Python dependencies. Keep an existing working virtual environment in place.

```powershell
& .\.venv\Scripts\python.exe --version
uv sync --locked --python 3.14.10
git --version
```

Install the native scanners only if they are missing and your workstation policy permits them.

```powershell
winget install --id Gitleaks.Gitleaks --exact --source winget
winget install --id Google.OSVScanner --exact --source winget
gitleaks version
osv-scanner --version
```

Bandit and Radon run as modules with the virtual environment's Python. Semgrep comes from the locked Python dependencies and still requires its native core. If Windows Application Control blocks a native executable, Settings shows its availability, and scan reports record the impact on coverage. Administrators can provision approved binaries with the absolute path settings in `.env.example`.

Web Static runs HTML and YAML checks with Python. For its optional JavaScript, TypeScript and inline script checks, install Microsoft’s pinned TypeScript parser with Node.js and npm available:

```powershell
npm.cmd install --prefix .devflow-tools --cache .devflow-tools/npm-cache --ignore-scripts --no-audit --no-fund --package-lock=false --registry https://registry.npmjs.org typescript@5.9.3
```

This is a scanner-side tool stored in the ignored `.devflow-tools` directory. It parses source syntax without running scripts, invoking a compiler build, loading repository configuration or resolving imports.

## Start the application

The API and redesigned console are both on port 8000.

```powershell
& .\.venv\Scripts\python.exe main.py
```

Open [the console](http://127.0.0.1:8000/). The [API documentation](http://127.0.0.1:8000/docs) and [health endpoint](http://127.0.0.1:8000/health) are available on the same server.

The Streamlit launcher is optional. In a second PowerShell window, run the following command.

```powershell
& .\.venv\Scripts\python.exe -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501 --server.headless true
```

Open [the Streamlit launcher](http://127.0.0.1:8501/). It embeds the FastAPI console using `BACKEND_URL`. Use `FASTAPI_PORT` and `BACKEND_URL` together if you change the port. Local mode binds to loopback by default and has no sign-in requirement. For multi-user access, use the authenticated production configuration.

## Run the Linux container locally

```powershell
docker build --platform linux/amd64 --tag devflow-sentinel:local .
docker run --name devflow-sentinel-local --memory 4g --cpus 2 --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,size=512m --mount source=devflow-sentinel-data,target=/var/lib/devflow -p 127.0.0.1:8088:8000 -e DEVFLOW_MODE=local -e FASTAPI_HOST=0.0.0.0 devflow-sentinel:local
```

Open [the container console](http://127.0.0.1:8088/). The named volume holds SQLite data. Run `docker start devflow-sentinel-local` to restart the same container after stopping it. Supply optional credentials with `--env-file` when creating the container. The application process runs as UID 10001. The managed cloud runtime is described in the deployment guide.

## Scan scope and scoring

- Git fetches a shallow snapshot of the public default branch. The service disables redirects, credentials, templates and non-HTTPS protocols, then reads regular blobs without checking out or running repository code. Limits are 48 MiB of cloned data, 32 MiB of expanded file contents, 12,000 entries and 4 MiB per file. Symlinks, submodules, Git LFS pointers, unsafe paths and oversize files are recorded as omissions.
- Semgrep runs bundled rules for Python, JavaScript, TypeScript, HTML, YAML, Terraform, Dockerfiles, Go, Ruby and Java. The curated rules cover patterns related to dynamic SQL, shell commands, DOM rendering and unsafe configuration. Bandit provides Python security checks, and Radon measures Python complexity and maintainability. Findings require review and the rules are limited to their configured patterns.
- Web Static independently checks selected dynamic SQL, shell calls, DOM rendering, insecure script and CSS transport, and YAML privilege configuration. Dynamic patterns require developer review. Its status is supplemental to required Semgrep coverage.
- Gitleaks scans files in the snapshot with trusted defaults. Scan history, Git history, Git LFS objects, submodule content and archive contents are outside the secret scanner's scope. Reports persist credential patterns and file references with matched values removed.
- Native OSV-Scanner v2 checks supported dependency files with resolution and Go call analysis disabled. If its executable is unavailable, the API fallback can query OSV for pinned packages in npm lockfiles, pinned Python requirements, uv, Poetry, Pipenv, PDM, pylock.toml, Cargo and Composer lockfiles. The fallback sends package names and versions to OSV. It does not install dependencies. Unsupported or unresolved dependency inputs and unavailable advisory detail are reported as coverage gaps. OSV requires access to its advisory service.
- Scan policy comes from server-owned configuration. Semgrep and OSV ignore repository suppression settings. The snapshot marks a root `.gitleaksignore` as an omitted entry so Gitleaks cannot load it as a baseline. The coverage audit includes that omission when evaluating a grade.
- Coverage is the percentage of required scanners that completed. Reports distinguish partial coverage, timeouts, failures and unavailable tools. Each scanner reports duration, target count, raw finding count, exit code where available and a diagnostic. Findings preserve contributing scanner and rule IDs and include a fingerprint tied to the reported location and rule. Grades require applicable static analysis, successful required checks and no known gaps from omitted entries, unsupported source languages or unrated dependency advisories. A lockfile covers matching ecosystem declarations in the same directory. Workspace layouts without a local lockfile can therefore yield an incomplete dependency report.
- The observed score starts at 100. Per-finding deductions are 15 for critical (cap 60), 5 for high (cap 30), 2 for medium (cap 20), 0.5 for low (cap 10) and 20 per secret (cap 40). Static security findings use 50% of the deduction for low confidence and 80% for medium confidence. High and unknown confidence use the full deduction. Each secret receives a single deduction. Informational and code-quality findings carry no deduction. Grade cutoffs are A ≥ 90, B ≥ 75, C ≥ 60 and D ≥ 40. Static analysis reflects the configured rules and scanned revision.

## Storage and integrations

Scan reports are saved to local SQLite at `data/scans.sqlite3`. Set `DEVFLOW_DB_PATH` to choose another path. The first connection migrates existing reports in place and enables WAL for concurrent access. Keep the SQLite database on a local filesystem or a Docker volume. Scan History shows the latest 100 saved reports. JSON exports include the full report, and CSV exports provide spreadsheet-safe finding rows.

To configure optional integrations, create a private `.env` from `.env.example` and restart the API.

- **Gemini** uses `GEMINI_API_KEY` and `GEMINI_MODEL` for executive summaries and additional remediation guidance. Select a model that the project's Models API lists with `generateContent` support. The API sends aggregate counts for summaries and normalized category and severity for remediation. Local summaries and rule-specific remediation remain available when Gemini is disabled or fails. Check Integration Status after a report attempts Gemini. [Google Models API](https://ai.google.dev/api/models)
- **Appwrite** accepts an optional mirror of each report using the `APPWRITE_*` settings. Use an HTTPS endpoint and a scoped API key. The collection should accept `scan_id`, `user_id`, `repo_url`, `repo_name`, `scanned_at`, nullable `health_score` and `grade`, `total_findings`, `critical_count`, `high_count`, `medium_count`, `low_count`, `findings_json`, `ai_summary` and `scan_duration`. Reports show mirror failures and the local history remains available.

## Tests

```powershell
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
& .\.venv\Scripts\python.exe -m tests.scanner_smoke
& .\.venv\Scripts\python.exe -m tests.browser_smoke
```

The unit and API suite uses temporary directories and SQLite, with provider substitutes where needed. The scanner test uses real tools and OSV with static synthetic inputs, a fake credential and a clean control. Add `--require-native` to check that both the native Semgrep and native OSV engines run. The browser test uses an installed Chrome or Edge, real local scanners, OSV and a temporary test server. It covers navigation, scan retries, history, coverage, findings, remediation, export and desktop and mobile interactions.
