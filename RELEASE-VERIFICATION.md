# DevFlow Sentinel release verification

6 December 2026 PKT · `develop`

## Release decision

Hold public release pending the live Appwrite staging check and review of the remaining Semgrep transitive dependency advisories. Gemini remains optional and local guidance remains available. Windows can serve the console and perform repository scans, with a coverage qualification for the native Semgrep core.

## Changes in this pass

- Semgrep and OSV use server-owned scan policy. The snapshot records a root Gitleaks suppression file as omitted. The pipeline retains each source rule after deduplication, and fixture assertions verify those rules and their locations.
- The scan service interrupts queued and scanning jobs during shutdown. The backend waits for cancellation and process cleanup. The local and Linux runtime smoke tests exercise this behavior.
- Appwrite adds a nullable `report_sha256` column for new reports, validates it on reads and retains identity and ownership checks for historical reports. It preserves the uploaded report when a publication response is lost. The deployment guide includes an operator-managed retention and reconciliation procedure.
- Gemini uses the Developer API explicitly and distinguishes an HTML response from its normal provider errors. A verification command lists the configured account’s available models and sends a synthetic test only when an available model is configured. Provider bodies stay out of settings and reports.
- The console uses stronger text, field and focus contrast and renders missing history metadata without misleading values. Verified contrast samples for muted text, teal button text, field boundaries and navigation focus were 5.45:1, 6.36:1, 3.55:1 and 8.29:1 respectively.
- Settings now checks the installed Semgrep core directly. The previous CLI version probe could time out despite successful scans. The direct probe completed in 0.4 s during diagnosis and preserves native startup failures in the diagnostic status.
- The refreshed dependency lock reduced native OSV results from 144 to 6 across the lockfile. The refreshed result had four medium and two high findings. Semgrep 1.188.0 still directly requires the affected `mcp` 1.29.0 and `wcmatch` 8.5.2 versions under upstream constraints. Review and retest with an upstream release that permits both fixes before a public deployment.
- The Dockerfile builds Git 2.56.1 from the checksum-pinned upstream source and copies the resulting tools into the runtime stage. This replaces Debian’s older Git package and picks up the November 2026 security fixes. [Git source releases](https://git-scm.com/install/source.html) · [Git security release](https://github.blog/open-source/git/git-security-vulnerabilities-announced-7/) · [Debian Git status](https://security-tracker.debian.org/tracker/source-package/git)
- The Linux image installs only the TypeScript parser and license files from the npm package. The Docker build can accept the exact Semgrep wheel from a named context and verifies its hash against the lock. The GitHub Actions workflow reproduces static builds, Linux image builds, scanner fixture tests and the container persistence smoke test.

## Hosting and provider checks

| Area | Status | Evidence and remaining work |
| --- | --- | --- |
| Vercel build and configuration | VERIFIED PASS | Generated 55,125 bytes of static output locally with Node 26.13.0 and validated `vercel.json` against Vercel’s published schema. The console and its HTTPS API origin are static files. [Vercel project configuration](https://vercel.com/docs/project-configuration/vercel-json) |
| Render configuration | VERIFIED PASS | Validated `render.yaml` against Render’s published schema. The definition uses one 2 vCPU / 4 GB Docker service, `PORT`, and `/health`. Hosted capacity and cold starts require staging. [Render Blueprint specification](https://render.com/docs/blueprint-spec) |
| Gemini fallback and prompt privacy | VERIFIED PASS | Tests verified deterministic remediation and aggregate summaries, sanitized errors, and normalized prompts. |
| Live Gemini generation | BLOCKED | Both the Google SDK and direct HTTPS returned HTTP 400 `text/html` with the configured key. The credential-free control returned HTTP 403 Google JSON with `PERMISSION_DENIED`. No available model could be verified. Use a working Gemini Developer API key, verify its project restrictions in AI Studio, and select a model listed by `python -m services.gemini_verify`. [Gemini model API](https://ai.google.dev/api/models) · [Gemini key setup](https://ai.google.dev/gemini-api/docs/api-key) |
| Appwrite authorization, schema and integrity | VERIFIED PASS (simulated) | Tests exercise private schema creation, drift checks, bearer ownership, SHA-256 validation, historical compatibility, lost publication responses and chunked upload requests against a test transport. |
| Live Appwrite | BLOCKED | A staging HTTPS endpoint, project ID, database ID, table ID, reports bucket ID and scoped credentials were unavailable. Provision and verify the private schema, then use two access tokens for a staging scan and restart. [Appwrite TablesDB](https://appwrite.io/docs/references/cloud/server-python/tablesDB) · [Appwrite Storage REST](https://appwrite.io/docs/references/cloud/server-rest/storage) |
| Dependency security gate | VERIFIED FAIL | Native OSV still reports four medium and two high findings in two upstream-constrained Python packages. The Linux image updates Git separately to 2.56.1. |
| Public deployment | BLOCKED | Requires explicit authorization, staging proof and a decision on the remaining dependency advisories. |
| Hosted resource benchmarks | NOT APPLICABLE | The prepared Render service and Vercel project were not deployed. The local measurements describe the Docker and Windows environments. |

## Windows and production startup

| Area | Status | Evidence |
| --- | --- | --- |
| Windows application | VERIFIED PASS | Python 3.14.10 served the console, `/health`, and `/docs` with HTTP 200. A fresh scan of the pinned PyPA sample took 15.187 s. JSON and CSV exports agreed with the saved report, history loaded, and `PRAGMA quick_check` returned `ok`. |
| Windows native Semgrep | BLOCKED | Both tested versions of the native core reached the 12-second startup deadline. Windows Code Integrity recorded policy block event 3077 for `semgrep-core.exe`. Linux runs Semgrep successfully. An administrator-approved Windows executable that meets the machine’s App Control policy is required for local native Semgrep. [Microsoft App Control event reference](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations) |
| Windows automated tests | VERIFIED PASS | `python -m unittest discover -s tests -v` passed 38 tests in 42.522 s. `uv lock --check` and `uv pip check` passed. The newer Starlette emits a deprecation warning for the TestClient HTTPX adapter. |
| User interface and controls | VERIFIED PASS | Chrome retest passed at 1440, 820 and 390 pixels in 54.14 s. It exercised navigation, invalid input, polling after reload, cancellation, filters, finding details, remediation, settings, keyboard interaction, history and both downloads. Separate-origin HTTPS sign-in, scan, export and sign-out passed in 21.05 s with simulated cloud storage. |
| Production container startup and access | VERIFIED PASS | Docker used the injected `PORT=18111`. Health returned 200, anonymous settings returned 401, a valid bearer token returned 200, the configured CORS origin matched, and production API docs returned 404. This startup check used placeholder cloud settings. |
| Runtime secret isolation | VERIFIED PASS | A synthetic Gemini credential reached the API process and was absent from the scanner subprocess environment. The release filesystem omitted `.env`, `.env.production`, test fixtures, compiler tools and the Docker socket. The Dockerfile passes no credentials into build arguments or layers. |

The documented Windows benchmark baseline used 12, 250 and 1,500 inert Python files. It measured 12.100 s / 259.0 MiB, 12.426 s / 277.4 MiB and 14.739 s / 302.2 MiB respectively with 3/4 required tools, including the Semgrep startup timeout. Those times describe limited Windows coverage. A separate current SQLite profile completed 40 writes across four threads, with a 7.28 ms median, 104.50 ms p95, a 10.01 ms history query and `quick_check: ok`.

## Linux Docker build

The first successful C-only Git verification image built in 408.32 seconds. The final rebuild reused the compiled Git layer and rebuilt verification and production in 52.09 and 8.05 seconds respectively. The final production image is `sha256:b3db0687c9363f42e4280e31ce41e9df2b17d9e0e1259a73837198726fb484e5`, `linux/amd64`, 997,574,178 bytes. Docker's build check returned no warnings. The Git 2.56.1 and scanner version checks ran as UID 10001. The image is about 107 MB smaller than the first working production image recorded during this pass.

| Area | Status | Evidence |
| --- | --- | --- |
| Linux application and container | VERIFIED PASS | The final image ran with a read-only root, a 512 MiB temporary filesystem, no ambient capabilities, 2 vCPU, a 4 GB memory limit and a 256-PID limit. It served the console, API and export routes with a writable named SQLite volume. |
| Linux automated and security tests | VERIFIED PASS | All 38 tests passed in 61.360 s. The suite covers URL validation, process and timeout cleanup, queue bounds, cancellation, migrations, redaction, CORS, request limits, cross-user authorization and Semgrep diagnostics. The strict native scanner run passed separately in 62.76 s including container startup. |
| Scoring and clean controls | VERIFIED PASS | Unit tests verify confidence weighting, repeatable deduplication, severity, the separate secret penalty, unrated dependency handling and withheld grades for incomplete coverage. Linux’s clean native fixture produced grade A and zero findings. |
| SQLite persistence and shutdown | VERIFIED PASS | The retained volume reopened the same report and history after restart. `quick_check` returned `ok`. The service logged graceful application shutdown after SIGTERM in 1.216 s. Tini reported the expected signal exit code 143. |
| API responsiveness and diagnostics | VERIFIED PASS | The pinned sample completed polling in 20.997 s in the final container smoke. Initial health latency was 139.4 ms and the highest sampled health response during scanning was 68.5 ms. `/api/tools` reported native Semgrep 1.188.0. |
| Release documentation | VERIFIED PASS | README, deployment guide, environment examples and the release record describe installation, usage, architecture, scan policy and limits, scoring, troubleshooting, testing, and staging. |

The Git-patched image completed five pinned API scans and checked history and JSON/CSV parity for every report. It also resolved the PyPA example’s default branch and completed a scan in 26.990 s. The final diagnostics rebuild repeated the pinned PyPA API and restart checks. The counts below describe successful required scanners for each snapshot. Dependency declarations without a matching lockfile explain the partial rows. A report can still withhold its grade if the snapshot has another coverage gap.

| Pinned source | Files | Scan time | Required coverage | Findings |
| --- | ---: | ---: | ---: | ---: |
| `pypa/sampleproject` | 12 | 23.080 s | 4/5 | 0 |
| `nodejs/examples` | 50 | 17.601 s | 2/3 | 0 |
| `octocat/spoon-knife` | 3 | 16.279 s | 2/2 | 0 |
| `nextjs/saas-starter` | 55 | 19.577 s | 3/3 | 56 |
| `fastapi/full-stack-fastapi-template` | 250 | 33.952 s | 4/5 | 209 |

## Native scanner evidence

The table shows raw results on the controlled fixture. Web Static runs as a supplemental scanner. The Linux pipeline merged 35 raw findings into 28 findings. Windows returned 26 findings while the native Semgrep core was blocked.

| Scanner | Version | Windows outcome | Linux outcome |
| --- | --- | --- | --- |
| Semgrep | 1.188.0 | BLOCKED, startup timed out | VERIFIED PASS, 9 findings |
| Bandit | 1.9.4 | VERIFIED PASS, 2 findings | VERIFIED PASS, 2 findings |
| Gitleaks | 8.30.1 | VERIFIED PASS, 1 finding | VERIFIED PASS, 1 finding |
| Radon | 6.0.1 | VERIFIED PASS, 1 finding | VERIFIED PASS, 1 finding |
| Native OSV-Scanner | 2.7.1 | VERIFIED PASS, 14 findings | VERIFIED PASS, 14 findings |
| Web Static | TypeScript parser 5.9.3 | VERIFIED PASS, 8 findings | VERIFIED PASS, 8 findings |

Both platforms passed ten exact file, line and rule assertions, plus a native OSV match for the pinned Django 3.2.24 requirement. The report returned the publisher’s fixes 3.2.25, 4.2.11 and 5.0.3. Safe JavaScript and the ignored CSS comment produced no matches. The clean control returned zero findings on both platforms, with an A on Linux and a withheld grade on Windows. The Linux fixture completed 5/5 required scans and Windows completed 4/5. Synthetic credential values were absent from reports and downloaded exports. [Django security release](https://www.djangoproject.com/weblog/2024/mar/04/security-releases/)

## Performance and storage

**VERIFIED PASS** for representative performance and resource verification. The final image ran `python -m tests.benchmark_scan --scale 12 250 1500` under the 2 vCPU and 4 GB limits. The total command took 160.17 s including startup, snapshots and scanner version probes. CPU time adds process CPU and child CPU. Peak RSS is sampled across the process tree and can count shared memory more than once.

| Final Linux workload | Files | Wall time | Snapshot time | Peak sampled RSS | CPU time | Required coverage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PyPA sample at pinned commit | 12 | 31.028 s | 1.389 s | 483.5 MiB | 41.30 s | 4/5 |
| Controlled mixed-language fixture | 10 | 28.759 s | 0.007 s | 496.5 MiB | 44.81 s | 5/5 |
| Inert Python files | 12 | 22.163 s | 0.003 s | 494.1 MiB | 33.31 s | 4/4 |
| Inert Python files | 250 | 24.886 s | 0.108 s | 499.3 MiB | 38.07 s | 4/4 |
| Inert Python files | 1,500 | 32.268 s | 0.214 s | 506.0 MiB | 51.78 s | 4/4 |

Semgrep took the longest on each workload. At 1,500 files it took 31.360 s, alongside Bandit at 18.919 s, Gitleaks at 17.237 s and Radon at 20.730 s. They run concurrently. The mixed fixture took 28.712 s in Semgrep, 16.574 s in Bandit, 12.447 s in Gitleaks, 15.857 s in Radon, 8.718 s in native OSV and 10.705 s in Web Static. These are local single-scan measurements. Hosted cold starts and sustained concurrency require staging validation.

**VERIFIED PASS** for local storage stability. C: finished with **15.44 GiB** free and D: with **16.27 GiB** free. The guarded release builds stayed above the 3 GiB and 5 GiB floors. Docker Desktop still stores its Linux disk in `D:/DockerData/DockerDesktopWSL`. The Desktop build-cache accounting command reported one missing snapshot. The builders reused cached layers and completed the runtime verification.

## Start and reproduce

From the repository root in PowerShell, start the Windows app and visit `http://127.0.0.1:8000/`.

```powershell
uv sync --locked
& .\.venv\Scripts\python.exe main.py
```

Run the Linux production image with local SQLite. Visit `http://127.0.0.1:8088/`.

```powershell
docker build --platform linux/amd64 --target production --tag devflow-sentinel:local .
docker run --name devflow-sentinel-local --memory 4g --cpus 2 --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,size=512m --mount source=devflow-sentinel-data,target=/var/lib/devflow -p 127.0.0.1:8088:8000 -e DEVFLOW_MODE=local -e FASTAPI_HOST=0.0.0.0 devflow-sentinel:local
```

Review the current lockfile advisory result from PowerShell. On the evidence date, OSV returned exit 1 because it found the six advisories above.

```powershell
$lockfile = (Resolve-Path uv.lock).Path
docker run --rm --mount "type=bind,source=$lockfile,target=/tmp/uv.lock,readonly" --entrypoint osv-scanner devflow-sentinel:local scan source --lockfile=/tmp/uv.lock --no-resolve --no-call-analysis=go --all-packages --format=json
uv tree --locked --no-default-groups --invert --package mcp
uv tree --locked --no-default-groups --invert --package wcmatch
```

The [deployment guide](DEPLOYMENT.md) provides the exact Appwrite schema, scoped keys, Render Blueprint configuration, Vercel environment settings, Linux test commands and restart checks. The working log is kept in [data/release-progress.txt](data/release-progress.txt). Raw local evidence is under `D:/DevFlowStorage/release-2026-12-06/`.

## Files changed in this pass

- Release and deployment files include `.dockerignore`, `.env.production.example`, `.github/workflows/release-verification.yml`, `Dockerfile`, `DEPLOYMENT.md`, `README.md`, `RELEASE-VERIFICATION.md`, and `data/release-progress.txt`.
- Application and persistence changes span `app_db/cloud.py`, `app_db/database.py`, `app_db/provision.py`, `backend/main.py`, `services/ai_insight_service.py`, `services/gemini_verify.py`, `services/github_service.py`, and `services/scan_service.py`.
- Scanner and dependency changes span `parsers/osv_parser.py`, `scanners/osv-scanner.toml`, `scanners/osv_scanner.py`, `scanners/semgrep_scanner.py`, `pyproject.toml`, and `uv.lock`.
- Console changes are in `frontend/static/console.css` and `frontend/static/console.js`.
- Verification changes span `tests/benchmark_scan.py`, `tests/browser_smoke.py`, `tests/container_smoke.py`, `tests/fixtures.py`, `tests/scanner_smoke.py`, `tests/test_pipeline.py`, `tests/test_production.py`, and `tests/test_release.py`.
