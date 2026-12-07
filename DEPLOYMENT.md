# Production deployment

For the personal zero-cost deployment, use [Zero-cost portfolio deployment](PORTFOLIO-DEPLOYMENT.md). The split-host instructions below describe the existing Docker fallback and include paid plans.

Vercel serves the existing static console. The browser calls an HTTPS FastAPI service running the Docker image on Render or Railway. FastAPI authenticates each request and stores completed reports in Appwrite. Gemini runs on the backend when configured. Local mode serves the same UI from FastAPI and uses SQLite.

## 1. Create the Appwrite data store

1. In a backend-only Appwrite project, create one **TablesDB** database and a table named `scans`. Leave table permissions empty. Leave row security disabled so all read and write access goes through the server API key. Record the project, database and table IDs.
2. Create the columns below and wait for Appwrite to show them as available.

| Column | Type | Required |
| --- | --- | --- |
| `owner` | String, 80 characters | Yes |
| `repo_url` | String, 200 characters | Yes |
| `repo_name` | String, 100 characters | Yes |
| `scanned_at` | Datetime | Yes |
| `status` | String, 16 characters | Yes |
| `health_score` | Integer, 0–100 | No |
| `grade` | String, 1 character | No |
| `coverage_percent` | Integer, 0–100 | No |
| `finding_count` | Integer, minimum 0 | No |
| `error_message` | String, 512 characters | No |
| `error_status` | Integer, 400–599 | No |
| `report_sha256` | String, 64 characters | No |

3. Add a key index named `owner_status_date` over `owner` ascending, `status` ascending, and `scanned_at` descending for history. Create a private Storage bucket named `reports`, with empty permissions, file security disabled, encryption enabled, allowed extension `gz`, and a 64 MiB file size limit. Confirm your plan supports this limit. The app gzip-compresses reports and uploads them in 5 MiB chunks. Record the bucket ID.
4. Create a project API key scoped to `rows.read`, `rows.write`, `files.read` and `files.write`. Use the Appwrite HTTPS endpoint ending in `/v1`. The backend key must stay on the backend hosting service. [Appwrite API keys](https://appwrite.io/docs/advanced/platform/api-keys) · [TablesDB REST API](https://appwrite.io/docs/references/cloud/server-rest/tablesDB) · [Storage REST API](https://appwrite.io/docs/references/cloud/server-rest/storage)

The table contains job state and history metadata. A completed row points to a private gzip report with the same ID. Reads check report identity, ownership and the SHA-256 digest of new reports. Existing rows without a digest retain identity and ownership checks. Add the nullable column before deploying an upgrade. If Appwrite loses the result of an index update, the backend checks the row and preserves the uploaded file for reconciliation. A scan interrupted before publication must be submitted again.

Choose a retention window for the project and apply it to both stores. Use an authorized operator account to review reports past the cutoff by `scanned_at`, including expired failed and interrupted jobs. Export records required by your retention policy. Delete the index row before its same-ID report file so the API stops exposing the expired report before its content is removed. For orphan files from interrupted publishes, verify the file is older than the cutoff and confirm that its ID has no index row. Record reconciled IDs in the operator log and retry any file deletion that failed. History showing 100 rows is a display limit and does not expire data. The application does not schedule cloud deletions.

To check the production schema, put the Appwrite endpoint, IDs and `APPWRITE_SCHEMA_API_KEY` in the Git-ignored `.env.appwrite-admin` file on the administrator workstation. Give the key `databases.read`, `tables.read`, `columns.read`, `indexes.read` and `buckets.read`. For initial provisioning, add the matching write scopes and pass `--apply` to create missing resources. Set only the four row and file scopes on the separate production `APPWRITE_API_KEY` created in the Appwrite Console. Keep the schema key out of `.env.production`, Render and Vercel. [Appwrite API key scopes](https://appwrite.io/docs/partners/project/api-keys)

```powershell
& .\.venv\Scripts\python.exe -m app_db.provision --env-file .env.appwrite-admin
# To create missing resources with a separately scoped provisioning key:
& .\.venv\Scripts\python.exe -m app_db.provision --env-file .env.appwrite-admin --apply
```

## 2. Configure backend hosting

Generate one access token for each person or service. Run this privately on an administrator workstation and transfer each token through an approved secret-sharing channel. The environment variable takes only the printed JSON digest map. Preserve the user ID when rotating a token so that user's history remains accessible.

```powershell
python -c "import hashlib,json,secrets; token=secrets.token_urlsafe(32); print(token); print(json.dumps({'maintainer':hashlib.sha256(token.encode()).hexdigest()}))"
```

- **Render**. Create a Blueprint from this repository using `render.yaml`. The Blueprint uses one Docker instance, one CPU and 2 GB RAM. Auto-deploy is disabled. Render supplies `PORT`; keep the Docker start command and use `/health` for health checks. [Blueprint reference](https://render.com/docs/blueprint-spec) · [Render Docker services](https://render.com/docs/docker)
- **Railway**. Create one service with the repository root as its source. Let Railway find `Dockerfile`. Use one replica, leave the Docker start command in place, configure `/health` as the health check path, and use the injected `PORT` for the public service. Set the service memory and CPU ceilings to at least 4 GB and 2 vCPU before benchmarking. [Railway Dockerfiles](https://docs.railway.com/guides/dockerfiles) · [Railway health checks](https://docs.railway.com/guides/healthchecks)
- On the backend, set the values from [.env.production.example](.env.production.example). Set `ALLOWED_ORIGINS` to the exact HTTPS origin of the Vercel project, with no trailing slash. Use a comma-separated list only for frontend deployments you intend to authorize. Set `DEVFLOW_ACCESS_KEYS` to the digest map and populate the Appwrite variables. Add `GEMINI_API_KEY` and `GEMINI_MODEL` to enable AI summaries and guidance. Gemini errors retain local guidance.

To verify Gemini from an administrator workstation, run `python -m services.gemini_verify --env-file .env.production`. It lists the account's generation-capable models. Set `GEMINI_MODEL` to one listed ID and run it again to send a synthetic generation request. Only the API key header and synthetic request are sent to Google. An HTML error response can come from a provider edge or a proxy. Compare with a credential-free request and confirm the key's status and restrictions in AI Studio before retesting. [Gemini API models](https://ai.google.dev/api/models) · [Gemini API keys](https://ai.google.dev/gemini-api/docs/api-key) · [Gemini troubleshooting](https://ai.google.dev/gemini-api/docs/troubleshooting)

The API requires a bearer access token for scans, reports, polling, diagnostics and exports. Report lookup, status, cancellation and exports are scoped to the authenticated owner. `GET /health` is public and exposes process liveness. `POST /api/scans` schedules work, `GET /api/scans/{id}/status` polls until completion, and `POST /api/scans/{id}/cancel` cancels a queued or actively scanning job before report generation. An API caller can set the optional `commit` to a full lowercase 40-character SHA. The compatibility endpoint `POST /api/scan` is available in local mode.

## 3. Configure the Vercel frontend

1. Import the repository as a Vercel project with the repository root and the **Other** framework preset. Use Node 22 or later. The build command and the empty install command in `vercel.json` reflect the console's dependency-free build.
2. Set the Production environment variable `DEVFLOW_PUBLIC_API_ORIGIN` to the backend service's public HTTPS origin. Use the hostname with no path or trailing slash. This origin is deliberately public. The build publishes only the static console and public API origin.
3. Ensure the Vercel HTTPS origin matches `ALLOWED_ORIGINS` on the backend. If you give a preview a public API origin, pair it with an authorized preview backend or explicitly allow its exact HTTPS origin. [Vercel build configuration](https://vercel.com/docs/builds/configure-a-build) · [Vercel environment variables](https://vercel.com/docs/environment-variables)

To build the static frontend locally without publishing it, set the environment variable to a placeholder HTTPS origin and run `node frontend/build.mjs`. The output is `.vercel-static/`.

## Verification commands

Run the Windows checks from the repository root. The benchmark scans the PyPA sample repository at commit `621e4974ca25ce531773def586ba3ed8e736b3fc` and runs the same inert fixture used for Linux.

```powershell
uv lock --check
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
& .\.venv\Scripts\python.exe -m tests.browser_smoke
& .\.venv\Scripts\python.exe -m tests.browser_production_smoke
& .\.venv\Scripts\python.exe -m tests.scanner_smoke
& .\.venv\Scripts\python.exe -m tests.benchmark_scan --output data/benchmark-windows.json
```

With the local API running, `python -m tests.release_corpus` exercises five pinned public repositories through the API and verifies their report, history and export paths. The command uses the current local SQLite database unless the server is started with a dedicated `DEVFLOW_DB_PATH`.

On a machine with a working Linux Docker engine, run the commands below. The image build runs native version probes as the unprivileged user. The smoke test also requires Semgrep and native OSV to produce actual analysis. It queries live OSV advisories and checks the verified fixture locations and clean controls. Local mode in these commands keeps the cloud credentials out of the verification run.

```powershell
docker build --platform linux/amd64 --target verification --tag devflow-sentinel:verify .
docker build --platform linux/amd64 --tag devflow-sentinel:local .
& .\.venv\Scripts\python.exe -m tests.container_smoke --image devflow-sentinel:local
docker run --rm --platform linux/amd64 --memory 4g --cpus 2 --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges -e DEVFLOW_MODE=local devflow-sentinel:verify python -m unittest discover -s tests -v
docker run --rm --platform linux/amd64 --memory 4g --cpus 2 --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges -e DEVFLOW_MODE=local devflow-sentinel:verify python -m tests.scanner_smoke --require-native
docker run --rm --platform linux/amd64 --memory 4g --cpus 2 --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges -e DEVFLOW_MODE=local devflow-sentinel:verify python -m tests.benchmark_scan --scale 12 250 1500 | Out-File -FilePath data/benchmark-linux.json -Encoding utf8
& .\.venv\Scripts\python.exe -c "import json; from pathlib import Path; from tests.benchmark_scan import comparison; load=lambda name:json.loads(Path(name).read_text(encoding='utf-8-sig')); print(json.dumps(comparison(load('data/benchmark-windows.json'),load('data/benchmark-linux.json')),indent=2))"
```

The benchmark reports wall time, per-scanner durations and states, and the peak sampled sum of process-tree resident memory. Shared pages can be counted in more than one process and short spikes can fall between samples. Compare the same commit, tool versions, CPU and memory allocations, and report the OSV advisory date and scanner engines. Windows Application Control may leave coverage gaps for Semgrep and native OSV. OSV's live data can change between runs. The comparison reports exact normalized finding differences and whether version probes match.

The [release verification workflow](.github/workflows/release-verification.yml) runs the Linux build, unit tests, scanner accuracy and a disposable-volume restart test on a GitHub-hosted runner. It uses a read-only repository token and needs no provider credentials. The container smoke checks the loopback API, resources, exports, shutdown status and persistence. Run it on a Docker host with at least 4 GiB available to the Linux engine for the full resource envelope.

If the build engine's PyPI download stalls, place the original Linux x86-64 Semgrep wheel listed under `semgrep` in `uv.lock` in an otherwise empty folder. Use the wheel URL from the lockfile. Supply the directory with `--build-context semgrep_wheel=D:/path/to/wheel-folder` on the build command. Docker checks the filename and SHA-256 against the lock and installs the remaining dependencies from the same lockfile. The named context is mounted during the build. The final image contains the installed dependency.

The first Linux build compiles Git 2.56.1 from the upstream tarball. BuildKit verifies the pinned SHA-256 and reuses the Git build stage when application code changes. The production image includes the resulting Git tools and the runtime libraries for HTTPS. The compiler and source remain in the build stage. [Git source distributions](https://git-scm.com/install/source.html)

## Private cloud staging

Put the following in the Git-ignored `.env.staging` on the operator workstation. Use the exact Appwrite Cloud project endpoint ending in `/v1` and its project ID. Enter the existing database, table and bucket IDs, or select dedicated staging IDs such as `devflow-sentinel-staging`, `scans` and `reports` when using the provisioner.

- Set `APPWRITE_ENDPOINT`, `APPWRITE_PROJECT_ID`, `APPWRITE_DATABASE_ID`, `APPWRITE_SCANS_TABLE_ID`, `APPWRITE_REPORTS_BUCKET_ID` and `APPWRITE_API_KEY`. Scope the key to `rows.read`, `rows.write`, `files.read` and `files.write`.
- For schema validation, set `APPWRITE_SCHEMA_API_KEY` separately with read scopes for databases, tables, columns, indexes and buckets. Add the corresponding write scopes when creating missing resources. The application needs only the runtime API key. [Appwrite API key scopes](https://appwrite.io/docs/partners/project/api-keys)
- Set `GEMINI_API_KEY` to an authorization key for the intended project from AI Studio. Leave `GEMINI_MODEL` blank until the account lists models supporting `generateContent`. [AI Studio keys](https://aistudio.google.com/apikey) · [Gemini key types](https://aistudio.google.com/docs/api-key) · [Models API](https://aistudio.google.com/api-reference/models)

Use the dedicated Appwrite Cloud staging project verified for this release. For a Free project, pass `--bucket-file-limit 50000000`. Omit the flag when verifying the production 64 MiB bucket. A plan that accepts 50 MB files is sufficient for the verifier's small report, while a production plan must accept the full configured report limit. The provisioner checks existing settings and creates only missing resources when `--apply` is present. [Appwrite Storage limits](https://appwrite.io/blog/post/upload-your-first-file-to-appwrite-storage)

```powershell
& .\.venv\Scripts\python.exe -m app_db.provision --env-file .env.staging --bucket-file-limit 50000000
# If the read-only check reports missing resources and the schema key can create them:
& .\.venv\Scripts\python.exe -m app_db.provision --env-file .env.staging --bucket-file-limit 50000000 --apply
& .\.venv\Scripts\python.exe -m app_db.verify_staging --env-file .env.staging
& .\.venv\Scripts\python.exe -m services.gemini_verify --env-file .env.staging
# Replace the placeholder with a generation-capable model ID printed for this account:
& .\.venv\Scripts\python.exe -m services.gemini_verify --env-file .env.staging --model '<model-id>'
# Save the model as GEMINI_MODEL in .env.staging after successful generation.
& .\.venv\Scripts\python.exe -m app_db.verify_staging --env-file .env.staging --verify-gemini
```

The Appwrite verifier starts the production API on loopback with two temporary application tokens, scans a pinned public sample, and verifies retrieval, history, exports and isolation before and after a process restart. It deletes the verifier's own report file and row and checks that both are absent. The Gemini discovery command sends a synthetic generation request. The combined run uses a pinned repository with findings and verifies a stored Gemini summary and the owner-authorized remediation endpoint.

Before release, create the scoped runtime key under **Appwrite Console → API Keys → Create API key** in the production project. If staging used an unrestricted key, switch the staging runtime to its own scoped key and verify it before revoking the temporary key in the Console. Provisioning uses the administrator-only file and the schema key.

## Hosting budget and account access

USD list prices checked December 7, 2026. Use one Docker service, one scan worker, a static frontend, and one Appwrite production project with serverless TablesDB. Keep the existing Free Appwrite staging project separate. The estimates exclude taxes, domains, overages, and Gemini usage.

| Service | Monthly base | Required account access |
| --- | ---: | --- |
| Render `1c-2g` | **$25** on a $0 single-operator Hobby workspace. `2c-4g` is **$85**. Add **$25** for a Pro workspace when team access is needed. | Workspace owner authorizes payment and connects the Render GitHub integration for this repository only. [Render compute pricing](https://render.com/pricing#compute) · [Workspace plans](https://render.com/docs/new-workspace-plans) · [Git provider access](https://render.com/docs/git-provider) |
| Vercel static frontend | **$0** on Hobby for eligible personal non-commercial use, or **$20** base for a one-person Pro team. | Vercel project owner connects the GitHub repository or authorizes a manual CLI deploy. A GitHub organization owner may need to approve the integration. [Vercel Hobby terms](https://vercel.com/docs/plans/hobby) · [Vercel pricing](https://vercel.com/pricing) · [GitHub integration](https://vercel.com/docs/git/vercel-for-github) |
| Appwrite Cloud Pro | **$25** starting base for one production project. The Free plan's 50 MB cap is below the application's 64 MiB production file limit. | The Appwrite organization owner approves billing and sets a budget cap. The project administrator creates the separate scoped runtime and schema keys. [Appwrite pricing](https://appwrite.io/pricing) · [Storage limits](https://appwrite.io/blog/post/upload-your-first-file-to-appwrite-storage) · [Budget cap](https://appwrite.io/docs/advanced/billing/pro) |
| Gemini 3.5 Flash-Lite | **$0** fixed hosting cost. Free within quota. Paid standard inference costs **$0.30 per million input tokens** and **$2.50 per million output tokens**, including thinking tokens. | The Google project owner authorizes the production Gemini key and enables billing if choosing paid inference. Google states that Free tier data can be used to improve its products. [Model pricing and data use](https://aistudio.google.com/docs/models/gemini-3.5-flash-lite#pricing) |

The `1c-2g` base is **$50/month** with eligible Vercel Hobby or **$70/month** with one-person Vercel Pro. Selecting `2c-4g` adds $60/month. Render Hobby includes 5 GB of outbound bandwidth and 500 build minutes per month. Use the included provider hostnames unless a custom domain is required. [Render included usage](https://render.com/docs/new-workspace-plans)

## Publishing the verified commit

1. Obtain approval to push the reviewed local `release/devflow-sentinel` branch. Review the outgoing commits with `git log --oneline origin/develop..release/devflow-sentinel` and their paths with `git diff --name-status origin/develop...release/devflow-sentinel`. Push with `git push -u origin release/devflow-sentinel` and open a pull request targeting `develop`. Wait for the **Release verification** workflow and record the exact approved merge SHA. [GitHub pull requests](https://docs.github.com/en/pull-requests/how-tos/create-pull-requests/creating-a-pull-request)
2. Obtain approval for the Render spend and public deployment before applying the Blueprint. In Render, use **New → Blueprint**, connect the repository, select the approved branch, and use `render.yaml`. Set the scoped Appwrite runtime settings, `DEVFLOW_ACCESS_KEYS`, and the exact HTTPS Vercel origin in `ALLOWED_ORIGINS`. Add the verified `GEMINI_API_KEY` and `GEMINI_MODEL` under **Environment** for the backend service. Keep one `1c-2g` Docker instance, one scan worker, `/health`, and automatic deploys and Blueprint previews disabled. For updates use **Manual Deploy → Deploy a specific commit** and select the approved SHA. Verify HTTPS health and authenticated API access on the Render service URL. [Render Blueprints](https://render.com/docs/blueprint-spec) · [Render deploys](https://render.com/docs/deploys)
3. After public deployment approval, import the repository into Vercel with the settings in section 3 and set `DEVFLOW_PUBLIC_API_ORIGIN` to the HTTPS Render origin before the first deploy. Git-triggered deploys are disabled through `vercel.json`. For later releases, create a clean checkout with `git worktree add --detach ../devflow-vercel-release <approved-sha>`. From that directory, link the same project with `vercel link` and run `vercel deploy --prod`. Check HTTPS sign-in, confirm an unapproved origin receives no CORS grant, and verify that account-scoped history, exports and AI work on the live URLs. [Vercel Git settings](https://vercel.com/docs/project-configuration/git-configuration) · [Vercel deployment CLI](https://vercel.com/docs/cli/deploy)

## Resource envelope and operating limits

- Start with one replica, one active scan and the 1 vCPU, 2 GB Render instance verified under matching local Docker limits. Run representative workloads and check timeouts, memory and API health on Render before opening public access. Use `2c-4g` if measured workloads need added headroom. Applicable scanners run concurrently within each scan. Job execution, progress and request counters are process-local, so use one replica. Completed reports and failed-job records are in Appwrite. The 512 MB plans provide insufficient memory headroom, and Free also idles after inactivity. [Render compute plans](https://render.com/docs/blueprint-spec#plan) · [Free service limits](https://render.com/docs/free)
- Reserve at least 512 MiB of writable temporary space for the shallow clone, source and dependency staging, and scanner output. The repository download is limited to 48 MiB and expanded text to 32 MiB, with 12,000 entries and 4 MiB per file. Scanner timeouts, output limits and Linux process groups bound individual tools. Specify Docker CPU, memory and PID limits on hosts where you control the container runtime.
- Access is currently administrator-provisioned. Limits are 180 API calls per minute, eight submissions per hour and ten AI remediation requests per minute per user, with two simultaneous large report or remediation requests across the service. The platform's ingress limits are still relevant to unauthenticated traffic.
- Linux expects native Semgrep and OSV. If OSV reaches its API fallback, the backend retains the advisory findings and marks the native coverage gap. Incomplete coverage withholds the grade. License, package index, GitHub and advisory updates can change findings independently of the application release.
- There is no application requirement for a Render disk or Railway volume. The host needs outbound HTTPS to GitHub, OSV, Appwrite and, if configured, Gemini. Image builds additionally need the pinned base registries and package sources. On-demand sleeping and storage quotas vary by host and Appwrite plan.
