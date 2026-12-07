# Zero-cost portfolio deployment

The Vercel candidate runs the existing FastAPI application and console at one origin. Use a personal Vercel Hobby project with Fluid Compute and no paid integrations, a dedicated Appwrite Free project, and the Gemini Free tier. The Docker image and the split frontend configuration remain available.

## Prepare the project

1. Confirm revocation of the older Appwrite credential identified in the existing Git history. Use the account that administers its original project. Review the residual [Semgrep dependency risks](RELEASE-GATES.md#dependency-security) before permitting public access. The Vercel upload is a new directory without `.git`, private env files, local databases, or test data. No GitHub push is needed to deploy it from the CLI.
2. Prepare the dedicated database, scans table and reports bucket with the administrator key. This adds a unique active-scan slot, durable progress and cancellation fields to the table, and enforces the 50,000,000-byte bucket limit. Create a separate long-lived Appwrite runtime key with only `rows.read`, `rows.write`, `files.read` and `files.write`. The provisioning credential stays on the operator workstation. [Appwrite key scopes](https://appwrite.io/docs/partners/project/api-keys)
3. In Vercel, authorize a personal Hobby project. Set `DEVFLOW_ACCESS_KEYS` to a JSON object mapping operator IDs to SHA-256 digests of random 32-byte bearer tokens. Set the six `APPWRITE_*` runtime values, `GEMINI_API_KEY`, and `GEMINI_MODEL=gemini-3.5-flash-lite`. Use sensitive project variables for credentials. Confirm the Gemini project is on Free. Keep provisioning keys out of every Vercel environment. Set `DEVFLOW_ACCOUNT_ORIGIN` to the exact public HTTPS console origin to enable visitor accounts.

```powershell
& .\.venv\Scripts\python.exe -m app_db.provision --env-file .env.staging --serverless --apply
& .\.venv\Scripts\python.exe -m deploy.prepare_vercel 'D:/DevFlowStorage/vercel-portfolio-upload'
```

The packager reuses the verified amd64 Docker image for Git, Node, TypeScript, Gitleaks and OSV. Semgrep, Bandit and Radon install from the pinned, hashed Python requirements. The 89 MB source candidate fits the Hobby CLI's 100 MB upload limit. Python 3.14 is available on Vercel. Set `VERCEL_PYTHON_DISABLE_RUNTIME_INSTALL=1` in the Vercel production environment so the build bundles Python dependencies and leaves temporary storage for scanners and repository snapshots. New compatible Fluid Compute projects are eligible by default for the 5 GB Large Functions beta. On an eligible existing project, use `VERCEL_SUPPORT_LARGE_FUNCTIONS=1` if the standard bundle limit is exceeded. Confirm actual eligibility and build size on the Hobby project before publishing. [Vercel Python](https://vercel.com/docs/functions/runtimes/python) · [Function limits](https://vercel.com/docs/functions/limitations) · [Hobby limits](https://vercel.com/docs/plans/hobby)

## Signing in

Visitors choose **Create an account** and register a username and password. Appwrite manages their credentials and sessions. The browser holds a secure, HTTP-only session cookie and the API checks the configured origin for changes made with that cookie. Each visitor account has private scan history. Visitors should save their passwords in a password manager because email recovery is unavailable.

Operators choose **Use a workspace token** to open their existing workspace. Keep plaintext tokens in a password manager or an ignored local settings file. Vercel stores the SHA-256 digests, so recovering a lost token requires an existing copy or a replacement for the same operator ID.

## Runtime limits

- One scan may be active across all functions. Appwrite stores the scan slot, status, progress, and cancellation before and during the invocation. The scanner gets a 240-second execution deadline within the 300-second Vercel Hobby invocation limit. If the invocation ends unexpectedly, the job remains visible and its lease expires after six minutes. The owner can submit a new scan. Jobs do not resume execution mid-scan.
- Native tools are unpacked into `/tmp` from the private function bundle. The packaged tools occupy about 248 MB uncompressed. The app checks free scratch space before accepting a scan and keeps the existing repository, scanner output, and subprocess limits. JSON reports and CSV and JSON downloads stream within the function response.
- The dedicated Free project allows at most 16 new scan records over a rolling 30 days and retains at most 32 records before refusing new scans. Keep the dedicated bucket private. Archive old records using the existing Appwrite retention procedure. The largest permitted compressed files total at most 1.6 GB for 32 records. Appwrite, Vercel, and Gemini still enforce their account-wide free quotas. Gemini quota failures retain deterministic guidance. [Appwrite storage limits](https://appwrite.io/blog/post/upload-your-first-file-to-appwrite-storage) · [Gemini model pricing](https://aistudio.google.com/docs/models/gemini-3.5-flash-lite#pricing)

## Verify on Vercel

After the security prerequisites and Hobby account authorization are confirmed, deploy from the clean upload directory with the Vercel CLI. Use a protected preview when the account supports it. Check the real HTTPS console, absent and invalid bearer responses, two-account isolation, scan progress, native scanner diagnostics, real findings and coverage, Gemini summary and remediation, history and both exports. Compare the returned report with the persisted Appwrite record. Promote only after these checks pass. The local Linux checks are not proof of Vercel runtime compatibility.

With two configured test identities, put the owner ID and test tokens in the ignored `.env.vercel-local` as `DEVFLOW_SMOKE_OWNER`, `DEVFLOW_SMOKE_OWNER_TOKEN`, and `DEVFLOW_SMOKE_OTHER_TOKEN`. The following verifier submits a real scan of a pinned public repository with all scanner types applicable. It leaves the hosted report in the owner's history for inspection.

```powershell
& .\.venv\Scripts\python.exe -m deploy.verify_portfolio '<https Vercel URL>' --repo https://github.com/pallets/werkzeug --commit 0f43c6ebd426039e4b99ec22535c2c8a2ec2f69f
```

Under local 1 vCPU, 2 GB RAM, and 500 MB scratch constraints, the packaged candidate scanned this 294-file repository in 75.6 seconds with six successful scanners, 5/5 required checks and 1,857 deduplicated findings. A separate heavier repository returned incomplete coverage due to parser, lockfile, and time-limit gaps. A production-mode loopback run passed with live Appwrite and Gemini, including cross-process lease enforcement, persistence, sign-in, ownership isolation, exports and cleanup. The local same-origin browser passed sign-in, navigation, the 390 px mobile layout and sign-out.

On December 7, 2026, the Vercel Hobby production deployment scanned the pinned Werkzeug commit with six successful scanners, 5/5 required checks, and 1,857 findings. Hosted verification passed bearer authentication, two-account isolation, Appwrite report persistence and history, JSON and CSV exports, and Gemini summary and remediation. [Live console](https://devflow-sentinel.vercel.app) · [Deployment record](https://vercel.com/m-areebkhan/devflow-sentinel/FGKBEimaPVfgDefCyBXuPtf9cf4g)

The visitor-account deployment passed browser sign-up, refresh, sign-out and sign-in at a 390 px viewport. A new visitor scan of the pinned commit reproduced all six scanner results, 5/5 required checks and 1,857 findings. The report included a Gemini summary and passed Appwrite persistence, private storage, ownership, history and both exports. The first remediation request returned local guidance. A focused follow-up using a disposable visitor report confirmed Gemini-generated remediation. Verification data was removed afterward. [Visitor-account deployment](https://vercel.com/m-areebkhan/devflow-sentinel/B2RuBz5PKoGDTmN2BiJEcuwi9cjE)

If Vercel cannot run the binaries, the existing Docker image can serve the same real API from an already-owned, always-on device with a free Tailscale Personal Funnel. That path requires separate approval to expose the device's loopback service. Use its HTTPS `*.ts.net` origin for the Vercel static build and allow only the Vercel site's origin in the API. The device and internet connection must remain available. Hobby alternatives with 512 MB instances fall below the measured scanner peak. Hugging Face requires a paid plan to create a new Docker Space. Northflank currently requires a valid payment method even for its Sandbox. [Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel) · [Spaces plans](https://huggingface.co/docs/hub/spaces-overview) · [Northflank pricing](https://northflank.com/pricing)
