# DevFlow Sentinel release gates

The separate [zero-cost portfolio deployment](PORTFOLIO-DEPLOYMENT.md) is the current Vercel Hobby candidate. This report covers the earlier Docker release and its verified staging baseline.

**December 7, 2026 · Live staging passed. Public release on hold.** Gemini and Appwrite worked through the production-mode Linux container. Six dependency advisories and a historical Appwrite credential require a release decision. Hosted deployment needs approval and verification.

## Dependency security

Native OSV again reported two high and four medium advisories against `uv.lock`. Semgrep `1.188.0`, still the latest published stable release, requires `mcp==1.29.0` and `wcmatch~=8.3`. Both fixes are outside those constraints. No supported upgrade with equivalent scanner behavior was available. The lockfile and scanner coverage were preserved. [Semgrep releases](https://pypi.org/project/semgrep/) · [Upstream proposal to make MCP optional](https://github.com/semgrep/semgrep/issues/11506)

| Severity (OSV) | Installed | Advisory | Fixed versions | Reachability in DevFlow Sentinel |
| --- | --- | --- | --- | --- |
| High | `mcp 1.29.0` | [CVE-2026-59951 / GHSA-84m7-p3x7-pcfv](https://github.com/advisories/GHSA-84m7-p3x7-pcfv) | `1.30.0`, `2.2.0` | Stateful MCP HTTP server session handling. The application starts no MCP server. |
| High | `mcp 1.29.0` | [CVE-2026-115563 / GHSA-qx49-fqc8-xw99](https://github.com/advisories/GHSA-qx49-fqc8-xw99) | `1.30.0`, `2.2.0` | Uses the MCP OAuth client, which the application never invokes. |
| Medium | `mcp 1.29.0` | [CVE-2026-116685 / GHSA-5h93-6whr-6q8j](https://github.com/advisories/GHSA-5h93-6whr-6q8j) | `1.30.0`, `2.2.0` | Uses the MCP HTTP client, which the application never invokes. |
| Medium | `mcp 1.29.0` | [CVE-2026-116686 / GHSA-rwrf-2pqf-9j8j](https://github.com/advisories/GHSA-rwrf-2pqf-9j8j) | `1.30.0`, `2.2.0` | Uses MCP client tool-response validation, outside the application's scan path. |
| Medium | `mcp 1.29.0` | [CVE-2026-116684 / GHSA-w4fh-qvv9-3v23](https://github.com/advisories/GHSA-w4fh-qvv9-3v23) | `1.30.0`, `2.2.0` | Uses MCP server token validation. FastAPI verifies its own workspace bearer tokens. |
| Medium | `wcmatch 8.5.2` | [CVE-2026-132276 / GHSA-53pm-wgxf-c6qf](https://github.com/advisories/GHSA-53pm-wgxf-c6qf) | `11.2` | Semgrep matches untrusted filenames against repository-owned rules. The bundled basename rules exclude the affected multi-star pattern form. |

Semgrep imports MCP through its CLI, and service requests invoke only `scan`. The regression suite now enforces simple filename rules. Semgrep's 150-second subprocess limit, the 300-second scan deadline, an authenticated queue and one active scan bound residual resource exposure. Keep these controls and rerun native OSV and scanner parity when Semgrep changes its constraints. Any remaining material risk requires explicit acceptance before release.

The upstream MCP pin update and the `wcmatch` pull request are open. The `wcmatch` proposal expands the supported range to `>=8.3,<12`, so a rebuilt lock will still need to confirm `11.2` or newer. Removing MCP from the current wheel breaks its CLI import chain. Installing Semgrep in a separate Python environment would retain both affected packages and share the application's process privileges. A dedicated non-root scanner container with a read-only snapshot, no provider credentials, network denied for Semgrep, and memory and CPU limits would add separation. It would require a different deployment architecture and the same scanner parity checks. The current subprocess limits reduce availability impact. They do not create a security boundary from the API process. [MCP pin update](https://github.com/semgrep/semgrep/issues/11992) · [wcmatch compatibility issue](https://github.com/semgrep/semgrep/issues/12098) · [wcmatch pull request](https://github.com/semgrep/semgrep/pull/12126)

## Git and credentials

The complete release index was checked for private env files, databases, generated output and matches to locally configured keys. Gitleaks ran with full redaction and reported only a pinned repository commit SHA and the intentional synthetic GitHub token tested by the scanner fixture. The release branch adds no private env file or secret. A deleted env file in existing `origin/develop` history contained an older Appwrite key distinct from the configured staging keys. Its revocation is unverified. Revoke it in its original Appwrite project and replace it in any service still using it. Publishing the prepared commit does not remove historical objects.

## Verification and deployment

| Gate | Result |
| --- | --- |
| Gemini | **Live staging passed.** Replacing the truncated key resolved HTTP 400. `gemini-3.8-flash` returned HTTP 504 during generation. The account-listed stable `gemini-3.5-flash-lite` generated usable guidance and is saved in the ignored `.env.staging`. The application generated and saved a real scan summary and returned owner-authorized remediation. Deterministic fallback passed regression. [Google model discovery](https://aistudio.google.com/api-reference/models) · [Gemini 3.5 Flash-Lite](https://aistudio.google.com/docs/models/gemini-3.5-flash-lite) |
| Appwrite | **Live staging passed.** Provisioned the private database, table, 12 columns, `owner_status_date` index and private reports bucket with a **50,000,000-byte** file limit. A 30-minute key with only `rows.read`, `rows.write`, `files.read` and `files.write` passed report creation, retrieval, exports, restart persistence and deletion checks. The second application identity and anonymous Appwrite requests were denied access. The scoped key's schema request returned HTTP 401. [Appwrite API keys](https://appwrite.io/docs/partners/project/api-keys) |
| Automated and scanner tests | **Passed.** Windows 41/41 and Linux Docker 41/41 after the configuration changes. Linux ran all six integrations. The fixture retained 5/5 required coverage, 28 deduplicated findings and zero clean-control findings. |
| Docker, UI and API | **Passed locally.** The rebuilt `devflow-sentinel:local` image is Linux amd64, UID/GID `10001:10001`, image ID `sha256:b0d02bc9f45318b60b038bc33bec2d87bd5c5a99d17b1e9c61dbdbedb442f08a`. SQLite integrity and restart persistence, JSON/CSV exports and health checks passed. The production-mode browser check passed HTTPS sign-in, cross-origin scanning, export and sign-out. |
| Vercel | **Configuration verified.** The local static build contains the public HTTPS backend origin and no provider credentials. The manifest passed instance validation against Vercel's schema. The upstream schema has a metaschema error in the unused `experimentalTriggers` field. Git-triggered deployments are disabled. Hosted verification is pending. |
| Render | **Configuration verified.** `1c-2g` is the lowest suitable listed plan for the measured workloads. At 1 vCPU and 2 GB, the pinned Next.js repository retained 56 findings and full applicable coverage in 35.5 s. The inert fixture and 1,500-file workloads matched baseline signatures and coverage, with a maximum observed 513.6 MiB process-tree RSS. The API smoke under the same cap preserved exports and restart persistence, with `/health` responding within 192 ms during the scan. The 512 MB plans lack headroom. Representative load on Render still needs verification. [Render compute plans](https://render.com/docs/compute-plans) |

The monthly base is **$50** with eligible personal Vercel Hobby or **$70** with a one-person Vercel Pro team, before taxes and metered usage. The [hosting budget](DEPLOYMENT.md#hosting-budget-and-account-access) lists prices, account permissions and billing decisions.

## Release approval checklist

- [x] Review the local `release/devflow-sentinel` branch contents and exclude local credentials and generated files.
- [x] Verify live staging, Windows and Linux regression evidence, Vercel output, and Render and Vercel manifests.
- [ ] Confirm revocation of the historical Appwrite key. Resolve or explicitly accept the remaining dependency risk before public release.
- [ ] Provision production Appwrite with the administrator key from `.env.appwrite-admin`. Create a production runtime key with only `rows.read`, `rows.write`, `files.read`, and `files.write`. Put the runtime key only in Render. Verify a dedicated scoped staging key before revoking the unrestricted staging credential. [Appwrite API keys](https://appwrite.io/docs/partners/project/api-keys)
- [ ] Authorize the GitHub push and required provider access. Authorize hosting spend and public deployment separately. Complete the hosted HTTPS, authentication, export, storage, Gemini, and capacity checks in [DEPLOYMENT.md](DEPLOYMENT.md#publishing-the-verified-commit). No push, hosting purchase or public deployment has occurred.
