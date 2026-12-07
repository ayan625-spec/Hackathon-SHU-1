# syntax=docker/dockerfile:1.7
FROM ghcr.io/astral-sh/uv:0.10.11@sha256:3472e43b4e738cf911c99d41bb34331280efad54c73b1def654a6227bb59b2b4 AS uv
FROM uv AS semgrep_wheel
FROM node:22.22.2-trixie-slim@sha256:55931e785da6feb47a9ed9ee54093b7710f3cbab9962708e5c4c9b5318c66451 AS javascript

FROM python:3.14.10-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604 AS git-build
ADD --checksum=sha256:f0b0bf89264b9bd2e1c640363e7529643989da76281600473c50745cd34a607f https://www.kernel.org/pub/software/scm/git/git-2.56.1.tar.xz /tmp/git.tar.xz
RUN apt-get update \
    && apt-get install --no-install-recommends -y gcc make libc6-dev libcurl4-openssl-dev libexpat1-dev libssl-dev zlib1g-dev xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /git-src /git-install \
    && tar -xJf /tmp/git.tar.xz -C /git-src --strip-components=1
WORKDIR /git-src
RUN make -j2 prefix=/usr/local CFLAGS="-O2 -pipe" NO_GETTEXT=YesPlease NO_TCLTK=YesPlease \
    NO_PERL=YesPlease NO_PYTHON=YesPlease NO_RUST=YesPlease DESTDIR=/git-install install

FROM python:3.14.10-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604 AS downloads
ARG TARGETARCH
RUN test "${TARGETARCH}" = amd64
ADD --checksum=sha256:551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz /tmp/gitleaks.tgz
ADD --checksum=sha256:fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64 /tmp/osv-scanner
ADD --checksum=sha256:10e108c9cf7d5f2879053dff18515fb405abf2ccef63eaaf017d9c571687a1d3 https://registry.npmjs.org/typescript/-/typescript-5.9.3.tgz /tmp/typescript.tgz
RUN mkdir /tools /typescript && tar -xzf /tmp/gitleaks.tgz -C /tools gitleaks \
    && tar -xzf /tmp/typescript.tgz -C /typescript --strip-components=1 \
       package/package.json package/lib/typescript.js package/LICENSE.txt package/ThirdPartyNoticeText.txt \
    && install -m 0755 /tmp/osv-scanner /tools/osv-scanner

FROM python:3.14.10-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604 AS runtime-base
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates tini libstdc++6 libatomic1 libcurl4t64 libexpat1 libssl3t64 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 devflow \
    && useradd --uid 10001 --gid 10001 --create-home devflow \
    && install -d -o 10001 -g 10001 /var/lib/devflow
FROM runtime-base AS dependencies
ENV UV_PYTHON_DOWNLOADS=never UV_HTTP_TIMEOUT=30 UV_HTTP_RETRIES=2
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=bind,from=uv,source=/uv,target=/usr/local/bin/uv \
    --mount=type=cache,id=devflow-python,target=/root/.cache/uv,sharing=shared \
    --mount=type=bind,from=semgrep_wheel,target=/wheels <<'SH'
set -eu
set -- /wheels/semgrep-*.whl
if [ -f "$1" ]; then
    test "$#" -eq 1
    python - "$1" <<'PY'
import hashlib
import sys
import tomllib
from pathlib import Path

wheel = Path(sys.argv[1])
with open("uv.lock", "rb") as lock:
    package = next(item for item in tomllib.load(lock)["package"] if item["name"] == "semgrep")
matching = next((item for item in package["wheels"] if item["url"].endswith("/" + wheel.name)), None)
with wheel.open("rb") as contents:
    digest = "sha256:" + hashlib.file_digest(contents, "sha256").hexdigest()
if not matching or matching["hash"] != digest:
    raise SystemExit("The supplied Semgrep wheel does not match uv.lock.")
PY
    uv sync --locked --no-install-project --no-default-groups --link-mode=copy --no-install-package semgrep
    uv pip install --python .venv/bin/python --no-deps --no-index --link-mode=copy "$1"
else
    uv sync --locked --no-install-project --no-default-groups --link-mode=copy
fi
SH

FROM runtime-base AS runtime
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    DEVFLOW_MODE=production DEVFLOW_PROCESS_LIMITS=1 \
    DEVFLOW_DB_PATH=/var/lib/devflow/scans.sqlite3
WORKDIR /app
COPY --from=dependencies /app/.venv/ /app/.venv/
COPY --from=git-build /git-install/usr/local/ /usr/local/
COPY --from=downloads /tools/ /usr/local/bin/
COPY --from=javascript /usr/local/bin/node /usr/local/bin/node
COPY --from=downloads /typescript/ /app/.devflow-tools/node_modules/typescript/
COPY main.py ./
COPY app_db/ app_db/
COPY backend/ backend/
COPY frontend/static/ frontend/static/
COPY parsers/ parsers/
COPY scanners/ scanners/
COPY services/ services/
COPY utils/ utils/
USER 10001:10001
RUN test "$(git --version)" = "git version 2.56.1" \
    && SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 semgrep --version && python -m bandit --version \
    && gitleaks version && python -m radon --version && osv-scanner --version \
    && node -e "console.log(require('./.devflow-tools/node_modules/typescript').version)"
EXPOSE 10000
ENV PORT=10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["python", "-c", "import os, urllib.request; p=os.getenv('PORT') if os.getenv('DEVFLOW_MODE')=='production' else os.getenv('FASTAPI_PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3).close()"]
ENTRYPOINT ["/usr/bin/tini", "-g", "--"]
CMD ["python", "main.py"]

FROM runtime AS verification
COPY tests/ tests/

FROM runtime AS production
