"""Vercel entry point. The standalone Docker entry point remains main.py."""

import hashlib
import os
import shutil
import tarfile
import tempfile
from pathlib import Path


def configure_native_tools():
    root = Path(__file__).resolve().parent
    archive = root / "native-tools.tar.gz"
    with archive.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    scratch = Path("/tmp")
    location = scratch / f"devflow-tools-{digest}"
    if not location.is_dir():
        pending = Path(tempfile.mkdtemp(dir=scratch, prefix="devflow-native-"))
        try:
            with tarfile.open(archive, "r:gz") as package:
                package.extractall(pending, filter="data")
            try:
                pending.rename(location)
            except OSError:
                if not location.is_dir():
                    raise
        finally:
            if pending.is_dir():
                shutil.rmtree(pending)
    os.environ.update(
        DEVFLOW_MODE="production", DEVFLOW_VERCEL="1", DEVFLOW_PROCESS_LIMITS="1", TMPDIR=str(scratch),
        PATH=os.pathsep.join((str(location / "bin"), os.environ.get("PATH", os.defpath))),
        GIT_PATH=str(location / "bin" / "git"), NODE_PATH=str(location / "bin" / "node"),
        GITLEAKS_PATH=str(location / "bin" / "gitleaks"), OSV_SCANNER_PATH=str(location / "bin" / "osv-scanner"),
        DEVFLOW_TYPESCRIPT_PATH=str(location / "typescript" / "lib" / "typescript.js"),
    )


configure_native_tools()

from backend.main import app
from vercel.functions import wait_until

app.state.keep_scan_alive = wait_until
