"""Create a clean Vercel upload directory with the verified Linux scanner executables."""

import argparse
import json
import shutil
import subprocess
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]
CODE_DIRS = ("app_db", "backend", "frontend/static", "parsers", "scanners", "services", "utils")
SOURCE_TYPES = {".py", ".css", ".js", ".svg", ".html", ".toml", ".yml", ".cjs", ".ignore"}


def prepare(destination, image, native_archive):
    destination = destination.resolve()
    if destination.exists():
        raise SystemExit("Choose a new empty directory outside the repository.")
    if destination == ROOT or ROOT in destination.parents:
        raise SystemExit("Keep the Vercel upload directory outside the Git workspace.")
    destination.mkdir(parents=True)
    paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", *CODE_DIRS], cwd=ROOT,
    )
    for raw in paths.decode("utf-8").split("\0"):
        path = PurePosixPath(raw)
        if path.suffix in SOURCE_TYPES and not any(part.startswith(".") for part in path.parts):
            source = ROOT.joinpath(*path.parts)
            if source.is_symlink() or not source.resolve().is_relative_to(ROOT):
                raise SystemExit(f"Unsafe source path in the deployment candidate: {path}")
            target = destination.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)

    shutil.copyfile(ROOT / "deploy" / "vercel_app.py", destination / "app.py")
    static = destination / "frontend" / "static"
    page = static / "index.html"
    marker = "<!-- deployment configuration -->"
    original = page.read_text(encoding="utf-8")
    if original.count(marker) != 1:
        raise SystemExit("The console's deployment configuration marker is missing or ambiguous.")
    (static / "deployment-config.js").write_text("globalThis.DEVFLOW_API_ORIGIN = location.origin;\n", encoding="utf-8")
    page.write_text(original.replace(marker, '<script src="/assets/deployment-config.js" defer></script>'), encoding="utf-8")
    (destination / ".python-version").write_text("3.14\n", encoding="utf-8")
    requirements = subprocess.check_output(
        ["uv", "export", "--locked", "--no-default-groups", "--no-emit-project", "--no-header", "--no-hashes"], cwd=ROOT,
    ).decode("utf-8")
    subprocess.run(["uv", "pip", "compile", "--no-header", "--generate-hashes", "--python-version", "3.14",
                    "--python-platform", "x86_64-manylinux_2_34", "--output-file", str(destination / "requirements.txt"), "-"],
                   input=requirements + "\nvercel==0.13.4\n", text=True, cwd=ROOT, stdout=subprocess.DEVNULL, check=True)
    listing = {
        "$schema": "https://openapi.vercel.sh/vercel.json",
        "framework": "fastapi",
        "git": {"deploymentEnabled": False},
        "functions": {"app.py": {"maxDuration": 300, "includeFiles": "{native-tools.tar.gz,frontend/static/**,scanners/**}"}},
        "headers": [{"source": "/(.*)", "headers": [
            {"key": "X-Content-Type-Options", "value": "nosniff"},
            {"key": "Referrer-Policy", "value": "no-referrer"},
            {"key": "Permissions-Policy", "value": "camera=(), geolocation=(), microphone=()"},
        ]}],
    }
    (destination / "vercel.json").write_text(json.dumps(listing, indent=2) + "\n", encoding="utf-8")

    archive = destination / "native-tools.tar.gz"
    if native_archive is not None:
        shutil.copyfile(native_archive, archive)
    else:
        script = (ROOT / "deploy" / "package_tools.sh").read_bytes().replace(b"\r\n", b"\n")
        with archive.open("wb") as output:
            subprocess.run(["docker", "run", "--rm", "--interactive", "--platform", "linux/amd64", "--network", "none",
                            "--entrypoint", "sh", image, "-s"], input=script, stdout=output, check=True)
    size = sum(file.stat().st_size for file in destination.rglob("*") if file.is_file())
    if size > 100_000_000:
        raise SystemExit(f"The clean source upload is {size:,} bytes and exceeds the Hobby CLI limit.")
    print(f"Prepared a clean {size:,}-byte Vercel upload without Git metadata or environment files.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--image", default="devflow-sentinel:local")
    parser.add_argument("--native-archive", type=Path, help="Reuse an archive generated from the verified Linux image.")
    args = parser.parse_args()
    prepare(args.destination, args.image, args.native_archive)
