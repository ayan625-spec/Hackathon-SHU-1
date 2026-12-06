import os
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path

from services.scan_control import check_scan
from utils.process_runner import resolve_tool, run_process, scanner_environment

MAX_DOWNLOAD = 48 * 1024 * 1024
MAX_EXPANDED = 32 * 1024 * 1024
MAX_FILES = 12000
MAX_FILE = 4 * 1024 * 1024
_GITHUB_URL = re.compile(
    r"https://github\.com/([a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?)/([a-z0-9_.-]{1,100})/?",
    re.ASCII | re.IGNORECASE,
)
_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:\..*)?$", re.I)


def validate_github_url(value):
    match = _GITHUB_URL.fullmatch(value.strip())
    if not match:
        raise ValueError("Enter a public GitHub HTTPS repository URL such as https://github.com/owner/repository.")
    owner, repo = match.groups()
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not repo or repo in {".", ".."} or repo.endswith("."):
        raise ValueError("Enter a valid GitHub repository name.")
    return f"https://github.com/{owner.lower()}/{repo.lower()}"


class RepositoryError(Exception):
    def __init__(self, message, status=422):
        super().__init__(message)
        self.status = status


def _directory_size(root):
    total = 0
    for directory, _, files in os.walk(root):
        for name in files:
            try:
                total += (Path(directory) / name).stat().st_size
            except FileNotFoundError:
                continue
            if total > MAX_DOWNLOAD:
                return total
    return total


def _valid_parts(path):
    parts = path.split("/")
    for part in parts:
        if (not part or part in {".", ".."} or part.casefold() == ".git" or part.endswith((".", " "))
                or _RESERVED.fullmatch(part) or len(part) > 180 or re.search(r'[\x00-\x1f<>:"\\|?*]', part)):
            return None
    return parts if len(path) <= 220 else None


def _git_environment(root):
    env = scanner_environment()
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
               GIT_ALLOW_PROTOCOL="https", GIT_LFS_SKIP_SMUDGE="1", HOME=str(root))
    return env


class GitHubService:
    @staticmethod
    @contextmanager
    def snapshot(value, commit=None):
        url = validate_github_url(value)
        if commit is not None and not re.fullmatch(r"[a-f0-9]{40}", commit):
            raise RepositoryError("Provide the full lowercase 40-character Git commit SHA.")
        git = resolve_tool("git")
        if git is None:
            raise RepositoryError("Git is unavailable on the API host.", 503)
        with tempfile.TemporaryDirectory(prefix="devflow_") as temporary:
            root = Path(temporary)
            bare = root / "objects.git"
            checkout = root / "source"
            checkout.mkdir()
            env = _git_environment(root)
            secure_git = [git, "-c", "http.followRedirects=false", "-c", "credential.helper="]
            revision_name = "HEAD"
            if commit:
                init = run_process([*secure_git, "init", "--bare", "--template=", str(bare)], 10, env=env)
                if init.problem or init.exit_code != 0:
                    raise RepositoryError("Git could not initialize a temporary snapshot.", 503)
                remote = ["--git-dir", str(bare), "fetch", "--depth=1", "--no-tags", "--no-auto-maintenance",
                          f"{url}.git", commit]
                revision_name = "FETCH_HEAD"
            else:
                remote = ["clone", "--bare", "--depth=1", "--single-branch", "--no-tags", "--template=",
                          f"{url}.git", str(bare)]
            clone = run_process([*secure_git, *remote], 75, env=env,
                                monitor=lambda: _directory_size(root) <= MAX_DOWNLOAD)
            if clone.problem == "size_limit":
                raise RepositoryError("The Git download exceeded 48 MiB.", 413)
            if clone.problem == "timeout":
                raise RepositoryError("GitHub clone timed out after 75 seconds.", 504)
            if clone.problem == "unavailable":
                raise RepositoryError("Git could not start on the API host.", 503)
            if clone.problem or clone.exit_code != 0:
                diagnostic = clone.stderr.lower()
                if any(term in diagnostic for term in (b"could not resolve", b"failed to connect",
                                                       b"couldn't connect", b"ssl certificate", b"timed out")):
                    raise RepositoryError("GitHub is unreachable from the API host. Check its network connection.", 502)
                if any(term in diagnostic for term in (b"not found", b"username", b"authentication")):
                    raise RepositoryError("GitHub did not return a public repository at this URL.", 404)
                raise RepositoryError("GitHub did not provide the requested commit or a usable default branch.", 502)
            revision = run_process([git, "--git-dir", str(bare), "rev-parse", f"{revision_name}^{{commit}}"], 10, env=env)
            actual_commit = revision.stdout.decode("ascii", "replace").strip()
            if (revision.problem or revision.exit_code != 0 or not re.fullmatch(r"[a-f0-9]{40,64}", actual_commit)
                    or (commit and actual_commit != commit)):
                raise RepositoryError("The cloned repository has no readable commit.", 502)
            entries, omitted = GitHubService._materialize(git, bare, checkout, env, actual_commit)
            yield checkout, url.split("/")[-1], {"commit": actual_commit, "omitted_files": omitted,
                                                "tracked_entries": entries}

    @staticmethod
    def _materialize(git, bare, checkout, env, revision="HEAD"):
        command = [git, "--git-dir", str(bare)]
        tree = run_process([*command, "ls-tree", "-rlz", revision], 15, env=env, max_output=8 * 1024 * 1024)
        if tree.problem == "output_limit":
            raise RepositoryError("The repository file listing exceeds the configured scan limit.", 413)
        if tree.problem or tree.exit_code != 0:
            raise RepositoryError("Git could not read the repository file listing.", 502)
        entries = tree.stdout.rstrip(b"\0").split(b"\0") if tree.stdout else []
        if len(entries) > MAX_FILES:
            raise RepositoryError("The repository exceeds 12,000 tracked entries.", 413)
        blobs = []
        names = {}
        size = omitted = 0
        for entry in entries:
            check_scan()
            header, raw_path = entry.split(b"\t", 1)
            mode, kind, oid, length = header.split()
            if kind != b"blob" or mode not in {b"100644", b"100755"}:
                omitted += 1
                continue
            try:
                path = raw_path.decode("utf-8")
            except UnicodeDecodeError:
                omitted += 1
                continue
            parts = _valid_parts(path)
            if parts is None:
                omitted += 1
                continue
            # Gitleaks reads this file from the target even with an explicit ignore path.
            if len(parts) == 1 and parts[0].casefold() == ".gitleaksignore":
                omitted += 1
                continue
            for i in range(1, len(parts) + 1):
                prefix = "/".join(parts[:i])
                entry_type = (prefix, i == len(parts))
                if names.setdefault(prefix.casefold(), entry_type) != entry_type:
                    raise RepositoryError("The repository contains paths that conflict on Windows.", 422)
            length = int(length)
            if length > MAX_FILE:
                omitted += 1
                continue
            size += length
            if size > MAX_EXPANDED:
                raise RepositoryError("The repository exceeds 32 MiB of expanded file content.", 413)
            blobs.append((oid, length, parts))
        if not blobs:
            return len(entries), omitted
        result = run_process([*command, "cat-file", "--batch"], 35, env=env,
                             input_data=b"\n".join(oid for oid, _, _ in blobs) + b"\n",
                             max_output=MAX_EXPANDED + 2 * 1024 * 1024)
        if result.problem or result.exit_code != 0:
            raise RepositoryError("Git could not extract the bounded repository snapshot.", 502)
        cursor = 0
        for oid, length, parts in blobs:
            check_scan()
            separator = result.stdout.find(b"\n", cursor)
            if separator < 0 or result.stdout[cursor:separator] != b" ".join((oid, b"blob", str(length).encode())):
                raise RepositoryError("Git returned an invalid file object.", 502)
            end = separator + length + 1
            if result.stdout[end:end + 1] != b"\n":
                raise RepositoryError("Git returned an incomplete file object.", 502)
            content = result.stdout[separator + 1:end]
            if length <= 1024 and re.match(rb"version https://git-lfs.github.com/spec/v1\r?\noid sha256:[a-f0-9]{64}\r?\n", content):
                omitted += 1
            else:
                destination = checkout.joinpath(*parts)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(content)
            cursor = end + 1
        return len(entries), omitted
