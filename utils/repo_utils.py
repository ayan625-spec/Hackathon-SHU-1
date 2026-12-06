import re
from collections import Counter
from pathlib import Path

LANGUAGES = {
    ".py": "Python", ".pyw": "Python", ".pyi": "Python",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".html": "HTML", ".htm": "HTML", ".yml": "YAML", ".yaml": "YAML", ".tf": "Terraform",
    ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".java": "Java",
    ".cs": "C#", ".cpp": "C++", ".c": "C", ".rs": "Rust", ".sh": "Shell",
    ".vue": "Vue", ".svelte": "Svelte", ".kt": "Kotlin", ".swift": "Swift",
    ".sql": "SQL", ".css": "CSS", ".json": "JSON", ".toml": "TOML",
}
SAST_LANGUAGES = {"Python", "JavaScript", "TypeScript", "HTML", "YAML", "Terraform",
                  "Dockerfile", "Go", "Ruby", "Java", "CSS"}
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "requirements.txt", "pipfile.lock", "poetry.lock", "pdm.lock", "pylock.toml", "uv.lock",
    "go.mod", "cargo.lock", "composer.lock", "gemfile.lock", "gems.locked", "packages.lock.json",
    "gradle.lockfile", "pubspec.lock", "renv.lock", "conan.lock", "mix.lock",
}
MANIFEST_ECOSYSTEMS = {
    "package.json": "npm", "pyproject.toml": "PyPI", "pipfile": "PyPI", "setup.py": "PyPI",
    "setup.cfg": "PyPI", "gemfile": "RubyGems", "cargo.toml": "crates.io",
    "composer.json": "Packagist", "pom.xml": "Maven", "build.gradle": "Maven",
    "build.gradle.kts": "Maven", "pubspec.yaml": "Pub",
}
LOCK_ECOSYSTEMS = {
    **dict.fromkeys(("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"), "npm"),
    **dict.fromkeys(("pipfile.lock", "poetry.lock", "pdm.lock", "pylock.toml", "uv.lock"), "PyPI"),
    "go.mod": "Go", "cargo.lock": "crates.io", "composer.lock": "Packagist", "gemfile.lock": "RubyGems",
    "gems.locked": "RubyGems", "packages.lock.json": "NuGet", "gradle.lockfile": "Maven",
    "pubspec.lock": "Pub", "renv.lock": "CRAN", "conan.lock": "Conan", "mix.lock": "Hex",
}
CONTROL_FILES = {".semgrepignore", ".semgrepignore-v2", ".bandit", ".gitignore"}


def describe_repository(root):
    paths = sorted(path.relative_to(root).as_posix() for path in root.rglob("*")
                   if path.is_file() and not path.is_symlink())
    languages = Counter(filter(None, map(detect_language, paths)))
    return {"files": len(paths), "languages": dict(sorted(languages.items())), "paths": paths}


def detect_language(path):
    name = Path(path).name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "Dockerfile"
    return LANGUAGES.get(Path(name).suffix)


def is_lockfile(path):
    name = Path(path).name.lower()
    return (name in LOCKFILES or name.endswith(".cdx.json") or name.endswith(".spdx.json")
            or re.fullmatch(r"requirements[-_.][\w.-]+\.txt", name) is not None)


def unlocked_ecosystems(paths, manifests):
    locked = set()
    for path in map(Path, manifests):
        name = path.name.lower()
        ecosystem = "PyPI" if name.startswith("requirements") else LOCK_ECOSYSTEMS.get(name)
        if ecosystem:
            locked.add((path.parent, ecosystem))
    declared = {(path.parent, MANIFEST_ECOSYSTEMS[path.name.lower()]) for path in map(Path, paths)
                if path.name.lower() in MANIFEST_ECOSYSTEMS}
    return declared - locked
