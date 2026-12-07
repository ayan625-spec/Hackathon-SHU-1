"""Run a native scanner inside the application-owned process tree on Windows."""
import subprocess
import sys


def main():
    try:
        return subprocess.run(sys.argv[1:], check=False).returncode
    except OSError as error:
        code = getattr(error, "winerror", None)
        if code in {5, 577, 1260, 4551}:
            print(f"Native executable launch denied (WinError {code}).", file=sys.stderr)
        elif isinstance(error, FileNotFoundError):
            print("Native executable was not found.", file=sys.stderr)
        else:
            print("Native executable launch failed.", file=sys.stderr)
        return 126


if __name__ == "__main__":
    raise SystemExit(main())
