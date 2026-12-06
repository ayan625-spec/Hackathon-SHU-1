"""Apply limits before starting a production scanner or Git process."""
import os
import resource
import sys
from math import ceil


def limit(kind, ceiling):
    _, hard = resource.getrlimit(kind)
    cap = ceiling if hard == resource.RLIM_INFINITY else min(ceiling, hard)
    resource.setrlimit(kind, (cap, cap))


if __name__ == "__main__":
    seconds, *command = sys.argv[1:]
    limit(resource.RLIMIT_CPU, ceil(float(seconds)) + 5)
    limit(resource.RLIMIT_FSIZE, 64 * 1024 * 1024)
    limit(resource.RLIMIT_CORE, 0)
    os.execv(command[0], command)
