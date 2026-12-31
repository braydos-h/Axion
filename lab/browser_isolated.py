"""Run browser_lab in a fresh user/network namespace with loopback only.

The parent namespace FD is inherited so the child can verify it differs before
bringing up its own loopback. No host network configuration is modified.
"""
import os
from pathlib import Path
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parent.parent
    fd = os.open('/proc/self/ns/net', os.O_RDONLY)
    try:
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                   str(root / 'lab' / 'browser_lab.py'), '--namespace-fd', str(fd), *sys.argv[1:]]
        return subprocess.call(command, cwd=root, pass_fds=(fd,))
    finally:
        os.close(fd)


if __name__ == '__main__':
    raise SystemExit(main())
