#!/usr/bin/env python3
"""Check that every command returned by Suricata's command-list is known
locally by suricatasc (suricatasc --list-commands).

Run from the test output directory (sc.json holds the command-list reply).
"""

import json
import os
import subprocess
import sys


def find_suricatasc():
    # Same lookup as run.py
    sc = os.environ.get("SURICATASC")
    if sc:
        return sc
    target = [os.environ.get("SRCDIR", "."), "rust", "target"]
    if os.environ.get("CARGO_BUILD_TARGET"):
        target.append(os.environ["CARGO_BUILD_TARGET"])
    candidates = [os.path.join(*target, build, "suricatasc")
                  for build in ("release", "debug")]
    existing = [c for c in candidates if os.path.exists(c)]
    if not existing:
        sys.exit("suricatasc not found in: " + ", ".join(candidates))
    # run.py picks release or debug from the build features; use the newest
    return max(existing, key=os.path.getmtime)


def main():
    with open("sc.json") as f:
        reply = json.loads(f.readline())
    server = set(reply["message"]["commands"])

    out = subprocess.run([find_suricatasc(), "--list-commands"],
                         check=True, capture_output=True, text=True).stdout
    local = set(out.split())

    missing = sorted(server - local)
    if missing:
        print("commands unknown to suricatasc: " + " ".join(missing))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
