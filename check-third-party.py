# check-third-party.py - verify the third-party capture manifest matches the tree
#
# SPDX-License-Identifier: MIT
#
# Copyright (c) 2026 Open Information Security Foundation
#
# Permission to use, copy, modify, and/or distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE.

"""Check LICENSE-THIRD-PARTY against the files it lists.

Only what is mechanically exact is checked: the sha256 recorded for each
capture against the file on disk, and that each listed path exists. README
prose is deliberately not compared to the manifest - it cannot be checked
without parsing English, and a half-check would read as a guarantee.
"""

import argparse
import hashlib
import os
import re
import sys

ENTRY = re.compile(
    r"^- `(?P<path>[^`]+)`\n"
    r"  upstream: `(?P<up>[^`]+)` at commit `(?P<commit>[^`]+)`\n"
    r"  sha256: `(?P<sha>[0-9a-f]{64})`\n",
    re.M,
)


def main():
    parser = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    parser.add_argument(
        "-n",
        "--notice",
        default=os.path.join(here, "LICENSE-THIRD-PARTY"),
        help="manifest to check; defaults to the one beside this script so the CI "
        "step can run it from the suricata source tree",
    )
    parser.add_argument("-q", "--quiet", action="store_true")
    args = parser.parse_args()

    if not os.path.exists(args.notice):
        print("ERROR: %s not found" % (args.notice))
        return 1

    # paths in the manifest are repo relative; the notice normally sits at the
    # repo root, but -n from elsewhere must not change what they resolve to
    root = here
    with open(args.notice, "r") as fh:
        text = fh.read()

    checked = passed = failed = 0
    for m in ENTRY.finditer(text):
        checked += 1
        path = os.path.join(root, m.group("path"))
        if not os.path.exists(path):
            print("FAIL: %s: listed in %s but not in the tree" % (m.group("path"), args.notice))
            failed += 1
            continue
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if digest != m.group("sha"):
            print(
                "FAIL: %s: manifest sha256 %s, file sha256 %s"
                % (m.group("path"), m.group("sha")[:12] + "...", digest[:12] + "...")
            )
            failed += 1
            continue
        passed += 1

    # a capture carrying third-party bytes that is not listed is the other way
    # this file goes stale, so say so rather than pass silently.
    listed = {m.group("path") for m in ENTRY.finditer(text)}
    for dirpath, dirnames, filenames in os.walk(os.path.join(root, "tests")):
        for name in filenames:
            if not name.endswith(".pcap"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            if rel in listed:
                continue
            head = os.path.join(dirpath, "README.md")
            if os.path.exists(head) and "zeek/zeek" in open(head, errors="ignore").read():
                print("FAIL: %s cites Zeek provenance but is not in the manifest" % (rel))
                failed += 1

    if not args.quiet:
        print("CHECKED: %d" % (checked))
        print("PASSED:  %d" % (passed))
        print("FAILED:  %d" % (failed))

    return 1 if failed > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
