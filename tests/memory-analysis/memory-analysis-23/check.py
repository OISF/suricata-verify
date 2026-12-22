import json
import os
import platform
import re
import subprocess
import sys

# Suricata logs which allocator it reads heap statistics from. When it found
# one, the stats event must carry heap.in_use; when it didn't, the counters
# must be left out.
#
# With LD_PRELOAD naming jemalloc or tcmalloc, that allocator must be the one
# found, and any other preload must find none. Without a preload, a glibc
# system and a build without ASAN must find glibc.
def sanitized():
    exe = os.path.join(os.environ.get("SRCDIR", "."), "src", "suricata")
    try:
        out = subprocess.run([exe, "--build-info"], capture_output=True, text=True).stdout
    except OSError:
        return True
    return "-fsanitize=address" in out


preload = os.environ.get("LD_PRELOAD", "")
if preload:
    first = preload.replace(":", " ").split()[0]
    allowed = next(((a,) for a in ("jemalloc", "tcmalloc") if a in first), (None,))
elif platform.libc_ver()[0] == "glibc" and not sanitized():
    allowed = ("glibc",)
else:
    # the ASAN runtime replaces malloc; other platforms have other allocators
    allowed = ("glibc", "jemalloc", "tcmalloc", None)

log = open("suricata.log").read()
found = re.search(r"heap statistics from (\w+)$", log, re.M)
missing = "heap statistics not available for this allocator" in log
if bool(found) == missing:
    sys.exit("expected exactly one heap statistics log line")
name = found.group(1) if found else None
if name not in allowed:
    sys.exit("allocator %s, expected one of %s" % (name, allowed))

stats = [json.loads(line) for line in open("eve.json")]
stats = [e["stats"] for e in stats if e.get("event_type") == "stats"]
if not stats:
    sys.exit("no stats event")
mem = stats[-1]["resources"]["memory"]

if name:
    # most of the resident memory at shutdown is heap: packet pools, flows,
    # detection contexts. A value read once at startup and never refreshed
    # would be far below half of RSS.
    ok = mem.get("heap", {}).get("in_use", 0) * 2 >= mem["rss"]["current"]
else:
    ok = "heap" not in mem
print("ok" if ok else "bad: allocator=%s heap=%s rss=%s" % (
    name, mem.get("heap"), mem["rss"]["current"]))
