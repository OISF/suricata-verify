import json
import os
import platform
import re
import subprocess
import sys

# --memory-analysis reports the allocator Suricata logged at startup and its
# heap in use, or neither field when no allocator's statistics can be read.
# The allowed allocators follow LD_PRELOAD as in memory-analysis-23.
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

j = json.loads(open("memory-analysis.json").read())
if name:
    ok = j.get("allocator") == name and j.get("heap_in_use", 0) > 0
else:
    ok = "allocator" not in j and "heap_in_use" not in j
print("ok" if ok else "bad: allocator=%s json allocator=%s heap_in_use=%s" % (
    name, j.get("allocator"), j.get("heap_in_use")))
