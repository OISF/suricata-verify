import json
import os
import sys

stats = [json.loads(line) for line in open("eve.json")]
stats = [e["stats"] for e in stats if e.get("event_type") == "stats"]
if not stats:
    sys.exit("no stats event")
mem = stats[-1]["resources"]["memory"]

problems = []
memcaps = mem["memcaps"]
# a small pcap leaves the memcaps far from full
if memcaps["in_use"] >= memcaps["total"]:
    problems.append("memcaps.in_use %d not below memcaps.total %d" % (
        memcaps["in_use"], memcaps["total"]))

# the heap counters are logged only when the allocator's statistics can be
# read (memory-analysis-23 checks when that is)
heap = mem.get("heap")
if heap is not None:
    if heap["startup"] <= 0:
        problems.append("heap.startup is 0")
    # a 7 KB pcap adds far less than half of the startup memory
    if heap["uncapped"] * 2 >= heap["startup"]:
        problems.append("heap.uncapped %d not below half of heap.startup %d" % (
            heap["uncapped"], heap["startup"]))
    # in_use is startup + memcaps.in_use + uncapped; the counters are read a
    # moment apart, so allow a small difference
    parts = heap["startup"] + memcaps["in_use"] + heap["uncapped"]
    if abs(heap["in_use"] - parts) > 1024 * 1024:
        problems.append("heap.in_use %d, parts add up to %d" % (heap["in_use"], parts))

# Suricata runs in the runner's cgroup. The cgroup counters are logged
# exactly when that cgroup v2 group has memory files.
cgdir = None
try:
    for line in open("/proc/self/cgroup"):
        if line.startswith("0::"):
            cgdir = "/sys/fs/cgroup" + line[3:].strip()
except OSError:
    pass
has_current = cgdir is not None and os.access(cgdir + "/memory.current", os.R_OK)
has_peak = has_current and os.access(cgdir + "/memory.peak", os.R_OK)
cgroup = mem.get("cgroup", {})
if ("current" in cgroup) != has_current:
    problems.append("cgroup.current present=%s, expected %s" % ("current" in cgroup, has_current))
if ("peak" in cgroup) != has_peak:
    problems.append("cgroup.peak present=%s, expected %s" % ("peak" in cgroup, has_peak))
if has_current and cgroup.get("current", 0) <= 0:
    problems.append("cgroup.current is 0")

print("ok" if not problems else "; ".join(problems))
