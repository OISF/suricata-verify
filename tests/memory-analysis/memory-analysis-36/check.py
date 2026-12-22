import json
import os
import sys

stats = [json.loads(line) for line in open("eve.json")]
stats = [e["stats"] for e in stats if e.get("event_type") == "stats"]
if not stats:
    sys.exit("no stats event")
res = stats[-1]["resources"]
mem = res["memory"]
cpu = res["cpu"]
problems = []

# Suricata runs in the runner's cgroup; find which cgroup files it can read
cgdir = None
try:
    for line in open("/proc/self/cgroup"):
        if line.startswith("0::"):
            cgdir = "/sys/fs/cgroup" + line[3:].strip()
except OSError:
    pass


def cgfile(name):
    if cgdir is None:
        return None
    try:
        return open(os.path.join(cgdir, name)).read()
    except OSError:
        return None


# memcaps: one entry per memcap, each peak at least its in_use, and the
# entries add up to the totals
names = ["flow", "stream", "reassembly", "defrag", "host", "ippair", "http",
         "http_byterange", "ftp", "thresholds"]
memcaps = mem["memcaps"]
for n in names:
    m = memcaps.get(n)
    if m is None:
        problems.append("memcaps.%s missing" % n)
        continue
    if m["peak"] < m["in_use"]:
        problems.append("memcaps.%s.peak below in_use" % n)
    if m["total"] and m["peak"] > m["total"]:
        problems.append("memcaps.%s.peak above total" % n)
if not problems:
    if sum(memcaps[n]["in_use"] for n in names) != memcaps["in_use"]:
        problems.append("memcaps in_use entries don't add up")
    if sum(memcaps[n]["total"] for n in names) != memcaps["total"]:
        problems.append("memcaps total entries don't add up")
if memcaps["peak"] < memcaps["in_use"]:
    problems.append("memcaps.peak below in_use")

heap = mem.get("heap")
if heap is not None and heap["uncapped_peak"] < heap["uncapped"]:
    problems.append("heap.uncapped_peak below uncapped")

# cgroup memory: limit only when memory.max isn't "max", events when
# memory.events exists
cg = mem.get("cgroup", {})
mmax = cgfile("memory.max")
if ("limit" in cg) != (mmax is not None and not mmax.startswith("max")):
    problems.append("cgroup.limit present=%s, memory.max=%r" % ("limit" in cg, mmax))
if ("events" in cg) != (cgfile("memory.events") is not None):
    problems.append("cgroup.events present=%s" % ("events" in cg))

# cpu; the CPUs available and the cores the workers may run on are measured
# on Linux only, and read 0 on other systems
if cpu["workers"]["threads"] <= 0:
    problems.append("cpu.workers.threads is 0")
if sys.platform == "linux":
    if cpu["available"] <= 0:
        problems.append("cpu.available is 0")
    if not 0 < cpu["workers"]["cores"] <= cpu["available"]:
        problems.append("cpu.workers.cores %d not in 1..%d" % (
            cpu["workers"]["cores"], cpu["available"]))
elif cpu["available"] != 0 or cpu["workers"]["cores"] != 0:
    problems.append("cpu.available %d and cpu.workers.cores %d, expected 0" % (
        cpu["available"], cpu["workers"]["cores"]))
for k in ("used", "busiest_worker"):
    if cpu[k]["peak_millicores"] < cpu[k]["millicores"]:
        problems.append("cpu.%s peak below current" % k)
if cpu["time"]["user_ms"] + cpu["time"]["system_ms"] <= 0:
    problems.append("cpu.time is 0")
cmax = cgfile("cpu.max")
ccg = cpu.get("cgroup", {})
if ("limit_millicores" in ccg) != (cmax is not None and not cmax.startswith("max")):
    problems.append("cpu.cgroup.limit_millicores present=%s, cpu.max=%r" % (
        "limit_millicores" in ccg, cmax))
if ("usage_ms" in ccg) != (cgfile("cpu.stat") is not None):
    problems.append("cpu.cgroup.usage_ms present=%s" % ("usage_ms" in ccg))

print("ok" if not problems else "; ".join(problems))
