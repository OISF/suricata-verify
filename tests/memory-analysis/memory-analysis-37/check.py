import json
import os

# 4 memory and 2 cpu files at most, however many pcap files were read
fds = int(open("cgroup-fds").read())
if fds > 6:
    print("%d cgroup files open after 3 pcap files" % fds)
    raise SystemExit(0)

# the cgroup counters are reported for every pcap file when the host has
# cgroup v2, and the counters tied to the startup check never are
with_cgroup = os.path.exists("/sys/fs/cgroup/cgroup.controllers")
for n in (1, 2, 3):
    res = json.loads(open("stats%d.json" % n).read())["stats"]["resources"]
    mem = res["memory"]
    if with_cgroup and "current" not in mem.get("cgroup", {}):
        print("pcap %d: no resources.memory.cgroup.current" % n)
        raise SystemExit(0)
    if with_cgroup and "usage_ms" not in res["cpu"].get("cgroup", {}):
        print("pcap %d: no resources.cpu.cgroup.usage_ms" % n)
        raise SystemExit(0)
    for key in ("estimate", "limit"):
        if key in mem:
            print("pcap %d: resources.memory.%s reported in unix-socket mode" % (n, key))
            raise SystemExit(0)
    for key in ("startup", "uncapped", "uncapped_peak"):
        if key in mem.get("heap", {}):
            print("pcap %d: resources.memory.heap.%s reported in unix-socket mode" % (n, key))
            raise SystemExit(0)
print("ok")
