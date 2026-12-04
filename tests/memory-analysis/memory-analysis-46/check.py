import re

UNITS = {"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}


def estimate(log, stage):
    m = re.findall(stage + r": memory limit of \S+ \S+, expected to use (\S+) (\w+)", log)
    if len(m) != 1:
        print("%d estimates logged %s" % (len(m), stage))
        raise SystemExit(0)
    return float(m[0][0]) * UNITS[m[0][1]]


log = open("suricata.log").read()
first = estimate(log, "before loading rules")
second = estimate(log, "after thread setup")

# the worker's 65534 packets, counting only their 1514 byte data buffers
pool = 65534 * 1514
if second - first < pool:
    print("the estimate grew by %d, less than the %d of one packet pool" % (
        second - first, pool))
else:
    print("ok")
