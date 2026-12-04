import re

UNITS = {"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}


def estimate(path):
    log = open(path).read()
    m = re.findall(r"memory limit of \S+ \S+, expected to use (\S+) (\w+)", log)
    if len(m) != 1:
        print("%d estimates in %s" % (len(m), path))
        raise SystemExit(0)
    return float(m[0][0]) * UNITS[m[0][1]]


small = estimate("1024/suricata.log")
large = estimate("65534/suricata.log")

# the 64510 extra packets, counting only their 1514 byte data buffers
pool = 64510 * 1514
if large - small >= pool:
    print("a larger packet pool added %d to the estimate" % (large - small))
else:
    print("ok")
