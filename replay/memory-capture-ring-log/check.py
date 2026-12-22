import re
from collections import Counter

# "[pid - W#01-eth0] ... rx ring params: ..."
threads = Counter()
with open("suricata.log") as f:
    for line in f:
        if "rx ring" in line:
            threads[re.match(r"\[\d+ - ([^\]]+)\]", line).group(1)] += 1

assert threads, "no rx ring lines"
assert all(n == 1 for n in threads.values()), threads
print("ok")
