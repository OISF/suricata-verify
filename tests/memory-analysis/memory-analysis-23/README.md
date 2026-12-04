With resources.memory.heap: yes, the stats event carries
resources.memory.heap when Suricata logs that it reads heap statistics
from glibc, jemalloc or tcmalloc, and leaves it out when it logs that
none are available. heap.in_use must be at least half of RSS at
shutdown, which a value that is never refreshed would fail.

check.py derives the expected allocator from LD_PRELOAD, so the test
can be rerun with jemalloc, tcmalloc or another malloc replacement
preloaded.
