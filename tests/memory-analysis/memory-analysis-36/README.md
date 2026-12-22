The stats event reports each memcap's in_use, peak and total, which add
up to the memcaps totals; every peak is at least its current value; the
cgroup memory limit and events and the cgroup CPU counters appear when
the cgroup has the matching files; and resources.cpu reports the packet
threads and, on Linux, the CPUs available and the cores the packet
threads may run on. Those two read 0 on other systems.
