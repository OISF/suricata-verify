The stats event's resources.memory section reports memcaps.in_use
below memcaps.total. With heap statistics, heap.startup is nonzero,
heap.uncapped stays well below heap.startup for a small pcap, and
heap.in_use is heap.startup plus memcaps.in_use plus heap.uncapped.
The cgroup.current and cgroup.peak counters appear exactly when the
cgroup v2 group of the process has memory.current and memory.peak.
