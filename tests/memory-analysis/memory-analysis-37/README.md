In unix-socket mode each pcap file registers the stats counters again,
after the Landlock sandbox is in place. The cgroup files are opened once
at startup and reused: after three pcap files Suricata holds at most the
four memory and two cpu cgroup files, and every file's stats still carry
the cgroup counters. The counters that come from the startup memory check
(estimate, limit, heap.startup, heap.uncapped, heap.uncapped_peak) aren't
reported in this mode, since the check doesn't run.
