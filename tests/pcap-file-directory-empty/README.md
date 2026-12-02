# Purpose

Redmine #3040 scope: a directory argument with nothing to read is an empty run,
not a failed one.

# Behavior

The directory scan finds no file, so `pcap: read 0 files, 0 packets, 0 bytes`
and the run ends through the normal path. Exit code 0, on main and here.

# Pcap

None. The `setup` step makes an empty directory in the output dir; git cannot
track an empty directory in the test dir itself.
