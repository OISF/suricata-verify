# Purpose

Redmine #3040 scope: `-r <dir>` must keep skipping files it cannot read instead
of failing the run.

# Behavior

Two of the three files cannot be initialized. Each gets an error and a
"Failed to init pcap file ..., skipping" warning, the run continues, and the
exit code stays 0. This is the same `InitPcapFile()` failure that a single-file
run turns into a non-zero exit: directory arguments double as watched-directory
replay, where a file that is not complete yet is routine.

Expected: exit code 1 for the same files as single arguments, 0 here.

# Pcap

`input/` holds `good.pcap` (one IPv4/UDP packet, linktype 1) plus
`bad-format.pcap` (a line of text, no pcap magic) and `bad-empty.pcap` (0 bytes).
