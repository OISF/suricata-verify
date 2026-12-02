# Purpose

Boundary of Redmine #3040: a file that gets through init and then fails to read
is logged but does not fail the run. Exit code stays 0.

# Behavior

The first record is complete, so `InitPcapFile()` succeeds and the packet is
dispatched. The next read hits the cut and logs `error code -1 truncated dump
file`; `PcapFileDispatch()` ends the loop with `TM_ECODE_DONE`, which the reader
loop treats as normal completion.

Read errors after init are outside the path this MR fixes, so this test pins
today's behavior on purpose: if that ever starts failing the run, it shows up
here as a changed exit code rather than as a silent difference.

Expected: exit code 0, the read error logged once, no init failure.

# Pcap

`input.pcap` is a valid single-packet pcap with 8 trailing zero bytes, half a
record header. `gen-input-pcap.py` regenerates it.
