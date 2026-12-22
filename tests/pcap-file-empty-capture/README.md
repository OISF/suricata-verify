# Purpose

Redmine #3040, the side that must keep passing: a valid capture file with zero
packets exits 0.

# Behavior

`InitPcapFile()` succeeds; the first `pcap_next_ex()` returns -2, which is end of
file, not an error. Treating -2 as a failure looks plausible next to the cases
this ticket is about and breaks every empty capture, so the distinction is
pinned here. `bpf-command-line` covers the neighbouring case of a filter that
matches nothing in a non-empty file.

Expected: exit code 0, `read 1 file, 0 packets`, no init failure.

The socket shape of the same bug is Redmine #5502: a 0-packet file as the first
run of a unix socket daemon has to finish and report, not stall the run.

# Pcap

`input.pcap` is a 24-byte global header and nothing else.
`gen-input-pcap.py` regenerates it.
