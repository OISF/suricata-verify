# Purpose

Redmine #3040, second case that must keep passing: a filter matching nothing.

# Behavior

`bpf-filter` applies to the pcap-file source too, so with `ip6` over an IPv4
capture the first `pcap_next_ex()` returns -2: end of file, zero packets, no
error. `InitPcapFile()` must not read that as a failed initialization. Main does,
which is why this test fails there even though the exit code is 0 both ways: the
log carries a "Failed to init pcap file" that never reaches "read 1 file".

`bpf-command-line` covers a filter that drops some packets and lets others
through. This is the all-dropped case.

The filter is kept free of spaces on purpose: `args:` entries are split on
whitespace, so `"udp port 9999"` would reach Suricata broken and turn the test
into a bpf compile failure.

Expected: exit code 0, `read 1 file, 0 packets`, no init failure.

# Pcap

`input.pcap` is one IPv4/UDP packet at linktype 1, the same bytes the sibling
tests use. `gen-input-pcap.py` regenerates it.
