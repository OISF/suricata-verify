# Purpose

Redmine #3040: `-r` on a file cut off inside its first record must not exit 0.

# Behavior

The 24-byte global header is valid, so the format check passes, but the first
`pcap_next_ex()` fails, so the timestamp peek fails and `InitPcapFile()` fails.
Contrast pcap-file-truncated-mid-run, where the cut comes after a complete
record and init succeeds.

Expected: exit code 1, both messages in the log.

# Pcap

`input.pcap` is a valid single-packet pcap cut to 32 bytes: global header plus
half a record header. `gen-input-pcap.py` regenerates it.
