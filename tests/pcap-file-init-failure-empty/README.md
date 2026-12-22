# Purpose

Redmine #3040: `-r` on a 0-byte file must not exit 0.

# Behavior

`pcap_open_offline()` reports `truncated dump file; tried to read 4 file header
bytes, only got 0`, so `InitPcapFile()` fails before any packet is read.

Expected: exit code 1, both messages in the log.

# Pcap

`input.pcap` is empty by design. `gen-input-pcap.py` regenerates it.
