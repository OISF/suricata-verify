# Purpose

Redmine #3040: `-r` on a file that is not a pcap at all must not exit 0.

# Behavior

No magic matches, so `InitPcapFile()` fails with `unknown file format`.

Expected: exit code 1, both messages in the log.

# Pcap

`input.pcap` is one line of printable text, so no pcap magic of any variant
matches. Printable on purpose: a binary blob here would be skipped by the
repository's own content checks, this way the fixture is readable in the diff.
`gen-input-pcap.py` regenerates it.
