# Description

Test that reading a directory of captures does not write alert counts
through a freed per-file capture object when an inner packet of a tunnelled
packet alerts in the default autofp runmode.

Packets read from a capture file carry a pointer to the file's
`PcapFileFileVars` in `pcap_v.pfv`, which is not cleared when the packet is
returned to the pool. The reader thread in autofp also decodes tunnelled
packets, taking the inner packet from the same pool. Nothing sets the file
pointer on an inner packet, so it can keep the pointer from the last file
packet that used the same pool entry. Directory mode frees the first file's
object once that file is done, so when an inner packet of the second file
alerts, the capture alert hook updates an alert count through the stale
pointer (`PcapFileAddAlertCount()` in `src/source-pcap-file-helper.c`). An
AddressSanitizer build reports a heap-use-after-free write and exits
non-zero, so the test fails.

This path does not depend on the end-of-capture flow timeout pass. The
packet pool is limited with `max-pending-packets=128` so the reader recycles
pool entries between the two short files. Which inner packet hits the stale
pointer depends on thread timing.

# Rules

`sid:9100111` matches `SVTESTMARKER9362` in the inner UDP datagram, once per
packet.

# PCAP

`pcaps/1.pcap` and `pcaps/2.pcap` each contain 256 GRE packets from 10.0.0.1
to 10.0.0.2. Every packet carries an inner UDP datagram to 192.168.0.2:514
with the marker string. The inner source is 192.168.1.1 in the first file and
192.168.2.1 in the second. The captures were written by `gre.py`.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9362
