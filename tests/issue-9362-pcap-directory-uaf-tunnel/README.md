# Description

Regression test for a use-after-free write in the pcap file capture hook
when Suricata reads a directory of captures, reached through tunnel packets
in the default autofp runmode.

Packets read from a pcap file carry a pointer to the `PcapFileFileVars` of
their file in `pcap_v.pfv`. That pointer was not cleared when a packet was
returned to the pool. In the autofp runmode the reader thread also decodes,
so the packet that holds the inner part of a tunnelled packet is taken from
the same pool as the packets read from the file. Nothing sets the pointer on
an inner packet, so it kept the one from the last time that packet was used
for a file packet.

In pcap directory mode (`-r <directory>`) the `PcapFileFileVars` of a file
is freed once the file has been read and its last packet is released. With
two files in the directory, inner packets of the second file reuse packets
that still point at the first file. When one of them alerts,
`PcapCaptureOnPacketWithAlerts()` passes the dangling pointer to
`PcapFileAddAlertCount()` in `src/source-pcap-file-helper.c`, an atomic add
into freed heap.

This does not depend on the flow timeout pass at the end of the run, which
is what `issue-9362-pcap-directory-uaf` covers in the single runmode.

`max-pending-packets` is lowered to 128 so the reader thread recycles its
packets within the two short files. With the default of 1024 each file
would need more than 512 tunnelled packets.

Before the fix an AddressSanitizer build aborts with a heap-use-after-free
(WRITE of size 8 in `PcapFileAddAlertCount`), so Suricata exits non-zero and
the test fails. Which inner packet hits the stale pointer depends on thread
timing, but a fixed build never fails. On a fixed build Suricata exits
cleanly and every inner packet alerts.

# Rules

`sid:9100011` matches the `SVTESTMARKER9362` string in the inner UDP
datagram, once per packet.

# PCAP

`pcaps/1.pcap` and `pcaps/2.pcap` contain no real traffic and were written
by `gre.py`. Each holds 256 GRE packets from 10.0.0.1 to 10.0.0.2, every one
carrying a UDP datagram to 192.168.0.2:514 with the string the rule matches.
The inner source address is 192.168.1.1 in the first file and 192.168.2.1 in
the second, so the checks can count the alerts of each file.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9362
