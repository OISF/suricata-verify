# Description

Test that in pcap directory mode an alert on the inner packet of a tunnelled
packet is counted against the file the packet was read from, so that
`pcap-file.delete-when-done: non-alerts` keeps the file that alerted and
deletes the one that did not.

The inner packet of a tunnelled packet has no file of its own. Its alerts
were counted against the file the reader was on when the alert was raised.
In the default autofp runmode the reader thread is ahead of the workers, so
by then it is usually on the next file. That file was then kept, and the
file that did alert could be deleted. The alerts are now counted against
the file of the root packet.

Before the fix `2.pcap` is kept and the test fails. Whether `1.pcap` is
deleted as well depends on thread timing.

# Rules

`sid:9100021` matches the `SVTESTMARKER9362` string in the inner UDP
datagram.

# PCAP

`pcaps/1.pcap` and `pcaps/2.pcap` contain no real traffic and were written
by `gre.py`. Each holds 32 GRE packets from 10.0.0.1 to 10.0.0.2, every one
carrying a UDP datagram from 192.168.1.1 to 192.168.0.2:514. The datagrams
in `1.pcap` hold the string the rule matches, those in `2.pcap` do not.

The files are copied to the output directory before the run, with
modification times that make `1.pcap` the first file read.

# Ticket

https://redmine.openinfosecfoundation.org/issues/9362
