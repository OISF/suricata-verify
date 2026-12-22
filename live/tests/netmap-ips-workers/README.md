# Netmap IPS with the workers runmode

Suricata forwards between two interfaces with netmap in IPS mode. A 16 MiB
file fetched over HTTP must arrive unchanged, and ICMP echo requests must
be dropped.

In this runmode packets are forwarded by swapping netmap buffers and the tx
ring is synced once per batch. The test checks that the first is in use.

The netmap kernel module must be loaded, or the test is skipped.

Ticket: https://redmine.openinfosecfoundation.org/issues/9574
