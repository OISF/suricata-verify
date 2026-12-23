# Netmap IPS with the autofp runmode

Suricata forwards between two interfaces with netmap in IPS mode. A 16 MiB
file fetched over HTTP must arrive unchanged, and ICMP echo requests must
be dropped.

In this runmode packets are copied to the tx ring, which is synced for each
packet.

The netmap kernel module must be loaded, or the test is skipped.

Ticket: https://redmine.openinfosecfoundation.org/issues/9574
