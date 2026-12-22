Expectation
-----------

An `accept:packet` rule on the `pre_flow` hook for the address 192.168.1.1 only accepts packets
of that address. Frames without a decoded IP header are not accepted by it: an ARP request, a
frame with an unknown ethertype, and a SYN to port 22 from 10.0.0.1 behind 4 VLAN tags
(`decoder.vlan.too_many_layers`).

Pcap
----

`mkpcap.py` (scapy). The 3 frames, then one UDP packet from 192.168.1.1.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
