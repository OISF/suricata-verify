Expectation
-----------

A rule that only has `app-layer-protocol` is evaluated once per direction, on the first packet
after the protocol was detected. When the `pre_stream` default policy of the firewall drops that
packet, the rule still alerts on the flow.

Pcap
----

Made with `mkpcap.py` (scapy). Packet 7, a plain ACK of the server, is the dropped one.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
