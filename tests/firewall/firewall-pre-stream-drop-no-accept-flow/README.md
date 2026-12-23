Expectation
-----------

A firewall `drop:packet` rule on the `pre_stream` hook drops every packet of the server.
The dropped SYN/ACK also matches an `accept:flow` rule in `packet:filter`: that rule must not
be applied to a dropped packet. The flow is not accepted, and the retransmitted SYN/ACK is
dropped as well.

Pcap
----

`mkpcap.py` (scapy).

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
