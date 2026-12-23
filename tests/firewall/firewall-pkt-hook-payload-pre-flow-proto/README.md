Expectation
-----------

A tcp firewall rule with a payload keyword on the `pre_flow` hook only applies
to TCP packets: the UDP datagram with the same ports and payload is not dropped.

Pcap
----

Reused from the `firewall-pre-flow-proto` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
