Expectation
-----------

A threat detection rule on the `pre_flow` hook only matches packets of its
protocol. sid:1 (`tcp:pre_flow`) alerts on the TCP packets only, sid:2
(`udp:pre_flow`) on the UDP datagram only, and neither on the ICMP echo.

Pcap
----

Reused from the `firewall-pre-flow-proto` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10332
