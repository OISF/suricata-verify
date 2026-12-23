Expectation
-----------

A firewall rule on the `pre_flow` hook only applies to packets of the rule's
protocol, although the hook is evaluated for every packet. sid:1
(`tcp:pre_flow` to port 8080) alerts on the TCP packets of the client and not
on the UDP datagram to the same port. sid:2 (`udp:pre_flow`) drops the UDP
datagram and leaves the ICMP echo and the TCP session alone.

Pcap
----

Made with `gen.py` (scapy): a UDP datagram, an ICMP echo and a TCP session between the same
hosts, UDP and TCP on the same ports, each carrying "foobar".

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10332
