Expectation
-----------

A firewall rule on a packet hook can use `tcp` payload keywords with `depth`
or `offset`. Such a rule inspects both the payload of the packet and the
reassembled stream. sid:2 matches on the payload of a single segment, sid:3 on
stream data that is split over two segments and drops the flow. sid:1 looks
for content that is at the start of neither a packet nor the stream: no match.

Pcap
----

Reused from the `firewall-pkt-hook-payload-udp-icmp` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
