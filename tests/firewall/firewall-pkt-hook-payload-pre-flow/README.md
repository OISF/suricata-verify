Expectation
-----------

Payload keywords in a firewall rule on the `pre_flow` hook inspect the payload
of the packet itself, as the hook runs before the flow and the stream are
updated. sid:1 (`udp`), sid:2 (`icmp`), sid:3 (`tcp`) and sid:4 (`ip`) drop the
packets that carry their content at the `pre_flow` hook. sid:5 looks for
"foobar", which the client sends split over two tcp segments, and sid:6 for
payload that is not sent: no match.

The first rule accepts every packet in `packet:filter`, so the drops can only
come from the `pre_flow` hook.

Pcap
----

Reused from the `firewall-pkt-hook-payload-udp-icmp` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
