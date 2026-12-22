Expectation
-----------

Payload keywords in a firewall rule on the `pre_stream` hook inspect the
payload of the packet itself, as the hook runs before stream reassembly.
sid:1 looks for "foobar", which the client sends split over two segments: no
match. sid:2 looks for "more data", which is in a single segment: that packet
is dropped at the `pre_stream` hook.

The first rule accepts every packet in `packet:filter`, so the drop can only
come from the `pre_stream` hook.

Pcap
----

Reused from the `firewall-pkt-hook-payload-stream` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
