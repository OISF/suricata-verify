Expectation
-----------

`accept:hook` in a firewall rule with a payload keyword on the `pre_flow` hook
does not skip the `pre_stream` rules. Packet 8
is accepted in `pre_flow` by sid:1 and dropped in `pre_stream` by sid:2.

Pcap
----

Reused from the `firewall-pre-hook-tcp-pkt-other-hook` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
