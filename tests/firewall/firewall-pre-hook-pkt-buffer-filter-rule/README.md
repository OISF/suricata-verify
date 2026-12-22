Expectation
-----------

A `packet:filter` rule is not evaluated in the `pre_flow` and `pre_stream`
hooks, also when a `pre_flow` rule has a fast pattern on the same packet
header buffer and the hooks share the prefilter. sid:2 (`tcp:all` with
`tcp.hdr`) matches the 7 packets of the client and alerts once for each.

Pcap
----

Reused from the `firewall-pre-hook-tcp-pkt-other-hook` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10331
