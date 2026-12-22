Expectation
-----------

Firewall rules with payload keywords on the `pre_flow` and the `pre_stream`
hook, loaded together, are each evaluated in their own hook. sid:2
(`drop:flow tcp:pre_stream` with `content`) matches packet 4 in
`pre_stream`, where the packet has a flow: the packet and the rest of the flow
are dropped.

Pcap
----

Reused from the `firewall-pre-hook-tcp-pkt-other-hook` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
