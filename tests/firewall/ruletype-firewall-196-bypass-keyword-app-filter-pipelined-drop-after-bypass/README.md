Expectation
-----------

Two pipelined HTTP requests in one packet: a firewall `accept:flow` rule with
`bypass` (sid:5001) matches the first (/bar/), a `drop:flow` rule (sid:5002)
the second (/foo/). The drop wins and the flow must not be bypassed.

Pcap
----

Reused from ruletype-firewall-88-default-accept-tx-pipeline.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
