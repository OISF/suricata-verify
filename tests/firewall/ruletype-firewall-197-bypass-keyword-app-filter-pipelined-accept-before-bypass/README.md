Expectation
-----------

Two pipelined HTTP requests in one packet: a firewall `accept:flow` rule
(sid:5001) matches the first (/bar/), an `accept:flow` rule with `bypass`
(sid:5003) the second (/foo/). sid:5001 wins, so the flow is accepted but not
bypassed. TD is still skipped for that packet (sid:100001); this pins current
behavior.

Pcap
----

Reused from ruletype-firewall-88-default-accept-tx-pipeline.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
