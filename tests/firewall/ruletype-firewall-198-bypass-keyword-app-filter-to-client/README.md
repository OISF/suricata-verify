Expectation
-----------

A firewall `accept:flow` rule with `bypass` (sid:5004) at the to_client hook
`http1:response_line` bypasses the flow on the first response. TD runs on the
request (sid:100001), not on the responses (sid:100002).

Pcap
----

Reused from ruletype-firewall-88-default-accept-tx-pipeline.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
