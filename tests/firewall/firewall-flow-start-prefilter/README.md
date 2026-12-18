Expectation
-----------

A rule on the `flow_start` hook is evaluated on the first packet of each
direction of a flow only, also when the rule has a fast pattern (sid:1) or
uses the `prefilter` keyword (sid:2).

sid:1 looks for "HTTP/1.1", which is in the request and response packets, not
in the SYN or SYN/ACK: no alert. sid:2 matches any packet by its `ttl` and
alerts on the SYN and the SYN/ACK only.

Pcap
----

Reused from the `flowbit-oring` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9736
