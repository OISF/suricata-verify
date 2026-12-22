Expectation
-----------

Threat detection rules on the `flow_start` hook are evaluated on the first
packet of each direction of a flow only, also when the rule got a prefilter:

- sid:1: `ttl`, which gets a prefilter engine through `detect.prefilter.default: auto`
- sid:2: fast pattern on a packet header buffer
- sid:3: the `prefilter` keyword
- sid:4: fast pattern on the payload. "HTTP/1.1" is not in the SYN or SYN/ACK: no alert

A `flow_start` rule with an app-layer keyword is not affected: sid:5 keeps its
app-layer fast pattern and alerts on the request.

Pcap
----

Reused from the `flowbit-oring` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9736
