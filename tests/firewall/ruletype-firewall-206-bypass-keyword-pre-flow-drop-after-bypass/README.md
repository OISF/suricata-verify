Expectation
-----------

A firewall `accept:flow` rule with `bypass` (sid:103) bypasses flow 40001 at
`http1:request_headers`. With local bypass, later packets of the flow still hit
`pre_flow` rules: the `drop:packet` sid:300 drops the client FIN.

Pcap
----

Reused from ruletype-firewall-176-pre-stream-bypass-skips-td.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
