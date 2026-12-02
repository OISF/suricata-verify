Expectation
-----------

A firewall `drop:flow` rule (sid:108) and a later `accept:flow` rule with
`bypass` (sid:103) match in the same hook (`http1:request_headers`). The
drop wins and the flow must not be bypassed.

Pcap
----

Reused from ruletype-firewall-176-pre-stream-bypass-skips-td.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
