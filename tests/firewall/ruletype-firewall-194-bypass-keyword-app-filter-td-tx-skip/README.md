Expectation
-----------

A firewall `accept:flow` rule with `bypass` (sid:103, `http1:request_headers`)
bypasses the first flow. The TD drop sid:100002 on the same tx must not be
evaluated: probe sid:100006 must not see its hostbit on the second flow.

Pcap
----

Reused from ruletype-firewall-176-pre-stream-bypass-skips-td.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
