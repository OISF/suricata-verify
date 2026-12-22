Expectation
-----------

The client packets of an SMTP session that sends STARTTLS are accepted in
`pre_flow`, the server packets in `packet:filter`. The `drop:flow` default policy
of `packet:filter` applies to no packet, also not to the pseudo packets made for
the protocol change: the rules of the hook are evaluated for each of them.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
