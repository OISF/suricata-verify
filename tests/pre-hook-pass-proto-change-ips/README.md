Expectation
-----------

A `pass` rule on the `pre_flow` hook matches the client packets of an SMTP session
that sends STARTTLS. The `drop` rule on the client side of the SMTP transactions
does not match, also not on the pseudo packets made for the protocol change: the
rules of the hook are evaluated for each of them, and the one to the server is to
port 25 like the passed packets.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
