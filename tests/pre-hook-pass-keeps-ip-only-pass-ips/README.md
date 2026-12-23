Expectation
-----------

The IP-only `pass` rule passes the flow of the client. A `pass` rule on the `pre_flow` hook that
also matches the first packet of the flow does not change that: the `drop` rule does not match
on the later packets.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
