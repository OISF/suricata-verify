Expectation
-----------

A `pass` rule on the `pre_flow` hook exempts the packet with the HTTP request from threat
detection: the drop rule on that request does not match on a later packet or at the end of
the flow.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
