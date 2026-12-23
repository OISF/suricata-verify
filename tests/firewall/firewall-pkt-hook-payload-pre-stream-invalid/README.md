Expectation
-----------

The `pre_stream` hook is evaluated before stream reassembly. A firewall rule
on that hook that uses payload keywords and asks for stream inspection
(`tcp-stream`) is rejected when loading the rules.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
