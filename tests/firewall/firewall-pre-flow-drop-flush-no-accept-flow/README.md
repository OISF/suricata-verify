Expectation
-----------

The pseudo packets made for STARTTLS are dropped by the `drop:packet` rule on the `pre_flow` hook.
A dropped packet is not evaluated by the rules of later hooks: the `accept:flow` rule on the
`pre_stream` hook does not accept the flow.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
