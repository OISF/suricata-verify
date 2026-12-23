Expectation
-----------

A firewall `accept:hook` rule on the `pre_flow` or `pre_stream` hook lets the
packet continue with the next hook. The `packet:filter` rules are still
evaluated for it: the SYN is dropped by the `drop:packet` rule there.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
