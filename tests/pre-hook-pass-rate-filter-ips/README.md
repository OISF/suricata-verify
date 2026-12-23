Expectation
-----------

A `pass` rule on the `pre_flow` hook passes every packet. A second, regular `pass` rule has a
`rate_filter` with `new_action drop` that is reached on the second packet with PSH/ACK: the packet
is already passed, it is not dropped and there is no alert.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
