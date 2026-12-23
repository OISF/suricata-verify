Expectation
-----------

An `accept:hook` default policy with `alert` on the `pre_flow` hook lets the packet
continue with the next hook. It does not accept the packet: the `packet:filter` table has
no rule that accepts it, so its default policy drops every packet.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
