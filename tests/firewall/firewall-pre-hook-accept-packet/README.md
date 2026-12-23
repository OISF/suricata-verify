Expectation
-----------

A firewall `accept:packet` rule on the `pre_flow` or `pre_stream` hook accepts
the packet: the `packet:filter` rules are not evaluated for it. Packets to
port 80 are accepted in `pre_flow`, the packets from port 80 in `pre_stream`.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
