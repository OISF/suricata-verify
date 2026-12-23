Expectation
-----------

A block list firewall: the packet hooks have the default policy `accept:packet` and a
`packet:filter` rule drops the HTTP request to port 80. An unrelated rule on the `pre_flow` hook
(UDP port 53) does not change that: the request is still dropped.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
