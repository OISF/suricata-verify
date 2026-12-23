Expectation
-----------

A block list firewall: the packet hooks have the default policy `accept:packet` and a
`packet:filter` rule drops the HTTP request to port 80. A threat detection rule on the `pre_flow`
hook, which matches nothing, does not change that: the request is still dropped.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
