Expectation
-----------

A block list firewall: the `pre_flow` and `pre_stream` hooks inherit the default policy
`accept:packet` with `alert`, the policy of `packet:filter` is `accept:packet`, and a
`packet:filter` rule drops the HTTP request to port 80. An unrelated rule on the `pre_flow` hook
(UDP port 53) does not change that: the request is still dropped.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
