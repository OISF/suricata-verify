Expectation
-----------

A rule with `dsize` matches the same packets of a QUIC flow with and without a
rule on the `pre_flow` hook loaded: the three packets before the payload of the
flow is no longer inspected. The `pre_flow` rule itself matches nothing.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10335
