Expectation
-----------

In firewall mode a threat detection `pass` rule on the `pre_flow` hook applies to all
threat detection rules of the later hooks, IP-only and frame rules included: none of
them alerts or drops.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
