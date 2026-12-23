Expectation
-----------

With multi-tenancy, a tenant's rule on the `pre_flow` hook is evaluated in that
hook: the packets it drops do not create a flow. Their drop events name the
tenant.

The pcap has one TCP session in VLAN 1000, which maps to tenant 1.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9848
