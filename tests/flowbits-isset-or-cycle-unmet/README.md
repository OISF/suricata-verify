Description
-----------

Negative counterpart of flowbits-isset-or-cycle, without the rule that sets
B. sid:2 checks isset,A|B: B is never set and A is only set by sid:3, which
depends on sid:2. The ORed isset cannot be met, so sid:2 and sid:3 form an
unsatisfiable cycle, and with strict mode enabled for flowbits the rules fail
to load.

PCAP
----

None

Ticket
------

https://redmine.openinfosecfoundation.org/issues/7771
