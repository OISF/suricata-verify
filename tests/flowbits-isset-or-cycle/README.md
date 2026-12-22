Description
-----------

An ORed isset,A|B is met once any of its flowbits is set. sid:2 checks A|B,
where B is always set by sid:1 and A is only set by sid:3, which depends on
sid:2 itself. The cycle through A must not be reported as an unsatisfiable
dependency, and the rules must load with strict mode enabled for flowbits.

PCAP
----

None

Ticket
------

https://redmine.openinfosecfoundation.org/issues/7771
