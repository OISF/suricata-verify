Description
-----------

sid:1 sets W and checks nothing, so every signature can match: sid:1 sets W
for sid:2, sid:2 sets X for sid:3 and sid:3 sets Y for sid:4. sid:4 also sets
X, so sid:3 and sid:4 form a cycle, but sid:3 can always match through sid:2.

No signature may be reported as never matching, and the rules must load with
strict mode enabled for flowbits. This test has the rules in the order
4, 2, 1, 3; flowbits-multi-setter-cycle-01 has the same rules in another
order, as the result must not depend on it.

PCAP
----

None

Ticket
------

https://redmine.openinfosecfoundation.org/issues/7771
