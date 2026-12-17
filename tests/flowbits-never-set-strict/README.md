Description
-----------

sid:1 checks flowbit Z, which no rule sets, and sid:2 checks U, which only
sid:1 sets. Neither signature can ever match, although they are not in a
cycle. With strict mode enabled for flowbits, both are reported as errors and
the rule load fails.

PCAP
----

None

Ticket
------

https://redmine.openinfosecfoundation.org/issues/7771
