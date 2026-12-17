Description
-----------

A signature that checks a flowbit only it sets can never match: it would
have to match before it could match. sid:1 checks and sets S, which no other
rule sets, and must be reported as an unsatisfiable cyclic flowbit
dependency. sid:2 checks and sets T, which sid:3 also sets, so sid:2 can match
and must not be reported.

PCAP
----

None

Ticket
------

https://redmine.openinfosecfoundation.org/issues/7771
