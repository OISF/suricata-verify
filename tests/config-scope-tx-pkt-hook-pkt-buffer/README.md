Expectation
-----------

A `config` rule on a packet hook that uses a packet buffer (`ip.dst`) next to
an app-layer buffer is evaluated per transaction as well, so `scope tx` is
accepted and applies to the matching transaction: `/a` is logged, `/b` is
not.

Pcap
----

Reused from the `config-scope-tx-pkt-hook-app-layer` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10333
