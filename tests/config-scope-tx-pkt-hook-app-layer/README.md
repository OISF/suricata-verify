Expectation
-----------

A `config` rule on a packet hook that also uses an app-layer buffer is
evaluated per transaction, so `scope tx` is accepted and applies to the
matching transaction. sid:1 (`tcp:all` with `http.uri`) matches the second
request: `/a` is logged, `/b` is not.

Pcap
----

Crafted with `gen.py`: one flow with two HTTP transactions, `/a` and `/b`.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10333
