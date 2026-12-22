Expectation
-----------

The `drop:packet` default policy of `pre_stream` drops the first packet of the server, a TCP
segment without flags. The other packets are accepted. The IP-only `drop` rule on the address of
the server still applies to the session: it is dropped.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
