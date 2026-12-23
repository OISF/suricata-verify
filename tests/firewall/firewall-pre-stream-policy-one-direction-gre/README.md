Expectation
-----------

The `pre_stream` hook has a rule for the client packets only and a `drop:packet` default
policy. The policy also applies to the server packets when they are carried in GRE: the
4 server packets are dropped, as without the tunnel.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
