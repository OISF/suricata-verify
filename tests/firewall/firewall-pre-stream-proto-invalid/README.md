Expectation
-----------

The `pre_stream` hook is evaluated for TCP packets only. A firewall rule on it
for a protocol that does not include TCP (`udp`, `icmp`) is rejected when
loading the rules. `ether` and `ip` rules are not rejected.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10332
