Expectation
-----------

A firewall rule on a packet hook (`all`, `pre_flow`, `pre_stream`) that uses
no app-layer buffer is evaluated per packet and has no matching transaction.
The `config` keyword with `scope tx` is rejected in such a rule when loading
the rules, with or without packet and payload keywords.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10333
