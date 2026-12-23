Expectation
-----------

Packets passed on the `pre_flow` hook do not keep HTTP transactions from being freed: all
600 requests of the session are parsed and logged (libhtp `max-tx` is 512 live
transactions).

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
