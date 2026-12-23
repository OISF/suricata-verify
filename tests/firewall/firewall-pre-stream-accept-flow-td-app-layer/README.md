Expectation
-----------

An `accept:flow` rule on the `pre_stream` hook matches the packet with the HTTP request. The
threat detection rules on the HTTP transaction and on the HTTP frame still inspect that packet:
both alert on packet 4.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
