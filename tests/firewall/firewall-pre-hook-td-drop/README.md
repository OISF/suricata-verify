Expectation
-----------

In firewall mode, with a rule on the `pre_stream` hook loaded, the `drop` of a threat
detection rule on the packet layer is applied: the two packets with PSH/ACK are dropped.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
