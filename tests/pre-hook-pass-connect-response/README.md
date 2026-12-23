Expectation
-----------

A `pass` rule on the `pre_flow` hook matches the client packets of an HTTP
CONNECT session. The response of the proxy comes in packets that are not
passed: the rule on its header alerts.

Pcap
----

Made with `mkpcap.py` (scapy).

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
