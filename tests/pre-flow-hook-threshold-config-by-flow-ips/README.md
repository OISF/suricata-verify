Expectation
-----------

A `threshold` entry with `track by_flow` in the threshold configuration file is
not applied to a rule on the `pre_flow` hook, where a packet has no flow yet: a
warning is logged and the `drop` rule drops and alerts on the SYN of both sessions.

Pcap
----

Made with `mkpcap.py` (scapy): two HTTP sessions from the same client.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
