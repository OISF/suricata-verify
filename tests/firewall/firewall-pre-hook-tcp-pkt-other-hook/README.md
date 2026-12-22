Expectation
-----------

A firewall rule on the `pre_stream` hook is not evaluated in `pre_flow`, also
when the `pre_flow` hook has a rule with a fast pattern and both hooks share
the prefilter. sid:2 (`drop:flow tcp-pkt:pre_stream` with `content`) matches
packet 4 in `pre_stream`, where the packet has a flow: the packet and the rest
of the flow are dropped.

Pcap
----

Made with `gen.py` (scapy): TCP handshake, three client data segments, each
ACKed, and a FIN exchange. The first segment carries "PRESTREAM-MARKER", the
third "PREFLOW-MARKER" and "EVIL-PAYLOAD".

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10331
