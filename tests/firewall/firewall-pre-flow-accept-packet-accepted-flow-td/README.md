Expectation
-----------

The packets of the client are accepted by an `accept:packet` rule on the `pre_flow` hook. The
SYN/ACK of the server accepts the flow in `packet:filter`. The threat detection rules on the HTTP
transaction and on the HTTP frame still inspect the packet with the request of the accepted flow:
both alert on packet 4.

Pcap
----

`mkpcap.py` (scapy).

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
