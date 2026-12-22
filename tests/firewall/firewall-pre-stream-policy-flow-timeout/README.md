Expectation
-----------

Every packet of an HTTP session is accepted. The `drop:flow` default policy of `pre_stream`
applies to none of them, also not to the pseudo packets that finish the session when it times
out: the flow is not logged as dropped and the file of the response is closed.

Pcap
----

`mkpcap.py` (scapy). HTTP request and a response without Content-Length, no FIN.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
