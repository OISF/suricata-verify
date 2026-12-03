Expectation
-----------

Two pipelined HTTP requests in one segment on flow 40001: `GET /one` (tx1) and
`GET /two` (tx2, Host bypass.example). Firewall sid:103 bypasses the flow on
tx2. TD sid:900 on tx1 runs first: its alert is discarded, but its hostbit
stays, so probe sid:901 alerts on the second flow (40002).

The test pins this current behavior (known limitation, #9505): sid:901 should
not alert once https://redmine.openinfosecfoundation.org/issues/9505 is fixed.

Pcap
----

Crafted with scapy, see ../ruletype-firewall-201-bypass-keyword-icmp-error-related-flow/craft-pcap.py.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459 and
https://redmine.openinfosecfoundation.org/issues/9505.
