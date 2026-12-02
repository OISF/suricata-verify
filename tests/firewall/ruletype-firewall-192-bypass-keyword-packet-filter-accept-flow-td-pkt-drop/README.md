Expectation
-----------

A `packet:filter` firewall `accept:flow` rule with `bypass` (sid:1, `tcp:all`)
accepts and bypasses the flow on the HTTP request packet. The packet TD drop
rule sid:100003 matches the same packet and must not drop it or alert. The
response body TD rule sid:100001 must not alert.

Packet-layer version of ruletype-firewall-183.

Pcap
----

Reused from the `flowbit-oring` test.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
