Expectation
-----------

Firewall rules on the `flow_start` hook can use payload keywords for `udp`,
`icmp` and `ip`, and are evaluated on the first packet of each direction of a
flow only. sid:1, sid:2 and sid:3 look for payload of these first packets and
alert on them. sid:4, sid:5 and sid:6 look for payload that is only in the
second packet of each direction: no alert.

Pcap
----

Reused from the `firewall-pkt-hook-payload-udp-icmp` test.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
https://redmine.openinfosecfoundation.org/issues/9736
