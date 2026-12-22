Expectation
-----------

Firewall rules on the `all` packet hook can use payload keywords for `udp`,
`icmp` and `ip`. The rules are loaded into the `packet:filter` table and
inspect the payload of each packet: sid:1 (`udp`), sid:2 (`icmp`) and sid:3
(`ip`) drop the packets that carry their content, the other packets are
accepted by the `accept:hook` rule that follows them in the file. sid:4 and
sid:5 look for payload that is only sent over the other protocol: no match.

Pcap
----

Made with `gen.py` (scapy): a UDP flow and an ICMP echo flow with two packets
per direction, and a TCP session with three client data segments ("hello foo",
"bar and ", "more data here\n").

Ticket
------

https://redmine.openinfosecfoundation.org/issues/9224
