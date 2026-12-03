Expectation
-----------

A firewall `accept:flow` rule with `bypass` (sid:1) on `icmp:all` matches an
ICMP destination-unreachable error, which is attached to the TCP flow it embeds
the tuple of. The ICMP rule must not bypass that flow: TD sid:900 still alerts
on the later `GET /evil`.

The firewall deny sid:300 still doesn't fire, as the ICMP rule's `accept:flow`
accepts the TCP flow (bug on main, see
ruletype-firewall-204-accept-flow-icmp-error-related-flow). The test pins that.

Pcap
----

Crafted with scapy, `craft-pcap.py` in this directory: an HTTP/1.1 flow
10.0.0.1:40001 -> 10.0.0.2:80 with `GET /alpha`, then an ICMP type 3 code 1
from 10.0.0.2 embedding the flow's IP/TCP header (pcap_cnt 8), then
`GET /evil` on the same flow (pcap_cnt 9).

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
