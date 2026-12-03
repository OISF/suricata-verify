Expectation
-----------

A `packet:filter` firewall `accept:flow` rule with `bypass` (sid:1) bypasses an
HTTP flow carried in GRE. Stats are counted on the tunnel root, so the bypass
packet shows in `ips.accepted` and locally bypassed packets are counted as
accepted too: `ips.accepted` 10, `firewall.accepted` 10,
`flow_bypassed.local_pkts` 6.

The test pins this current behavior. Without GRE the numbers are
`ips.accepted` 3, `firewall.accepted` 4; to be updated with
https://redmine.openinfosecfoundation.org/issues/7216 (tunnel counters in
firewall mode: https://redmine.openinfosecfoundation.org/issues/8435).

Pcap
----

Crafted with scapy, see ../ruletype-firewall-201-bypass-keyword-icmp-error-related-flow/craft-pcap.py:
one HTTP flow 10.0.0.1:40001 -> 10.0.0.2:80, encapsulated in GRE between
192.168.0.1 and 192.168.0.2.

Ticket
------

Related to https://redmine.openinfosecfoundation.org/issues/8459.
