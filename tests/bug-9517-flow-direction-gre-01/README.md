# Test

## Expectation

Bidirectional outer GRE flow: packets are counted in both directions (5/5),
IP-only rules match once per direction, and a packet rule (`ttl`) matches
every reverse-direction packet.

## Pcap

From Redmine ticket #8247 (shared with bug-7841-01).

## Ticket

https://redmine.openinfosecfoundation.org/issues/9517
https://redmine.openinfosecfoundation.org/issues/7841
