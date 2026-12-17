# Test

## Expectation

Bidirectional outer IP-in-IP flow: packets are counted in both directions
(3/3), IP-only rules match once per direction, and a packet rule (`ttl`)
matches every reverse-direction packet.

## Pcap

Shared with bug-7725-01.

## Ticket

https://redmine.openinfosecfoundation.org/issues/9517
