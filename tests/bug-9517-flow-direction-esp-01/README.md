# Test

## Expectation

Guard test, thus should pass even before the fix.
ESP with the same SPI in both directions: each direction is its own one-way
flow (2/0), and IP-only rules match once per direction.

## Pcap

Crafted with `writepcap.py`.

## Ticket

https://redmine.openinfosecfoundation.org/issues/9517
