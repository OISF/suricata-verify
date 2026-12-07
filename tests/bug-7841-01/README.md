# Test

## Expectation

ICMP over GRE (GREv0, IPv4 payload): the outer GRE packets get their own flow
(`proto: GRE`, outer IPs), next to the inner ICMP flow that alerts.

## Pcap

Shared by reporter on Redmine ticket #8247.

## Ticket

https://redmine.openinfosecfoundation.org/issues/7841
https://redmine.openinfosecfoundation.org/issues/8247
