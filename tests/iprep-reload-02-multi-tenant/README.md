# Test Description

Test that the IP reputation settings are global with multi-tenancy.

`iprep.list`, from the main configuration, lists 10.0.0.1. Tenant 1 has no
reputation settings. Tenant 2 has its own, naming a list with 10.0.0.2 and
a categories file with other category numbers. Both tenants must use the
global settings, when loaded at startup and after a reload of the tenants:
only 10.0.0.1 alerts.

## PCAP

Generated with scapy: one ICMP echo request from each host.

## Related issues

- Ticket https://redmine.openinfosecfoundation.org/issues/2681
