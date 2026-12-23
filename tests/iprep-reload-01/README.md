# Test Description

Test that a rule reload uses the IP reputation settings of the reloaded
configuration.

Suricata is started with `iprep1.list`, set on the command line, which
lists 10.0.0.1. `suricata.yaml` names `iprep2.list`, which lists 10.0.0.2,
so that is what a reload reads. The same pcap is played before and after
the reload:

- before: 10.0.0.1 alerts, 10.0.0.2 does not
- after: 10.0.0.2 alerts, 10.0.0.1 does not

The categories file is changed by the reload in the same way. The rule for
the category only in the second one (sid 2) can't be loaded before it.

## PCAP

Generated with scapy: one ICMP echo request from each host.

## Related issues

- Ticket https://redmine.openinfosecfoundation.org/issues/2681
