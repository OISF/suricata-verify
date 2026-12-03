# Description

Deny half of the firewall policy for Redmine #9285. The capture is the same
split ClientHello as `issue-9285-01-allowlisted`, but the policy allows a
different SNI, so the flow is not allowlisted.

The sequence:

- the ClientHello tail arrives first; the flow is still unknown, so the
  `unknown` term of the packet carrier accepts it (it is not a drop);
- the head completes the ClientHello, the TLS hook runs, no rule matches and
  the per-table default app policy drops the flow from the hello-completing
  packet on (`firewall flow drop` for the remaining packets).

Expected: 5 packets accepted (3-way handshake + tail + one more), 7 blocked:
one `firewall default app policy` drop on pcap_cnt 6 and 6 `firewall flow
drop` on the rest; flow `app_proto: tls`, action `drop`.

# PCAP

`pcap:` points at the capture shipped by `issue-9285-01-allowlisted`
(`ooo-clienthello.pcap` from the Redmine ticket).

# Redmine Ticket

https://redmine.openinfosecfoundation.org/issues/9285
