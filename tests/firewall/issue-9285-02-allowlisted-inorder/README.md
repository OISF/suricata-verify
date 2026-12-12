# Description

In-order control for `issue-9285-01-allowlisted`: the same firewall policy
and the same flow, with the two ClientHello segments delivered in order.

Expected: no drops, 12 packets accepted, flow accepted as TLS.

# PCAP

`input.pcap` is `inorder-clienthello.pcap` from the Redmine ticket, the same
flow as `issue-9285-01-allowlisted` with packets 4 and 6 swapped.

# Redmine Ticket

https://redmine.openinfosecfoundation.org/issues/9285
