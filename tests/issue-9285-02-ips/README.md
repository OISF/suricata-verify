# Description

In-order control for `issue-9285-01-ips`: same policy and same pcap
flow, with the two ClientHello segments delivered in order. The head
arrives first, so the flow is classified as TLS at that packet and the
deny rule never matches.

Expected: no drops, flow passed as TLS.

# PCAP

`input.pcap` is `inorder-clienthello.pcap` from the Redmine ticket, the
same flow as `issue-9285-01-ips` with packets 4 and 6 swapped.

# Redmine Ticket

https://redmine.openinfosecfoundation.org/issues/9285
