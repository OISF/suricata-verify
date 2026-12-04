# Description

Test that `stream_size:either, >, 1073741824` does not alert on a short HTTP
session (two small requests/responses, ended by a RST without the ACK flag
from the server).

The stream size is a few hundred bytes and must not be considered larger than
1GB. Before the fix, the ack value (0) of the RST without ACK was used to set
`next_seq`, making `next_seq - isn` wrap around to several GB.

# PCAP

Synthetic pcap of a small HTTP session (GET /g.pixel).
