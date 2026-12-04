# Description

Test that `stream_size` does not see a huge stream size on short HTTP
sessions ended by a RST with an ack value that must not be used to update
`next_seq`:

- RST without the ACK flag to client, with an ack value of 0
- RST|ACK to client with an ack value of 0
- RST|ACK to server with an ack value of 0
- RST|ACK to client with an ack value that is inside the window, but before
  the ISN of the client

In all cases `next_seq - isn` would wrap around to several GB if the ack
value of the RST was used as is.

Rule 1 (stream size larger than 1GB) must not alert. Rule 2 must alert on
each of the 4 RST packets, which shows that the RST packets are accepted and
that both stream sizes are still small.

# PCAP

Synthetic pcap created with `gen-pcap.py`.
