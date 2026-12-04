# Description

Test that `stream_size` does not see a huge stream size on short HTTP
sessions closed by a FIN that has no ACK flag but carries an ack value far
ahead of `next_seq`. Such an ack value is not valid and must not be used to
update `next_seq`. One session per TCP state handling FIN packets:

- ESTABLISHED, FIN without ACK to server
- ESTABLISHED, FIN without ACK to client
- CLOSE_WAIT, FIN without ACK from the server after the client FIN
- FIN_WAIT1, FIN without ACK from the client after the server FIN
- FIN_WAIT2, FIN without ACK from the client after it ACKed the server FIN

Rule 1 (stream size larger than 1GB) must not alert. Rule 2 matches FIN
packets when both stream sizes are small and must alert on each of the 8 FIN
packets, which shows that the FIN packets are inspected and the stream sizes
stay small.

Without the fix, rule 1 alerts once per session.

# PCAP

Synthetic pcap created with `gen-pcap.py`.
