# Description

A SYN/ACK must be able to reuse an async session left in FIN_WAIT1.

With `stream.async-oneside`, a session seeing only the server's side is left in
FIN_WAIT1 once the server closes, as the client's FIN and ACKs are never seen.
A new connection on the same tuple had its SYN/ACK processed as part of the old
session and dropped in IPS mode, until the flow timed out.

# PCAP

Crafted. Two TCP connections on the same tuple, one second apart, as an inline
device sees them on both sides of a NAT: the client's packets
(192.168.92.1:40000 -> 172.16.92.2:5001) before source NAT, and the server's
(172.16.92.2:5001 -> 172.16.92.1:40000) before they are translated back. So
there are two flows, each seeing one side.

In each, the server sends a line and closes at once; the client sends a line,
acknowledges the server's FIN, and closes. The packets have Linux TCP options:
window scaling, timestamps and SACK permitted in the handshake, timestamps
after it.
