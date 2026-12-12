# Description

A SYN/ACK must not replace a session in FIN_WAIT1 that has seen both sides,
even with `stream.async-oneside` enabled.

A server half-close is a normal state for a session seeing both sides: the
server has finished sending and the client goes on. Only a session seeing one
side, which can not progress from FIN_WAIT1, may be reused by a SYN/ACK. Here
an injected SYN/ACK of another ISN must be dropped, and the connection carry
on.

# PCAP

Crafted. A TCP connection 192.168.92.1:40000 -> 172.16.92.2:5001 seen in both
directions. The server sends its FIN straight after the handshake; the client
sends 20 segments of 1000 bytes, each acknowledged by the server, the server's
FIN only acknowledged with the client's own FIN at the end, so the session
stays in FIN_WAIT1. A SYN/ACK from the server's side with another ISN is
injected after the tenth segment. The packets have Linux TCP options: window
scaling, timestamps and SACK permitted in the handshake, timestamps after it.
