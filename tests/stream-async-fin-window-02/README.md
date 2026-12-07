# Description

A FIN in an async session must not be checked against a window the session
cannot know, here towards the server.

With `stream.async-oneside`, a session seeing only one side never sees the
other side's window. Data is not checked against it in an async session, but
the FIN was: once more than the window seen in the handshake had been sent, the
FIN was dropped in IPS mode as out of window, and the session could not close.

Here the client sends 200KB and then its FIN, which must pass and take the
session seeing the client's side to CLOSE_WAIT.

# PCAP

Crafted. A TCP connection as an inline device sees it on both sides of a NAT:
the client's packets (192.168.92.1:40000 -> 172.16.92.2:5001) before source
NAT, and the server's (172.16.92.2:5001 -> 172.16.92.1:40000) before they are
translated back. So there are two flows, each seeing one side.

The server closes its side straight after the handshake; the client sends
200000 bytes in 1448 byte segments, acknowledged by the server every 10
segments, then its FIN. The packets have Linux TCP options: window scaling,
timestamps and SACK permitted in the handshake, timestamps after it.
