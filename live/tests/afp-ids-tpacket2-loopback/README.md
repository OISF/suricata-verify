# AF_PACKET tpacket-v2 loopback test

AF_PACKET with TPACKET_V2 keeps capturing on a loopback interface. 5000 UDP
datagrams are sent over `lo`; each must alert.

Every packet on `lo` is seen twice, outgoing and incoming, and the outgoing
copy is ignored. The ring frame of an ignored packet has to go back to the
kernel, otherwise the capture stops once the ring has been filled.
