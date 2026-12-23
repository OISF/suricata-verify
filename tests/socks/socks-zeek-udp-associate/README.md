# UDP ASSOCIATE with the relay leg

The client asks for a UDP association (command 3) and the relay leg carries the
RFC 1928 datagram header. The command is not implemented, so parsing stops after
the selection: the TCP flow logs the handshake only, the UDP flow is not read as
SOCKS, and none of it is a decoder error.



- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/dns/dns-binds.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case udp-associate <dst> <dns-src>`; the SOCKS handshake is locally built and the relay-leg DNS payload is from that trace
- content sha256: `4eb6b3487f8852d8efaa364973bd8fa4597494ffcceeb7f1041053d479bbf88e`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
