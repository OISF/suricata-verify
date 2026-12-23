# UDP_ASSOCIATE request over IP fragments

The UDP_ASSOCIATE request datagram is cut by IP fragmentation. SOCKS does not
relay UDP_associate replies here, so the parser must stop quietly on the
unsupported command instead of raising a parse error, and the fragments must
still reassemble into one greeting transaction.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/dns/dns-binds.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case udp-associate-frag <dst> <dns-src>`; the SOCKS handshake is locally built and the relay-leg DNS payload is from that trace
- content sha256: `a1fccf89eb90a382847d3a7b8f7f9c8eababfdc138309a960c457a0c606ac9d6`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
