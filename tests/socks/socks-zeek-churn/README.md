# Split messages, a coalesced grant and a real hole in one flow

Everything the previous cases test separately, at once: the greeting is cut
between its version byte and its method list, the CONNECT is cut mid-address
(6 bytes, then 15), the grant arrives coalesced with 200 bytes of ServerHello,
and the tunnel is carried in chunks of at most 32 bytes with a 32-byte hole
that is filled eight chunks late. Payload bytes are the Zeek source stream, so
reassembly must reproduce it exactly despite the delivery order.

The flow must still log both transactions, hand the tunnel over and report no
parser error; the gap is handled by stream reassembly, not by the SOCKS parser.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-tls-churn.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case churn 32`; payload bytes unchanged
- content sha256: `46bde90d09c97a86edd37fa177fe02a8ea406040008879cc47505075ee58afdf`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
