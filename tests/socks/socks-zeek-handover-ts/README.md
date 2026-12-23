# Full handshake plus tunnel data in one client write

The client writes 224 bytes in one segment: greeting, a complete CONNECT and
200 bytes of TLS. The parser must stop consuming at the request PDU boundary,
log both transactions, and leave the tunnel bytes to protocol detection. The
grant arrives in its own later segment.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-tls-handover-ts.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case handover-ts 200`; payload bytes unchanged
- content sha256: `0ae44e7459f3058880f305c049338c109decf001eb0be40b9649971e66ac2c84`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
