# Grant plus exactly one tunnel byte

The limit of the handover. The client's handshake is complete and carries no
tunnel byte; the server's 13-byte segment carries the selection, the grant and
one `0x16`. Nothing can reach a probe minimum length in either direction, so
the flow must stay `socks`, both transactions must be logged, and that lone
octet is post-grant tunnel data, so it must not be parsed as a SOCKS message
and must not raise `socks.invalid_data`.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-tunnel-onebyte-tc.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case onebyte-tc`; payload bytes unchanged
- content sha256: `95d1746cc99f335bd31fb337c51f8cd1b76840b99012b74a797978b85ee21c55`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
