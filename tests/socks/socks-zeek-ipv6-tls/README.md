# IPv6 CONNECT target with an IPv6 bound address in the reply

ATYP 0x04 in the request and in the reply, which the corpus has no example of.
The target must be logged and the tunnel handed over to TLS.



- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-ipv6-tls.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--embed-tunnel tls`; payload bytes unchanged
- content sha256: `474dd8aef3faf9b3e611b5ad8b30485a7485f28b5b50cb86e41b8ef0af20eb3e`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
