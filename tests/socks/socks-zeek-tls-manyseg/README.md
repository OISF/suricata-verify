# TLS over a domain CONNECT, re-split into small segments

The tunnel payload is a real TLS stream cut into 129 segments of at most 64
bytes. The handshake must reassemble across the segment boundaries after the
CONNECT hands the stream over.



- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-domain-tls-manyseg.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--rechunk 64`; payload bytes unchanged
- content sha256: `515c22781f5517199a1e75a646ef56d3b41129c74802d98d2b50619d9c00ac99`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
