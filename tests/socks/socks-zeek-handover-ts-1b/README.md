# Smallest possible overflow past the CONNECT boundary

Same shape as `socks-zeek-handover-ts` with 25 bytes in one segment: greeting,
a complete CONNECT and exactly one tunnel byte. A length-driven read loop that
mis-handles the boundary fails here first.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-tls-handover-ts-1b.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case handover-ts 1`; payload bytes unchanged
- content sha256: `65ba75fa1b1c8f732380b1dfd6ef4b51b0e8f0e07b892aa71543d179375bccb3`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
