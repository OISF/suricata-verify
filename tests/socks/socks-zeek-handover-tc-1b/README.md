# Server selection, grant and one TLS byte in a single segment

The nastiest shape of the handover family: a 13-byte server segment holding
`05 00`, the CONNECT grant and exactly one TLS record byte (0x16). Both replies
must be logged as transactions and the tunnel byte must not be eaten.

- capture: `zeek/zeek` commit `d57e0fed9d4543749da41ac668a11fb8c34ac4f5`, `testing/btest/Traces/socks-tls-handover-tc-1b.pcap`, used with attribution to the Zeek project
- variant built locally by `../zeek-craft_socks.py` `--case handover-tc 1`; payload bytes unchanged
- content sha256: `f2d19b17a1c4d4a54f5609df05003e598cb0b74ffb2e8f07c07f4dd1f5f02b00`



See `../../../LICENSE-THIRD-PARTY` for the licence these captures are
redistributed under and the manifest entry for this file.

Redmine: #4965
